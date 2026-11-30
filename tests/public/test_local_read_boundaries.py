"""Public regression checks for the supported local Git and document reads."""

import os
from pathlib import Path
import shutil
import subprocess
from types import SimpleNamespace

import pytest

from agent_mesh import document_library as library
from agent_mesh import document_viewer as viewer
from agent_mesh.core import git_changes
from agent_mesh.project_registry import RegisteredProject


def git(repo: Path, *args: str) -> bytes:
    return subprocess.check_output(
        ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
         "-c", "commit.gpgsign=false", *args], cwd=repo,
    )


@pytest.fixture
def repository(tmp_path: Path) -> Path:
    if shutil.which("git") is None:
        pytest.skip("Git is required")
    root = tmp_path.resolve()
    git(root, "init", "-q", "-b", "main")
    (root / "initial.md").write_text("initial\n", encoding="utf-8")
    git(root, "add", "--", "initial.md")
    git(root, "commit", "-q", "-m", "Initial")
    git(root, "tag", "-a", "review-base", "-m", "Reviewed base")
    (root / "Reviewed résumé.md").write_text("reviewed\n", encoding="utf-8")
    git(root, "add", "--", "Reviewed résumé.md")
    git(root, "commit", "-q", "-m", "Reviewed")
    return root


@pytest.mark.parametrize("base", ["review-base", "HEAD~1", "refs/tags/review-base"])
def test_git_resolves_local_commit_names_as_data(
    repository: Path, monkeypatch: pytest.MonkeyPatch, base: str,
) -> None:
    calls = []
    start = git_changes._start_git_process

    def record(subcommand, arguments, root, **kwargs):
        calls.append((subcommand, arguments, "stdin" in kwargs))
        return start(subcommand, arguments, root, **kwargs)

    monkeypatch.setattr(git_changes, "_start_git_process", record)
    changes = git_changes.collect_git_changes(repository, mode="pr", base=base)
    assert changes.base_oid == git(repository, "rev-parse", "HEAD~1").decode().strip()
    assert changes.paths == ("Reviewed résumé.md",)
    assert git_changes.read_bounded_git_diff_paths(repository, base_ref=base).decode() == (
        "Reviewed résumé.md\0"
    )
    assert all(base not in arg for _, args, _ in calls for arg in args)
    lookups = [args for command, args, stdin in calls if command == "cat-file" and stdin]
    assert lookups == [("--batch-check=%(objectname) %(objecttype)",)] * 4


def test_git_preserves_index_worktree_and_untracked_reads(repository: Path) -> None:
    (repository / "staged.txt").write_text("staged\n")
    git(repository, "add", "--", "staged.txt")
    (repository / "initial.md").write_text("working\n")
    (repository / "untracked.md").write_text("untracked\n")
    staged = git_changes.collect_git_changes(repository, mode="staged")
    assert staged.paths == ("staged.txt",)
    working = git_changes.collect_git_changes(repository, mode="worktree")
    assert working.paths == ("initial.md", "untracked.md")


def test_git_rejects_nonexistent_commit_without_falling_back(repository: Path) -> None:
    with pytest.raises(git_changes.GitChangeUnavailable, match="cannot resolve Git base"):
        git_changes.collect_git_changes(repository, mode="pr", base="unavailable-review-base")


pytestmark_posix = pytest.mark.skipif(
    not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"),
    reason="descriptor-relative document access is required",
)


@pytestmark_posix
def test_view_one_local_document_without_grant_or_storage(tmp_path: Path) -> None:
    root = tmp_path.resolve() / ".Local notes" / "draft..folder"
    root.mkdir(parents=True)
    note = root / "Résumé [draft]..v2.MD"
    note.write_text("review text\n", encoding="utf-8")
    selected = viewer.view_document_path(str(note))
    assert selected["read"]["content"] == "review text\n"
    assert selected["document"]["physical_path"] == str(note)
    assert selected["document"]["title"] == note.name
    assert selected["view_only"] and not selected["indexed"]
    assert list(root.iterdir()) == [note]


@pytestmark_posix
def test_view_one_document_with_search_only_ancestor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    search = getattr(os, "O_SEARCH", None)
    path_only = getattr(os, "O_PATH", None)
    if os.geteuid() == 0 or (search is None and path_only is None):
        pytest.skip("requires a non-root user and a search-only directory descriptor")
    if path_only is None:
        # Exercise selection of the fallback with the host's search descriptor.
        monkeypatch.setattr(os, "O_PATH", search, raising=False)
        monkeypatch.delattr(os, "O_SEARCH")

    ancestor = tmp_path.resolve() / "search only"
    folder = ancestor / "Local notes"
    folder.mkdir(parents=True)
    note = folder / "draft.txt"
    note.write_text("review text\n", encoding="utf-8")
    ancestor.chmod(0o100)
    try:
        with pytest.raises(PermissionError):
            os.listdir(ancestor)
        result = viewer.view_document_path(note)
        assert result["read"]["content"] == "review text\n"
        assert result["document"]["physical_path"] == str(note)
        assert result["view_only"] and not result["indexed"]
    finally:
        ancestor.chmod(0o700)


@pytestmark_posix
def test_library_preview_and_authorized_open_preserve_local_names(tmp_path: Path) -> None:
    root = tmp_path.resolve()
    folder = root / "Library samples"
    folder.mkdir()
    note = folder / "Résumé [draft].md"
    note.write_text("review text\n", encoding="utf-8")
    preview = library.preview_root_authorization(folder, scope_kind="chosen_folder", home=root)
    assert preview["resolved_path"] == str(folder)
    assert preview["root_inode"] == folder.stat().st_ino
    assert library.preview_root_authorization(
        "//" + str(folder).lstrip("/"), scope_kind="chosen_folder", home=root,
    )["resolved_path"] == str(folder)
    registered = [RegisteredProject("fixture", "fixture", "Fixture", folder)]
    authority = root / "authority"
    opened = library.open_document_path(note, projects=registered, authority_root=authority)
    result = library.read_document(opened["document_id"], projects=registered, authority_root=authority)
    assert result["readable"]
    assert result["content"] == "review text\n"


@pytestmark_posix
@pytest.mark.parametrize("shorthand", ["~", "~fixture"])
def test_library_home_shorthand_still_requires_exact_browse_grant(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, shorthand: str,
) -> None:
    import pwd

    root = tmp_path.resolve()
    home = root / "local home"
    folder = home / "Library notes"
    folder.mkdir(parents=True)
    note = folder / "Résumé [draft].md"
    note.write_text("review text\n", encoding="utf-8")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.setattr(library, "account_home", lambda: home)

    def lookup(name: str) -> SimpleNamespace:
        assert name == "fixture"
        return SimpleNamespace(pw_dir=str(home))

    monkeypatch.setattr(pwd, "getpwnam", lookup)
    selected_folder = f"{shorthand}/{folder.name}"
    selected_note = f"{selected_folder}/{note.name}"
    authority = root / "authority"
    preview = library.preview_root_authorization(selected_folder, scope_kind="chosen_folder")
    assert preview["resolved_path"] == str(folder)
    assert (preview["root_device"], preview["root_inode"]) == (
        folder.stat().st_dev, folder.stat().st_ino,
    )
    with pytest.raises(library.LibraryRootAuthorizationRequired):
        library.open_document_path(selected_note, projects=[], authority_root=authority)
    library.authorize_root(
        selected_folder, scope_kind="chosen_folder", actor="fixture",
        preview_sha256=preview["preview_sha256"], confirmation=preview["confirmation"],
        authority_root=authority,
    )
    opened = library.open_document_path(selected_note, projects=[], authority_root=authority)
    view = library.read_document(opened["document_id"], projects=[], authority_root=authority)
    assert view["readable"] and view["content"] == "review text\n"


@pytestmark_posix
@pytest.mark.parametrize("path_fallback", [False, True], ids=["native", "path-fallback"])
def test_library_can_traverse_search_only_ancestor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, path_fallback: bool,
) -> None:
    search = getattr(os, "O_SEARCH", None)
    path_only = getattr(os, "O_PATH", None)
    if os.geteuid() == 0 or (search is None and path_only is None):
        pytest.skip("requires a non-root user and a search-only directory descriptor")
    if path_fallback:
        if path_only is not None and search is None:
            pytest.skip("native case already exercises O_PATH")
        if path_only is None:
            # Select the O_PATH branch using the host's real search-only
            # descriptor. Native O_PATH behavior is exercised on Linux.
            monkeypatch.setattr(os, "O_PATH", search, raising=False)
        monkeypatch.delattr(os, "O_SEARCH")

    root = tmp_path.resolve()
    ancestor = root / "search only"
    folder = ancestor / "Library"
    folder.mkdir(parents=True)
    note = folder / "draft.md"
    note.write_text("review text\n", encoding="utf-8")
    ancestor.chmod(0o100)
    try:
        with pytest.raises(PermissionError):
            os.listdir(ancestor)
        preview = library.preview_root_authorization(folder, scope_kind="chosen_folder", home=root)
        assert preview["resolved_path"] == str(folder)
        assert preview["root_inode"] == folder.stat().st_ino
        registered = [RegisteredProject("fixture", "fixture", "Fixture", folder)]
        authority = root / "authority"
        opened = library.open_document_path(note, projects=registered, authority_root=authority)
        result = library.read_document(
            opened["document_id"], projects=registered, authority_root=authority,
        )
        assert result["readable"]
        assert result["content"] == "review text\n"
    finally:
        ancestor.chmod(0o700)


@pytestmark_posix
def test_document_reads_refuse_local_aliases_to_fixture_files(tmp_path: Path) -> None:
    root = tmp_path.resolve()
    folder = root / "Local folder"
    folder.mkdir()
    (folder / "draft.md").write_text("disposable text\n")
    alias = root / "Alternative name"
    alias.symlink_to(folder, target_is_directory=True)
    with pytest.raises(viewer.ExplicitDocumentViewError, match="unavailable"):
        viewer.view_document_path(alias / "draft.md")
    with pytest.raises(library.DocumentLibraryError, match="symbolic link"):
        library.preview_root_authorization(alias, scope_kind="chosen_folder", home=root)
    with pytest.raises(library.DocumentLibraryError, match="symbolic link"):
        library.open_document_path(alias / "draft.md", projects=[], authority_root=root / "authority")
    assert not (root / "authority").exists()
