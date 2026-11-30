"""Server-side selection for the staged project-only Library counts route."""
from dataclasses import dataclass
from pathlib import Path
import time

from agent_mesh.core.cross_project_messages import resolve_registered_project_authority
from agent_mesh.document_library import document_library_root
from agent_mesh.project_registry import RegisteredProject, _bounded_registry_read
from agent_mesh.project_registry import read_project_registry_snapshot

from .reader import LibraryRead


@dataclass(frozen=True)
class SelectedLibraryRoute:
    """Constructor inputs come from operator-selected setup, never a query path."""

    project: RegisteredProject
    authority_root: Path

    def _selection(self, deadline):
        limits = dict(deadline=deadline, max_entries=64, max_bytes=262144)
        registry = read_project_registry_snapshot(**limits)
        matches = [entry for entry in registry.entries if entry.id == self.project.id]
        if len(matches) != 1 or matches[0].root != self.project.root:
            raise ValueError("selection not registered")
        config_path = self.project.root / ".agent-mesh/config.toml"
        config = _bounded_registry_read(config_path, maximum=65536)
        if not config.payload:
            raise ValueError("missing configuration")
        authority = resolve_registered_project_authority(
            self.project.id, expected_store_id=self.project.id,
            expected_entry_revision_sha256=matches[0].revision_sha256, **limits,
        )
        if (authority.status != "resolved" or authority.project.project_root != self.project.root
                or authority.registry_revision_sha256 != registry.revision_sha256
                or _bounded_registry_read(config_path, maximum=65536) != config
                or time.monotonic() >= deadline):
            raise ValueError("unstable selection")
        return authority.project, config, config_path.lstat().st_ctime_ns, registry.path.lstat().st_ctime_ns

    def prepare(self, query):
        # A fresh witness belongs to one request. LibraryRead checks the exact
        # selector before using this callback or opening the server-owned DB.
        deadline = time.monotonic() + 2
        initial = None

        def selection_current():
            nonlocal initial
            selection = self._selection(deadline)
            if initial is None:
                initial = selection
            return selection == initial

        database = document_library_root(self.authority_root) / "library.sqlite3"
        return LibraryRead(self.project, database, selection_current).prepare(query)
