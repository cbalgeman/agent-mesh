"""Prepare a package-only release pair in a fresh private work directory.

Requires the build frontend and the pyproject backend in this interpreter.
The accepted sdist format deliberately excludes links, extensions other than
local PAX mtime, nonportable names, and modes other than 0644/0755 files and
0755 directories. A backend that changes this contract must be reviewed first.
"""
import argparse
import gzip
import hashlib
import importlib.metadata
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
import zlib


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_sdist(path, root):
    # Bound this package-specific operation; do not silently accept concatenated
    # tar streams, global PAX semantics, GNU extensions, or sparse encodings.
    with gzip.open(path, "rb") as stream:
        data = stream.read(128 * 1024 * 1024 + 1)
    require(len(data) <= 128 * 1024 * 1024, "sdist exceeds 128 MiB")
    require(len(data) % 512 == 0, "unaligned tar")
    offset = 0
    while offset + 512 <= len(data):
        block = data[offset:offset + 512]
        if block == bytes(512):
            require(data[offset:offset + 1024] == bytes(1024), "missing tar end blocks")
            require(not any(data[offset:]), "trailing tar content")
            break
        member = tarfile.TarInfo.frombuf(block, "ascii", "strict")
        require(member.type in (tarfile.REGTYPE, tarfile.AREGTYPE,
                                tarfile.DIRTYPE, tarfile.XHDTYPE), "unsupported tar header")
        require(member.size >= 0, "negative size")
        require(not member.linkname and not member.devmajor and not member.devminor,
                "unsupported link/device metadata")
        offset += 512 + ((member.size + 511) // 512) * 512
        require(offset <= len(data), "truncated member")
    else:
        raise ValueError("missing tar end blocks")
    rows = []
    seen = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        require(not archive.pax_headers, "global PAX metadata")
        for member in archive:
            require(set(member.pax_headers) <= {"mtime"}, "unsupported PAX metadata")
            require(member.type in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE),
                    "unsupported member type")
            name = member.name
            parts = name.split("/")
            require(name.isascii() and len(name.encode()) <= 100, "nonportable or long path")
            require(parts[0] == root and all(re.fullmatch(r"[A-Za-z0-9_.-]+", p)
                    and p not in (".", "..") and not p.endswith(".") for p in parts),
                    "noncanonical package path")
            require(all(p.split(".")[0].upper() not in
                    {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)),
                     *(f"LPT{i}" for i in range(1, 10))} for p in parts), "reserved path")
            key = name.casefold()
            require(key not in seen, "duplicate or case-alias path")
            seen[key] = member.isdir()
            require(member.mode in ((0o755,) if member.isdir() else (0o644, 0o755)),
                    "unsupported mode")
            require(not member.isdir() or member.size == 0, "directory payload")
            payload = archive.extractfile(member).read() if member.isfile() else b""
            require(len(payload) == member.size, "truncated payload")
            rows.append((name, member.type, member.mode, payload))
    require(rows and seen.get(root.casefold()) is True, "missing package root")
    for name in seen:
        parts = name.split("/")
        require(all(seen.get("/".join(parts[:i])) is True for i in range(1, len(parts))),
                "missing directory or file/directory prefix conflict")
    return sorted(rows)


def normalize(source, destination, epoch, root):
    require(type(epoch) is int and 0 <= epoch <= 0xFFFFFFFF, "invalid epoch")
    require(not destination.exists() and not destination.is_symlink(), "output already exists")
    rows = read_sdist(source, root)  # Complete validation precedes output creation.
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as output:
            temporary = Path(output.name)
            with gzip.GzipFile(filename="", fileobj=output, mode="wb", mtime=epoch) as zipped:
                with tarfile.open(fileobj=zipped, mode="w|", format=tarfile.USTAR_FORMAT) as archive:
                    for name, kind, mode, payload in rows:
                        member = tarfile.TarInfo(name)
                        member.type, member.mode, member.size = kind, mode, len(payload)
                        member.mtime = epoch
                        archive.addfile(member, io.BytesIO(payload) if payload else None)
        require(read_sdist(temporary, root) == rows, "payload/mode preservation failed")
        with tarfile.open(temporary) as archive:
            require(all((m.uid, m.gid, m.uname, m.gname, m.mtime, m.pax_headers) ==
                        (0, 0, "", "", epoch, {}) for m in archive), "metadata normalization failed")
        os.link(temporary, destination)  # Atomic, no overwrite, same filesystem.
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def one(directory, suffix):
    matches = list(directory.glob("*" + suffix))
    require(len(matches) == 1, f"expected one {suffix}")
    return matches[0]


def check_wheel(path):
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        require(len({e.filename for e in entries}) == len(entries), "duplicate wheel member")
        require(not archive.comment and all(not e.extra and not e.comment for e in entries),
                "unreviewed wheel metadata")


def public_epoch(checkout, ref):
    require(bool(ref) and bool(str(checkout)), "public checkout and ref are required")
    checkout = Path(checkout).resolve(strict=True)
    require(checkout.is_dir(), "public checkout must be a directory")

    def git(*args):
        return subprocess.run(["git", "-C", str(checkout), *args], check=True,
                              text=True, stdout=subprocess.PIPE).stdout.strip()

    # Git normally walks into parent repositories. An export nested in another
    # checkout must never silently supply that unrelated checkout's commit.
    require(Path(git("rev-parse", "--show-toplevel")).resolve() == checkout,
            "public checkout must be the exact repository root")
    commit = git("rev-parse", "--verify", "--end-of-options", ref + "^{commit}")
    require(re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit), "invalid public commit")
    value = git("show", "-s", "--format=%ct", commit, "--")
    require(re.fullmatch(r"[0-9]+", value), "invalid commit epoch")
    epoch = int(value)
    require(0 <= epoch <= 0xFFFFFFFF, "invalid commit epoch")
    return epoch, {"checkout": str(checkout), "commit": commit}


def prepare(work_parent, epoch, public_source=None):
    require(type(epoch) is int and 0 <= epoch <= 0xFFFFFFFF, "invalid epoch")
    work_parent = work_parent.resolve(strict=True)
    require(work_parent.is_dir(), "work parent must be an existing directory")
    project = __import__("tomllib").loads(Path("pyproject.toml").read_text())["project"]
    root = re.sub(r"[-_.]+", "_", project["name"]) + "-" + project["version"]
    env = {**os.environ, "SOURCE_DATE_EPOCH": str(epoch), "TZ": "UTC"}
    # mkdtemp atomically acquires a new 0700 directory. There is no arbitrary
    # caller-selected final pathname and no rename over another run's output.
    work = Path(tempfile.mkdtemp(dir=work_parent, prefix="agent-mesh-release-"))
    succeeded = False
    try:
        with tempfile.TemporaryDirectory(dir=work, prefix=".build-") as temporary:
            stage = Path(temporary)
            raw, unpacked, roundtrip = (stage / name for name in ("raw", "unpacked", "roundtrip"))
            final = work / "artifacts"
            final.mkdir()
            subprocess.run([sys.executable, "-m", "build", "--no-isolation", "--outdir", str(raw)], env=env, check=True)
            sdist, wheel = one(raw, ".tar.gz"), one(raw, ".whl")
            normalize(sdist, final / sdist.name, epoch, root)
            check_wheel(wheel)
            # Validation accepted regular files/directories only, with canonical
            # relative names. The data filter is an additional stdlib guard.
            with tarfile.open(final / sdist.name) as archive:
                archive.extractall(unpacked, filter="data")
            subprocess.run([sys.executable, "-m", "build", "--no-isolation", "--wheel",
                            "--outdir", str(roundtrip), str(unpacked / root)], env=env, check=True)
            rebuilt = one(roundtrip, ".whl")
            check_wheel(rebuilt)
            require(sha(wheel) == sha(rebuilt), "wheel roundtrip differs")
            shutil.copyfile(wheel, final / wheel.name)
            evidence = {"epoch": epoch, "python": sys.version, "executable": sys.executable,
                        "zlib": zlib.ZLIB_VERSION, "zlib_runtime": zlib.ZLIB_RUNTIME_VERSION,
                        "tools": {p: importlib.metadata.version(p) for p in ("build", "setuptools", "wheel")},
                        "artifacts": {p.name: sha(p) for p in final.iterdir()}, "roundtrip_wheel": sha(rebuilt)}
            evidence.update({"artifact_dir": str(final), "public_source": public_source})
        # No consumer receives this path until the complete pair is ready and all
        # temporary build inputs have been removed. Consumers require exit zero.
        print(json.dumps(evidence, sort_keys=True), flush=True)
        succeeded = True
        return final
    finally:
        if not succeeded:
            shutil.rmtree(work)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work-parent", type=Path, required=True)
    parser.add_argument("--public-checkout", required=True)
    parser.add_argument("--public-ref", required=True)
    args = parser.parse_args()
    try:
        epoch, origin = public_epoch(args.public_checkout, args.public_ref)
        prepare(args.work_parent, epoch, origin)
    except subprocess.CalledProcessError as error:
        raise SystemExit(error.returncode)
