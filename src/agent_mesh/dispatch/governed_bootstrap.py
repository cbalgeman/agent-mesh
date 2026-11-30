"""Disabled host seam for D034's source-only child.

No callers are wired to this seam. The command builder neither starts a provider
nor writes/repairs attempts. BOOTSTRAP is fixed program text, not a disk script;
its source is included in the child's implementation identity. The spawning host,
interpreter and stdlib remain the explicitly documented trust boundary.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any


# Keep all child code inside this literal: no imports from the hosting package.
# SOURCE embeds this literal so the child hashes the actual complete -c program.
_PROGRAM = r'''
import sys
import time

started = time.monotonic()
import base64
import csv
import hashlib
import importlib.abc
import importlib.machinery
import importlib.metadata
import importlib.util
import io
import json
import os
import re
import signal
import stat
from email.parser import BytesParser

MAX_FILES = 2048
MAX_BYTES = 64 * 1024 * 1024
MAX_METADATA = 1024 * 1024
MAX_INPUT = 1024 * 1024
request = {}
total_bytes = 0

class Denied(Exception):
    pass

def deadline_expired(signum, frame):
    raise Denied("verification_deadline")

def check(condition, reason):
    if not condition:
        raise Denied(reason)
    if time.monotonic() - started > 5:
        raise Denied("verification_deadline")

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")

def digest(schema, value):
    return hashlib.sha256(schema.encode() + b"\0" + canonical(value)).hexdigest()

def package_name(name):
    return name == "agent_mesh" or name.startswith("agent_mesh.")

def identifier(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,200}", value)

def default_finders():
    expected = (importlib.machinery.BuiltinImporter, importlib.machinery.FrozenImporter,
                importlib.machinery.PathFinder)
    return len(sys.meta_path) == len(expected) and all(
        actual is wanted for actual, wanted in zip(sys.meta_path, expected))

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Denied("duplicate_json_key")
        result[key] = value
    return result

def invalid_constant(value):
    raise Denied("nonfinite_json")

def decode_json(data):
    return json.loads(data, object_pairs_hook=unique_object, parse_constant=invalid_constant)

def diagnostic(reason):
    run = request.get("run_id")
    attempt = request.get("attempt_id")
    # Invalid identifiers are never reflected verbatim or allowed to inflate IPC.
    run = run if identifier(run) else None
    attempt = attempt if identifier(attempt) else None
    value = {"schema": "agent-mesh.governed-startup-denial.v1",
             "code": "capability_denied", "reason": reason,
             "run_id": run, "attempt_id": attempt,
             "left_unrepaired": attempt is not None,
             "recovery": ("Recover with the frozen implementation identity, or use "
                          "the separately authorized cancel/expiry path."
                          if attempt is not None else None)}
    output = canonical(value) + b"\n"
    if len(output) > 4096:
        raise SystemExit(71)
    sys.stdout.buffer.write(output)
    sys.stdout.buffer.flush()

def parts(path):
    check(isinstance(path, str) and path and "\\" not in path and "\0" not in path,
          "unsafe_record_path")
    result = path.split("/")
    check(not any(p in ("", ".", "..") for p in result), "unsafe_record_path")
    check(len(result) <= 64, "path_depth")
    return result

def open_at(root_fd, path, directory=False):
    components = parts(path)
    parent = os.dup(root_fd)
    try:
        for component in components[:-1]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                            dir_fd=parent)
            os.close(parent)
            parent = child
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        if directory:
            flags |= os.O_DIRECTORY
        fd = os.open(components[-1], flags, dir_fd=parent)
        mode = os.fstat(fd).st_mode
        if not (stat.S_ISDIR(mode) if directory else stat.S_ISREG(mode)):
            os.close(fd)
            raise Denied("non_regular_file")
        return fd
    finally:
        os.close(parent)

def read_at(root_fd, path, maximum, count=False):
    global total_bytes
    fd = open_at(root_fd, path)
    try:
        before = os.fstat(fd)
        check(before.st_size <= maximum, "byte_limit")
        if count:
            check(total_bytes + before.st_size <= MAX_BYTES, "byte_limit")
        data = bytearray()
        while True:
            check(True, "verification_deadline")
            chunk = os.read(fd, min(65536, maximum + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
            check(len(data) <= maximum, "byte_limit")
        after = os.fstat(fd)
        check((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns,
               before.st_ctime_ns) ==
              (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
               after.st_ctime_ns), "file_changed_during_read")
        if count:
            total_bytes += len(data)
            check(total_bytes <= MAX_BYTES, "byte_limit")
        return bytes(data)
    finally:
        os.close(fd)

def executable_digest(executable):
    # The package's 64 MiB limit excludes the interpreter. Stream the latter with
    # its own 256 MiB ceiling under the same verification deadline.
    parent = os.open(os.path.dirname(executable), os.O_RDONLY | os.O_DIRECTORY)
    try:
        fd = open_at(parent, os.path.basename(executable))
        try:
            before = os.fstat(fd)
            check(before.st_size <= 256 * 1024 * 1024, "executable_byte_limit")
            hashed = hashlib.sha256()
            size = 0
            while True:
                check(True, "verification_deadline")
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                size += len(chunk)
                check(size <= 256 * 1024 * 1024, "executable_byte_limit")
                hashed.update(chunk)
            after = os.fstat(fd)
            check((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns,
                   before.st_ctime_ns) ==
                  (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
                   after.st_ctime_ns), "executable_changed_during_read")
            return hashed.hexdigest()
        finally:
            os.close(fd)
    finally:
        os.close(parent)

def disk_files(root_fd):
    found = set()
    entries = 0
    def walk(fd, prefix, depth):
        nonlocal entries
        check(depth <= 64, "path_depth")
        with os.scandir(fd) as iterator:
            for entry in iterator:
                entries += 1
                check(entries <= MAX_FILES * 2, "file_limit")
                path = prefix + "/" + entry.name
                mode = entry.stat(follow_symlinks=False).st_mode
                if stat.S_ISDIR(mode):
                    child = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY |
                                    os.O_NOFOLLOW, dir_fd=fd)
                    try:
                        walk(child, path, depth + 1)
                    finally:
                        os.close(child)
                else:
                    check(stat.S_ISREG(mode), "non_regular_file")
                    found.add(path)
                    check(len(found) <= MAX_FILES, "file_limit")
    fd = open_at(root_fd, "agent_mesh", directory=True)
    try:
        walk(fd, "agent_mesh", 0)
    finally:
        os.close(fd)
    return found

def verify(root):
    root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        # Discover only within the supplied directory. No global metadata search,
        # no .pth processing, and no package import to discover its installation.
        candidates = []
        with os.scandir(root_fd) as entries:
            for number, entry in enumerate(entries):
                check(number < 8192, "distribution_directory_limit")
                if re.fullmatch(r"my[-_]agent[-_]mesh-.+\.dist-info", entry.name,
                                re.IGNORECASE):
                    candidates.append(entry.name)
        check(len(candidates) == 1, "distribution_not_unique")
        info = candidates[0]
        metadata_bytes = read_at(root_fd, info + "/METADATA", MAX_METADATA)
        metadata = BytesParser().parsebytes(metadata_bytes)
        check(len(metadata.get_all("Name", [])) == 1 and
              re.sub(r"[-_.]+", "-", metadata["Name"]).lower() == "my-agent-mesh",
              "distribution_name")
        check(len(metadata.get_all("Version", [])) == 1, "distribution_version")
        version = metadata["Version"]
        check(isinstance(version, str) and 0 < len(version) <= 100,
              "distribution_version")
        # importlib.metadata locates the exact distribution, but bounded no-follow
        # reads above/below own the trusted metadata bytes (not read_text()).
        distribution = importlib.metadata.Distribution.at(os.path.join(root, info))
        check(os.path.realpath(distribution.locate_file("")) == root,
              "distribution_location")
        read_at(root_fd, info + "/WHEEL", MAX_METADATA)
        try:
            direct = read_at(root_fd, info + "/direct_url.json", MAX_METADATA)
        except FileNotFoundError:
            pass
        else:
            direct = decode_json(direct)
            check(isinstance(direct, dict), "invalid_direct_url")
            directory = direct.get("dir_info", {})
            check(isinstance(directory, dict), "invalid_direct_url")
            check(directory.get("editable", False) is False, "editable_install_unsupported")
        record = read_at(root_fd, info + "/RECORD", MAX_METADATA).decode("utf-8")
        rows = csv.reader(io.StringIO(record, newline=""), strict=True)
        listed = set()
        seen = set()
        sources = {}
        manifest = []
        caches = []
        for index, row in enumerate(rows):
            check(index < 8192 and len(row) == 3, "invalid_record")
            path, hash_value, size_value = row
            check(path not in seen, "duplicate_record_path")
            seen.add(path)
            # Wheel metadata and pip's ../bin console scripts are not package code.
            # Any alternate route naming the package is refused, never normalized.
            if not path.startswith("agent_mesh/"):
                check("agent_mesh" not in path.replace("\\", "/").split("/"),
                      "unsafe_record_path")
                continue
            components = parts(path)
            listed.add(path)
            check(len(listed) <= MAX_FILES, "file_limit")
            if path.endswith(".py"):
                check("__pycache__" not in components and
                      re.fullmatch(r"sha256=[A-Za-z0-9_-]{43}", hash_value) is not None and
                      re.fullmatch(r"0|[1-9][0-9]{0,9}", size_value) is not None,
                      "invalid_source_record")
                content = read_at(root_fd, path, MAX_BYTES, count=True)
                hashed = hashlib.sha256(content)
                expected = base64.urlsafe_b64encode(hashed.digest()).rstrip(b"=").decode()
                check(hash_value == "sha256=" + expected and len(content) == int(size_value),
                      "source_record_mismatch")
                package = path.endswith("/__init__.py")
                name = (path[:-12] if package else path[:-3]).replace("/", ".")
                check(all(p.isidentifier() for p in name.split(".")) and name not in sources,
                      "ambiguous_module")
                sources[name] = (content, os.path.join(root, path), package)
                manifest.append([path, hashed.hexdigest(), len(content)])
            elif (path.endswith(".pyc") and len(components) >= 3 and
                  components[-2] == "__pycache__" and hash_value == ""):
                caches.append(path)
            else:
                raise Denied("unsupported_package_file")
        check("agent_mesh" in sources and sources["agent_mesh"][2], "missing_package")
        for name in sources:
            parent = name.rpartition(".")[0]
            check(not parent or (parent in sources and sources[parent][2]),
                  "namespace_package_unsupported")
        for cache in caches:
            parent, filename = cache.rsplit("/__pycache__/", 1)
            stem = filename.split(".")[0]
            check(parent + "/" + stem + ".py" in listed, "sourceless_cache")
        check(disk_files(root_fd) == listed, "unlisted_package_file")
        # All path descriptors are closed before the package receives control.
        return version, sources, sorted(manifest)
    finally:
        os.close(root_fd)

def bootstrap():
    global request
    previous_alarm_handler = signal.getsignal(signal.SIGALRM)
    signal.signal(signal.SIGALRM, deadline_expired)
    signal.setitimer(signal.ITIMER_REAL, max(0.000001, 5 - (time.monotonic() - started)))
    data = sys.stdin.buffer.read(MAX_INPUT + 1)
    check(len(data) <= MAX_INPUT, "input_limit")
    request = decode_json(data)
    check(isinstance(request, dict), "invalid_input")
    check(set(request) == {"schema", "run_id", "attempt_id",
                           "expected_identity_sha256", "parameters"}, "invalid_input")
    check(request["schema"] == "agent-mesh.governed-bootstrap-input.v1" and
          identifier(request["run_id"]) and
          (request["attempt_id"] is None or identifier(request["attempt_id"])) and
          isinstance(request["parameters"], dict), "invalid_input")
    expected = request["expected_identity_sha256"]
    check(expected is None or (isinstance(expected, str) and
          re.fullmatch(r"[0-9a-f]{64}", expected)), "invalid_expected_identity")
    check(request["attempt_id"] is None or expected is not None,
          "existing_attempt_requires_identity")
    check(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode,
          "unsafe_interpreter_flags")
    check(default_finders(), "unexpected_finder")
    check(not any(package_name(n) for n in sys.modules), "package_already_imported")
    check(len(sys.argv) == 2 and os.path.isabs(sys.argv[1]), "invalid_distribution_directory")
    root = os.path.realpath(sys.argv[1])
    version, sources, manifest = verify(root)
    executable = os.path.realpath(sys.executable)
    python_digest = executable_digest(executable)
    program = "SOURCE = " + repr(SOURCE) + "\n" + SOURCE
    identity = {"schema": "agent-mesh.implementation-identity.v1",
                "distribution": "my-agent-mesh", "version": version, "install_kind": "wheel",
                "package_record_sha256": digest("agent-mesh.package-record.v2", manifest),
                "package_file_count": len(manifest),
                "python_implementation": sys.implementation.name,
                "python_version": ".".join(map(str, sys.version_info[:3])),
                "python_executable_sha256": python_digest,
                "bootstrap_sha256": hashlib.sha256(program.encode()).hexdigest(),
                "bytecode_policy": "source_only_never_read_cache"}
    identity_digest = digest(identity["schema"], identity)
    check(expected is None or expected == identity_digest, "implementation_identity_mismatch")
    check(default_finders(), "unexpected_finder")
    check(not any(package_name(n) for n in sys.modules), "package_already_imported")
    loaded = {}

    class VerifiedLoader(importlib.abc.MetaPathFinder, importlib.abc.Loader):
        def find_spec(self, fullname, path=None, target=None):
            if not package_name(fullname):
                return None
            if not sys.meta_path or sys.meta_path[0] is not self or fullname not in sources:
                raise ImportError("unverified package import")
            return importlib.util.spec_from_loader(fullname, self,
                                                   is_package=sources[fullname][2])

        def create_module(self, spec):
            return None

        def exec_module(self, module):
            if not sys.meta_path or sys.meta_path[0] is not self:
                raise ImportError("verified finder displaced")
            content, path, package = sources[module.__name__]
            module.__file__ = path
            module.__governed_context__ = context
            if package:
                module.__path__ = []
            loaded[module.__name__] = module
            exec(compile(content, path, "exec", dont_inherit=True), module.__dict__)

    loader = VerifiedLoader()

    class Context:
        def attest(self, expected=None):
            if not sys.meta_path or sys.meta_path[0] is not loader:
                raise RuntimeError("capability_denied")
            for name, module in tuple(sys.modules.items()):
                if package_name(name) and (
                    module is None or loaded.get(name) is not module or
                    getattr(module, "__loader__", None) is not loader or
                    getattr(getattr(module, "__spec__", None), "loader", None) is not loader or
                    getattr(module, "__governed_context__", None) is not self
                ):
                    raise RuntimeError("capability_denied")
            if expected is not None and expected != identity_digest:
                raise RuntimeError("capability_denied")
            return {"implementation_identity": dict(identity),
                    "implementation_identity_sha256": identity_digest}

    context = Context()
    package_root = os.path.join(root, "agent_mesh")

    def audit(event, args):
        if event == "open":
            value = args[0]
            # No package descriptors are inherited or retained by this bootstrap.
            if isinstance(value, (str, bytes)):
                path = os.path.abspath(os.fsdecode(value))
                resolved = os.path.realpath(path)
                if (os.path.commonpath([path, package_root]) == package_root or
                    os.path.commonpath([resolved, package_root]) == package_root):
                    raise PermissionError("package disk access disabled")
        elif event == "import" and package_name(args[0]):
            if not sys.meta_path or sys.meta_path[0] is not loader:
                raise ImportError("verified finder displaced")

    sys.path.append(root)
    sys.meta_path.insert(0, loader)
    sys.dont_write_bytecode = True
    sys.addaudithook(audit)
    check(True, "verification_deadline")
    signal.setitimer(signal.ITIMER_REAL, 0)
    signal.signal(signal.SIGALRM, previous_alarm_handler)
    return context

try:
    context = bootstrap()
except Exception as error:
    signal.setitimer(signal.ITIMER_REAL, 0)
    if not isinstance(request, dict):
        request = {}
    diagnostic(str(error) if isinstance(error, Denied) else "invalid_install_or_input")
    raise SystemExit(70)

# Past this point failures are executor stop lines, never startup cleanup.
try:
    from agent_mesh.dispatch import governed_entry
    context.attest(request["expected_identity_sha256"])
    result = governed_entry.main(request["parameters"])
    context.attest(request["expected_identity_sha256"])
    output = canonical(result) + b"\n"
    if len(output) > 4096:
        raise RuntimeError("capability_denied")
    sys.stdout.buffer.write(output)
except Exception:
    sys.stdout.buffer.write(canonical({"schema": "agent-mesh.governed-entry-denial.v1",
        "code": "capability_denied", "run_id": request["run_id"],
        "attempt_id": request["attempt_id"],
        "left_unrepaired": request["attempt_id"] is not None}) + b"\n")
    raise SystemExit(72)
'''

BOOTSTRAP = "SOURCE = " + repr(_PROGRAM) + "\n" + _PROGRAM


def bootstrap_command(
    distribution_dir: str | Path,
    *,
    run_id: str,
    attempt_id: str | None = None,
    expected_identity_sha256: str | None = None,
    parameters: dict[str, Any] | None = None,
) -> tuple[list[str], bytes]:
    """Build the isolated command and closed stdin envelope; never execute it.

    Existing attempts require their frozen identity in the child even if callers
    omit it here. A denial is surfaced unchanged; hosts must not compensate.
    """
    request = {
        "schema": "agent-mesh.governed-bootstrap-input.v1",
        "run_id": run_id,
        "attempt_id": attempt_id,
        "expected_identity_sha256": expected_identity_sha256,
        "parameters": {} if parameters is None else parameters,
    }
    data = json.dumps(request, allow_nan=False, separators=(",", ":")).encode("utf-8")
    if len(data) > 1024 * 1024:
        raise ValueError("governed bootstrap input exceeds 1 MiB")
    return [sys.executable, "-I", "-S", "-B", "-c", BOOTSTRAP,
            str(Path(distribution_dir).absolute())], data
