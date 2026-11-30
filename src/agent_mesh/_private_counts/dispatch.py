"""Staged OFFLINE one-shot local read and synthetic HTTP acceptance candidate.

An authorized operator invocation explicitly selects the registered root, store
and recipient. The recipient selects a queue, not the operator's identity.
No per-human authentication, production integration or live-runtime evidence is
claimed. HTTP retains its own token/lease authority; local execution invents no
HTTP guard or lease. Replay is :memory: only; persistent repair is forbidden.
"""
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import stat
import sys
import time
import tomllib
from urllib.parse import parse_qs

from agent_mesh.config import STORE_ID_RE, load_config
from agent_mesh.core.cross_project_messages import resolve_registered_project_authority
from agent_mesh.project_registry import read_project_registry_snapshot
from agent_mesh.store.read_model import capture_event_snapshot, open_read_model


from . import counts

ROUTE = '/api/attention/counts'


@dataclass(frozen=True)
class Subject:
    """Explicit operator selection; immutable, not identity or authorization proof."""

    project_root: Path
    store_id: str
    recipient: str


def subject_from_args(argv):
    """Capture an already authorized invocation, without opening source data.

    Only exact, separate long options are accepted. No defaults, aliases,
    duplicate keys, help side channel, environment selection or path expansion.
    This captures what was selected, not proof of who authorized the invocation.
    The shared reader subsequently validates registered root/store/membership.
    """
    if type(argv) not in (list, tuple) or len(argv) != 6:
        raise _Denied()
    expected = {'--project-root', '--store-id', '--recipient'}
    values = {}
    for index in range(0, len(argv), 2):
        key, value = argv[index:index + 2]
        if (type(key) is not str or key not in expected or key in values
                or type(value) is not str or not value or value.startswith('--')):
            raise _Denied()
        values[key] = value
    if set(values) != expected:
        raise _Denied()
    root = Path(values['--project-root'])
    if (not root.is_absolute() or str(root) != values['--project-root']
            or '..' in root.parts or not STORE_ID_RE.fullmatch(values['--store-id'])):
        raise _Denied()
    return Subject(root, values['--store-id'], values['--recipient'])


@dataclass(frozen=True)
class Limits:
    seconds: float = 2.0
    max_registry_entries: int = 64
    max_registry_bytes: int = 262144
    max_event_bytes: int = 2097152
    max_events: int = 1000
    max_config_bytes: int = 65536
    count_budget: object = field(default_factory=counts.Budget)


class _Denied(ValueError):
    pass


class _Changed(ValueError):
    pass


def _failure(status):
    return json.loads(counts._failure(status))


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _read_config_pin(root, maximum):
    # Do not follow a replaced root/agent directory/config into another store.
    if not root.is_absolute() or root != root.resolve():
        raise _Denied()
    directories = (root, root / '.agent-mesh')
    directory_ids = []
    for path in directories:
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise _Denied()
        directory_ids.append((info.st_dev, info.st_ino))
    path = directories[1] / 'config.toml'
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_size > maximum:
            raise ValueError()
        with os.fdopen(descriptor, 'rb', closefd=False) as handle:
            data = handle.read(maximum + 1)
        after = os.fstat(descriptor)
        if (len(data) > maximum or _identity(before) != _identity(after)
                or _identity(after) != _identity(path.lstat())):
            raise _Changed()
    finally:
        os.close(descriptor)
    raw = tomllib.loads(data.decode('utf-8'))
    # Explicit existing identity and approval population; never legacy defaults.
    project = raw.get('project', {})
    if (raw.get('schema_version') not in (1, 2)
            or not all(project.get(key) for key in ('store_id', 'key', 'timezone'))
            or not raw.get('decision_approval', {}).get('human_approvers')):
        raise ValueError()
    return (tuple(directory_ids), _identity(after), hashlib.sha256(data).hexdigest())


class AttentionRead:
    """Shared bounded this-project/default-ranked acquisition for one selection."""

    def __init__(self, subject, limits=Limits()):
        self.subject, self.limits = subject, limits

    def __call__(self, query, *, revalidate, _witness=None):
        subject = self.subject
        try:
            if type(query) is not str or len(query) > 1024:
                raise _Denied()
            params = parse_qs(query, keep_blank_values=True, strict_parsing=True,
                              max_num_fields=3, errors='strict')
            expected = dict(repo=[subject.store_id],
                            recipient=[subject.recipient], scope=['this'])
            if params != expected:
                raise _Denied()
        except Exception:
            return _failure('denied')
        return self._acquire(subject, revalidate=revalidate, witness=_witness)

    def local(self):
        """Direct local snapshot evidence, not Workbench live-runtime evidence.

        Invocation authorization belongs to the operator/calling task. There is
        no HTTP request here and no fabricated token, guard, lease or callback.
        """
        return self._acquire(self.subject, revalidate=None)

    @contextmanager
    def prepare(self, query, *, revalidate):
        # One request owns this witness; never put mutable per-call state on the
        # shared reader. A witness is captured by the ORIGINAL count acquisition.
        witness = []
        payload = self(query, revalidate=revalidate, _witness=witness)
        original = json.dumps(payload, separators=(',', ':'))

        def finalize():
            if len(witness) != 1:
                return _failure('incomplete') if payload.get('status') in {'complete', 'bounded'} else json.loads(original)
            try:
                witness[0]()
                return json.loads(original)
            except _Denied:
                return _failure('denied')
            except _Changed:
                return _failure('stale')
            except Exception:
                return _failure('incomplete')

        class Prepared:
            pass
        prepared = Prepared()
        prepared.payload = json.loads(original)
        prepared.finalize = finalize
        yield prepared

    def _acquire(self, subject, *, revalidate, witness=None):
        try:
            limits = self.limits
            if (type(limits.seconds) not in (int, float)
                    or not math.isfinite(limits.seconds) or limits.seconds <= 0):
                raise ValueError()
            for value in (limits.max_registry_entries, limits.max_registry_bytes,
                          limits.max_event_bytes, limits.max_events, limits.max_config_bytes):
                if type(value) is not int or value <= 0:
                    raise ValueError()
            deadline = time.monotonic() + limits.seconds
            root = Path(subject.project_root)
            if revalidate is not None and not revalidate():
                raise _Changed()

            def authority():
                registry = read_project_registry_snapshot(
                    max_entries=limits.max_registry_entries,
                    max_bytes=limits.max_registry_bytes, deadline=deadline)
                entries = [entry for entry in registry.entries if entry.id == subject.store_id]
                if len(entries) != 1 or entries[0].root != root:
                    raise _Denied()
                # Argv roots are not trusted: exact bounded registry matching
                # comes first, then a bounded pin BEFORE resolver config reads.
                config_pin = _read_config_pin(root, limits.max_config_bytes)
                resolved = resolve_registered_project_authority(
                    subject.store_id, deadline=deadline,
                    max_entries=limits.max_registry_entries,
                    max_bytes=limits.max_registry_bytes,
                    expected_store_id=subject.store_id,
                    expected_entry_revision_sha256=entries[0].revision_sha256)
                if resolved.status != 'resolved' or resolved.project.project_root != root:
                    raise _Denied()
                if config_pin != _read_config_pin(root, limits.max_config_bytes):
                    raise _Changed()
                return resolved.project, config_pin, (_identity(registry.path.lstat()), registry.revision_sha256)

            selected, pin, registry_pin = authority()
            config = load_config(root)
            if (config.project_root != root or config.store_id != subject.store_id
                    or self.subject != subject
                    or subject.recipient not in config.participants):
                raise _Denied()
            if config.decision_approval_authority_mode != 'explicit_human_approvers':
                raise ValueError()
            # Pin before and after all helper reads, rather than trust a stale config.
            if pin != _read_config_pin(root, limits.max_config_bytes):
                raise _Changed()
            event_info = config.events_path.lstat()
            if not stat.S_ISREG(event_info.st_mode):
                raise ValueError()
            event_pin = _identity(event_info)
            kwargs = dict(max_bytes=limits.max_event_bytes, max_events=limits.max_events,
                          deadline_monotonic=deadline)
            with open_read_model(config, **kwargs) as snapshot:
                if (snapshot.freshness != 'current'
                        or (revalidate is not None and not revalidate())):
                    raise _Changed()
                boundary = counts.Boundary(
                    store_id=subject.store_id, recipient=subject.recipient,
                    event_seq=snapshot.event_seq,
                    source_log_sha256=snapshot.source_log_sha256,
                    as_of_utc=datetime.now(timezone.utc).isoformat(),
                    authority='qualified', freshness='current', coverage_complete=True)
                wire = counts.produce(snapshot.conn, boundary=boundary,
                                      records=snapshot.records,
                                      approval_identities=config.decision_approval_identities,
                                      budget=limits.count_budget)
                # Reacquire bounded canonical bytes; appended/replaced logs, registry,
                # config, roots, request authority and freshness all invalidate counts.
                def recheck_original_acquisition():
                    # Re-read bounded canonical bytes, not counts or a new
                    # boundary. The initial digest/sequence/file identity and
                    # registry/config selection remain the sole count witness.
                    current = capture_event_snapshot(config, **kwargs)
                    if (self.subject != subject or authority() != (selected, pin, registry_pin)
                            or pin != _read_config_pin(root, limits.max_config_bytes)
                            or event_pin != _identity(config.events_path.lstat())
                            or current.source_log_sha256 != snapshot.source_log_sha256
                            or current.event_seq != snapshot.event_seq
                            or time.monotonic() >= deadline
                            or (revalidate is not None and not revalidate())):
                        raise _Changed()
                recheck_original_acquisition()
                if witness is not None:
                    witness.append(recheck_original_acquisition)
                return json.loads(wire)
        except _Denied:
            return _failure('denied')
        except _Changed:
            return _failure('stale')
        except Exception:
            return _failure('incomplete')




def main(argv=None):
    """One authorized, explicitly selected local read; fixed sanitized refusals."""
    try:
        subject = subject_from_args(sys.argv[1:] if argv is None else argv)
    except Exception:
        result = _failure('denied')
    else:
        result = AttentionRead(subject).local()
    # Reader envelopes are bounded counts/revisions only; never echo parser
    # inputs, root paths, source contents or exception diagnostics.
    sys.stdout.write(json.dumps(result, ensure_ascii=False, separators=(',', ':')) + '\n')
    if result['status'] in {'complete', 'bounded'}:
        return 0
    return 2 if result['status'] == 'denied' else 1


if __name__ == '__main__':
    raise SystemExit(main())
