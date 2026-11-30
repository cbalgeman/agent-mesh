"""Explicit private operator configuration; never inferred from a project.

Writing this file is an activation action. This loader creates no configuration,
chooses no destination and never falls back to a repository/default sender.
"""

from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat

from .payload import FeedbackError
from .store import Destination, DraftStore

CONFIG_SCHEMA = "agent-mesh.product-feedback.configuration.v1"
NOTICE_REVISION = "account-free-github-feedback-v2"


@dataclass(frozen=True)
class FeedbackConfiguration:
    directory: Path
    destination: Destination
    human_actor: str
    operator: str

    def open_store(self) -> DraftStore:
        store = DraftStore(self.directory / "drafts")
        store.purge()
        return store


def default_configuration_path() -> Path:
    return Path.home() / ".config" / "agent-mesh" / "product-feedback" / "configuration.json"


def load_configuration(path: Path | None = None) -> FeedbackConfiguration | None:
    path = default_configuration_path() if path is None else Path(path)
    if not path.exists() and not path.is_symlink():
        return None
    try:
        if path.is_symlink() or path.parent.is_symlink():
            raise FeedbackError("unsafe_feedback_configuration")
        info = path.parent.stat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) & 0o077):
            raise FeedbackError("unsafe_feedback_configuration")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 4096
                    or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077):
                raise FeedbackError("unsafe_feedback_configuration")
            raw = os.read(fd, 4097)
        finally:
            os.close(fd)
        if len(raw) > 4096:
            raise FeedbackError("invalid_feedback_configuration")
        def unique(pairs):
            obj = {}
            for key, value in pairs:
                if key in obj:
                    raise FeedbackError("invalid_feedback_configuration")
                obj[key] = value
            return obj
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
        if type(value) is not dict or set(value) != {
            "schema", "enabled", "destination", "human_actor", "operator", "binding_key"
        }:
            raise FeedbackError("invalid_feedback_configuration")
        if value["schema"] != CONFIG_SCHEMA or type(value["enabled"]) is not bool:
            raise FeedbackError("invalid_feedback_configuration")
        if (type(value["human_actor"]) is not str
                or re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", value["human_actor"]) is None):
            raise FeedbackError("invalid_feedback_configuration")
        if (type(value["operator"]) is not str or not value["operator"].strip()
                or len(value["operator"]) > 120
                or any(ord(c) < 32 for c in value["operator"])):
            raise FeedbackError("invalid_feedback_configuration")
        if (type(value["binding_key"]) is not str
                or re.fullmatch(r"[0-9a-f]{64}", value["binding_key"]) is None):
            raise FeedbackError("invalid_feedback_configuration")
        # A plain digest of actor/operator fields would be a low-entropy guessing
        # oracle in the preview. The private installation key blinds the binding.
        revision = hmac.new(bytes.fromhex(value["binding_key"]),
                            b"agent-mesh.feedback.configuration.v1\0" + raw,
                            hashlib.sha256).hexdigest()
        destination = Destination(value["destination"], revision, NOTICE_REVISION)
        if not value["enabled"]:
            return None
        return FeedbackConfiguration(path.parent, destination, value["human_actor"], value["operator"])
    except FeedbackError:
        raise
    except (OSError, UnicodeError, ValueError, TypeError, RecursionError):
        raise FeedbackError("invalid_feedback_configuration") from None
