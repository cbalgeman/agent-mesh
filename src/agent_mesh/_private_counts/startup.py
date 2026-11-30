"""Trusted startup selection for the private staged counts routes.

The operator selects one root/store and one queue recipient. A recipient is not
an authenticated identity. Request token, original acquisition, code and real
ownership checks remain in the ordinary Workbench handler and both readers.
"""
from pathlib import Path
import re

from agent_mesh.config import STORE_ID_RE
from agent_mesh.project_registry import RegisteredProject

from .dispatch import AttentionRead, Subject
from .selection import SelectedLibraryRoute
from . import readonly_vfs


def selected_readers(config, *, store_id, recipient, authority_root=None):
    """Build both guarded adapters once, before accepting HTTP requests.

    No request query, access token, configured approver or participant default
    selects the recipient. Missing native Library support is a closed Library
    failure only; it must not disable Attention or unrelated Workbench routes.
    """
    if (type(store_id) is not str or STORE_ID_RE.fullmatch(store_id) is None
            or store_id != config.store_id or type(recipient) is not str
            or re.fullmatch(r"[A-Za-z0-9_-]{1,128}", recipient) is None
            or recipient not in config.participants):
        raise ValueError("explicit counts store and participant selection is invalid")
    root = Path(config.project_root)
    if not root.is_absolute() or root != root.resolve():
        raise ValueError("counts project root is not canonical")
    project = RegisteredProject(store_id, config.project_key, config.project_name, root)
    attention = AttentionRead(Subject(root, store_id, recipient))
    library = SelectedLibraryRoute(project, authority_root)
    try:
        readonly_vfs.register()
    except (RuntimeError, OSError, ValueError):
        # No fallback to stock SQLite or build-on-request. LibraryRead checks
        # registered() and withholds counts when setup could not admit a helper.
        pass
    return {"_offline_library_read": library,
            "_offline_attention_prepare": attention.prepare}
