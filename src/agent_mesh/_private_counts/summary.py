"""Count selected supported text at a caller-owned read-only SQLite snapshot.

This is an offline read primitive, not a route, authenticator, or live census.
The caller supplies the authorized selection and starts a fresh read transaction.
"""
import os
import sqlite3

from agent_mesh import document_library as library


def selected_count(db, project):
    """Return an integer (including zero), or None if coverage cannot be proved."""
    try:
        if not db.in_transaction or db.execute("PRAGMA query_only").fetchone()[0] != 1:
            return None
        grant = db.execute("""
            SELECT r.root_id, r.scan_generation, r.root_device, r.root_inode
            FROM root_grants r JOIN library_generation_coverage c
              USING (root_id, root_device, root_inode, authority_revision, scan_generation)
            WHERE r.scope_kind='project' AND r.project_id=? AND r.resolved_path=?
              AND r.status='active' AND r.browse_enabled=1 AND r.index_enabled=1
              AND r.scan_generation>0 AND r.scan_state='complete' AND r.last_error=''
              AND c.unknown=0 AND c.sealed=1 AND NOT EXISTS (
                SELECT 1 FROM scan_queue q WHERE q.root_id=r.root_id)
        """, (project.id, str(project.root))).fetchone()
        if grant is None:
            return None
        root_id, generation, device, inode = grant
        binding = {"root_device": device, "root_inode": inode}
        fd = library._open_root_directory(project.root)
        try:
            library._verify_root_binding(project.root, fd, binding)
            suffixes = tuple(library.SUPPORTED_SUFFIXES)
            marks = ",".join("?" for _ in suffixes)
            total, covered = db.execute(f"""
                WITH filed(doc_id) AS (
                    SELECT doc_id FROM document_project_pins WHERE project_id=?
                    UNION
                    SELECT l.doc_id FROM document_locations l WHERE l.root_id=?
                      AND NOT EXISTS (SELECT 1 FROM document_project_pins p WHERE p.doc_id=l.doc_id)
                )
                SELECT count(*), count(*) FILTER (WHERE EXISTS (
                    SELECT 1 FROM document_locations l WHERE l.doc_id=d.doc_id AND l.root_id=?
                      AND l.seen_generation=? AND l.availability='current' AND l.admission_state='current'
                ))
                FROM filed JOIN documents d USING (doc_id) WHERE d.suffix IN ({marks})
            """, (project.id, root_id, root_id, generation, *suffixes)).fetchone()
            library._verify_root_binding(project.root, fd, binding)
            return total if total == covered else None
        finally:
            os.close(fd)
    except (OSError, sqlite3.Error, library.DocumentLibraryError):
        return None
