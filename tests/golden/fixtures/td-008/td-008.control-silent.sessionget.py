from models import Project, db


def fetch_by_session(project_id):
    # Formerly the vulnerable shape; the unconstrained `.get(a, b)` pattern was
    # removed in Increment 1 — this must be SILENT even though the receiver is
    # literally named `db.session` (binding F02: no name inference).
    return db.session.get(Project, project_id)
