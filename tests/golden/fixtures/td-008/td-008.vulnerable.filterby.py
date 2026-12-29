from flask import request

from models import Project, db


def rename_project():
    # ❌ BOUNDED OBSERVATION: SQLAlchemy filter_by on a request-derived id —
    # tenant scope is not established by the matched expression.
    project = db.session.query(Project).filter_by(id=request.json["id"]).one()
    project.name = request.json["name"]
    db.session.commit()
    return project
