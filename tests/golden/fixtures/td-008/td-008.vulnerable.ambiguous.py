from models import Project


def process_import_event(event: dict):
    # ❌ BOUNDED OBSERVATION: internal execution does not independently
    # establish caller authority — retained as an investigation.
    project = Project.objects.get(id=event["project_id"])
    return project.name
