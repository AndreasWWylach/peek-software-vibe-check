from django.http import HttpRequest

from models import Project


def update_project_settings(request: HttpRequest):
    # ❌ BOUNDED OBSERVATION: single-id lookup; the matched expression does not
    # establish the calling authorization boundary — investigate provenance.
    project = Project.objects.get(id=request.POST["project_id"])
    project.name = request.POST["name"]
    project.save()
    return project
