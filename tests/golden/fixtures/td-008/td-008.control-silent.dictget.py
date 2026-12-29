import json

from flask import request


def render_api_error():
    # Ordinary dictionary reads must NOT produce TD-008 observations.
    payload = request.get_json(silent=True) or {}
    error_data = json.loads(request.data or b"{}")
    msg = error_data.get("msg", "unknown error")
    detail = payload.get("detail", "")
    return {"message": msg, "detail": detail}


def render_multiline_get():
    client_capabilities = {
        "notification_settings_null": True,
        "bulk_message_deletion": False,
    }
    a = client_capabilities.get(
        "notification_settings_null", False
    )
    b = client_capabilities.get(
        "bulk_message_deletion", False
    )
    return a, b
