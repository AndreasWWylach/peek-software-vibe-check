from flask import Flask, request

from services import NotificationService

app = Flask(__name__)


@app.route("/webhooks/mailgun", methods=["POST"])
def mailgun_notification_webhook():
    # A NON-payment notification webhook. Signature verification is not visible
    # in this handler — the rule retains the bounded observation (establish the
    # verification path) rather than asserting billing-state forgery.
    event = request.get_json()
    NotificationService.dispatch(event.get("event"), event.get("recipient"))
    return {"status": "ok"}
