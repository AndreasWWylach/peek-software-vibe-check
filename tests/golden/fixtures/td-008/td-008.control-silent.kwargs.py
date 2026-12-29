def build_notification_settings(**kwargs):
    mention_email_notify = kwargs.get("mention_email_notify", False)
    mention_push_notify = kwargs.get("mention_push_notify", False)
    stream_wildcard = kwargs.get(
        "stream_wildcard_mention_notify", False
    )
    return {
        "email": mention_email_notify,
        "push": mention_push_notify,
        "stream": stream_wildcard,
    }
