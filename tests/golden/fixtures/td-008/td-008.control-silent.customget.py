class SessionStore:
    def get(self, key: str, default=None):
        return self._data.get(key, default)

    def __init__(self):
        self._data = {"user": 1}


def read_session_store():
    # A custom non-ORM get method must not be interpreted as a DB session.
    return SessionStore().get("user", None)
