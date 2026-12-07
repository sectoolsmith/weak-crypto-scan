import secrets

from . import store


def new_session(user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    store.save_session(token, user_id)
    return token
