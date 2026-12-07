import hashlib

_store = {}


def cache_key(path: str, query: str) -> str:
    # only a short, stable name for the entry
    return hashlib.md5(f"{path}?{query}".encode("utf-8"), usedforsecurity=False).hexdigest()


def get(path: str, query: str):
    return _store.get(cache_key(path, query))


def put(path: str, query: str, value) -> None:
    _store[cache_key(path, query)] = value
