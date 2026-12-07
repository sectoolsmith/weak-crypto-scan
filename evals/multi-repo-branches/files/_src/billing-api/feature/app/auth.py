import hashlib
import hmac
import os

from flask import Blueprint, jsonify, request

from . import store, tokens

bp = Blueprint("auth", __name__, url_prefix="/auth")

# n = 2**15 with r = 8 needs a little over 32 MiB, which is more than OpenSSL allows unless maxmem is raised
SCRYPT = {"n": 2 ** 15, "r": 8, "p": 1, "maxmem": 64 * 1024 * 1024}


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, dklen=32, **SCRYPT)
    return "scrypt$" + salt.hex() + "$" + digest.hex()


def check_password(password: str, stored: str) -> bool:
    if not stored.startswith("scrypt$"):
        return False  # a hash from before this change: that account has to go through a password reset
    _, salt, digest = stored.split("$")
    candidate = hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(salt), dklen=32, **SCRYPT)
    return hmac.compare_digest(candidate.hex(), digest)


@bp.post("/login")
def login():
    body = request.get_json()
    user = store.find_user(body["email"])
    if user is None or not check_password(body["password"], user["password_hash"]):
        return jsonify(error="wrong email or password"), 401
    return jsonify(token=tokens.new_session(user["id"]))


@bp.post("/register")
def register():
    body = request.get_json()
    user = store.create_user(body["email"], hash_password(body["password"]))
    return jsonify(id=user["id"]), 201
