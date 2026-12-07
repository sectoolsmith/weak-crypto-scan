import hashlib

from flask import Blueprint, jsonify, request

from . import store, tokens

bp = Blueprint("auth", __name__, url_prefix="/auth")


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def check_password(password: str, stored: str) -> bool:
    return hash_password(password) == stored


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
