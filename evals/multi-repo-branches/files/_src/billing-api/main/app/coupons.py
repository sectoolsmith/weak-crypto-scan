import random
import string

from flask import Blueprint, jsonify, request

from . import store

bp = Blueprint("coupons", __name__, url_prefix="/gift-cards")

ALPHABET = string.ascii_uppercase + string.digits


def new_gift_code() -> str:
    """Code printed on a gift card. Whoever enters it at checkout spends the balance."""
    return "GC-" + "".join(random.choice(ALPHABET) for _ in range(10))


@bp.post("/")
def issue():
    body = request.get_json()
    code = new_gift_code()
    store.save_gift_card(code, body["amount"])
    return jsonify(code=code), 201


@bp.post("/redeem")
def redeem():
    body = request.get_json()
    card = store.find_gift_card(body["code"])
    if card is None or card["balance"] <= 0:
        return jsonify(error="unknown or empty gift card"), 404
    store.spend(card, body["order_id"])
    return jsonify(ok=True)
