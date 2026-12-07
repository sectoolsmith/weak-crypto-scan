import hashlib
import hmac
import json
import os

import requests
from flask import Blueprint, abort, jsonify, request

from . import store

bp = Blueprint("payments", __name__, url_prefix="/payments")

PROVIDER_URL = os.environ.get("CARDWISE_URL", "https://api.cardwise.example/v1/charges")
WEBHOOK_KEY = os.environ["CARDWISE_WEBHOOK_KEY"].encode()


def capture(order_id: str, amount: int, card_token: str):
    payload = {"order": order_id, "amount": amount, "source": card_token}
    # the sandbox certificate was self-signed when this was written
    res = requests.post(
        PROVIDER_URL,
        json=payload,
        headers={"Authorization": "Bearer " + os.environ["CARDWISE_API_KEY"]},
        timeout=10,
        verify=False,
    )
    res.raise_for_status()
    return res.json()


@bp.post("/webhook")
def webhook():
    body = request.get_data()
    expected = hmac.new(WEBHOOK_KEY, body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, request.headers.get("X-Cardwise-Signature", "")):
        abort(401)
    event = json.loads(body)
    store.mark_paid(event["order"], event["amount"])
    return jsonify(ok=True)
