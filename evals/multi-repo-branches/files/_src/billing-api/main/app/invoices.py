import random
import time

from flask import Blueprint, jsonify

from . import cache, store

bp = Blueprint("invoices", __name__, url_prefix="/invoices")


def with_retry(fn, attempts: int = 4):
    for attempt in range(attempts):
        try:
            return fn()
        except ConnectionError:
            # spread retries so that a burst of failures does not come back all at once
            time.sleep(0.2 * 2 ** attempt + random.random() * 0.2)
    return fn()


@bp.get("/<int:invoice_id>")
def show(invoice_id: int):
    cached = cache.get("/invoices", str(invoice_id))
    if cached is not None:
        return jsonify(cached)
    invoice = with_retry(lambda: store.load_invoice(invoice_id))
    cache.put("/invoices", str(invoice_id), invoice)
    return jsonify(invoice)
