from flask import Blueprint, jsonify

from . import store

bp = Blueprint("reports", __name__, url_prefix="/reports")


@bp.get("/monthly")
def monthly():
    rows = store.monthly_totals()
    return jsonify(rows=rows, total=sum(r["amount"] for r in rows))
