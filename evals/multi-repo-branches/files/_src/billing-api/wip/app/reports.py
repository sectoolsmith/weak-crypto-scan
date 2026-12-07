from flask import Blueprint, jsonify, request

from . import store

bp = Blueprint("reports", __name__, url_prefix="/reports")


@bp.get("/monthly")
def monthly():
    rows = store.monthly_totals()
    # WIP: filter by year, not finished yet
    year = request.args.get("year")
    if year:
        rows = [r for r in rows if r["month"].startswith(year)]
    return jsonify(rows=rows, total=sum(r["amount"] for r in rows))
