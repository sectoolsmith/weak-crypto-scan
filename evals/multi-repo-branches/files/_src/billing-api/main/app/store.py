"""In-memory stand-in for the database layer."""
_users, _sessions, _cards, _invoices = {}, {}, {}, {}


def find_user(email):
    return _users.get(email)


def create_user(email, password_hash):
    user = {"id": len(_users) + 1, "email": email, "password_hash": password_hash}
    _users[email] = user
    return user


def save_session(token, user_id):
    _sessions[token] = user_id


def save_gift_card(code, amount):
    _cards[code] = {"code": code, "balance": amount}


def find_gift_card(code):
    return _cards.get(code)


def spend(card, order_id):
    card["balance"] = 0
    card["order_id"] = order_id


def mark_paid(order_id, amount):
    _invoices.setdefault(order_id, {})["paid"] = amount


def load_invoice(invoice_id):
    return _invoices.get(invoice_id, {"id": invoice_id, "lines": []})


def monthly_totals():
    return [{"month": "2025-02", "amount": 0}]
