import os

from flask import Flask

from . import auth, coupons, invoices, payments, reports


def create_app():
    app = Flask(__name__)
    app.config["SECRET_KEY"] = os.environ.get("BILLING_SECRET_KEY", "billing-dev-secret-91c4e7")
    app.register_blueprint(auth.bp)
    app.register_blueprint(coupons.bp)
    app.register_blueprint(invoices.bp)
    app.register_blueprint(payments.bp)
    app.register_blueprint(reports.bp)
    return app
