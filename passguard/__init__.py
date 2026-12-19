"""PassGuard: a password strength checker and generator (Flask web app)."""

from __future__ import annotations

from flask import Flask, jsonify, render_template, request

from . import analyzer, breach, generator

__version__ = "1.0.0"

SECURITY_HEADERS = {
    # Only load scripts, styles and images from this app: blocks injected scripts (XSS).
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


class BadRequest(Exception):
    pass


def _json_body() -> dict:
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise BadRequest("Send a JSON object.")
    return data


def _password_from(data: dict) -> str:
    password = data.get("password")
    if not isinstance(password, str):
        raise BadRequest("'password' must be a string.")
    if len(password) > analyzer.MAX_LENGTH:
        raise BadRequest(f"Password must be {analyzer.MAX_LENGTH} characters or fewer.")
    return password


def _int_option(data: dict, key: str, default: int) -> int:
    value = data.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise BadRequest(f"'{key}' must be a whole number.")
    return value


def _bool_option(data: dict, key: str, default: bool) -> bool:
    value = data.get(key, default)
    if not isinstance(value, bool):
        raise BadRequest(f"'{key}' must be true or false.")
    return value


def _describe_generated(result: dict) -> dict:
    """Rate a generated password by its true randomness (we know exactly how it was made)."""
    bits = result["entropy_bits"]
    score = analyzer.score_for_bits(bits)
    result["score"] = score
    result["label"] = analyzer.SCORE_LABELS[score]
    result["crack_times"] = [
        {"id": s["id"], "scenario": s["name"], "rate": s["rate_label"], "time": analyzer.crack_time(bits, s["rate"])}
        for s in analyzer.ATTACK_SCENARIOS
    ]
    return result


def create_app() -> Flask:
    app = Flask(__name__)
    # Requests only ever carry one short password, so reject anything bigger than 4 KB.
    app.config["MAX_CONTENT_LENGTH"] = 4 * 1024
    app.json.sort_keys = False

    @app.after_request
    def add_security_headers(response):
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if request.path.startswith("/api/"):
            # Never let a browser or proxy cache a response that contains a password.
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(BadRequest)
    def handle_bad_request(error):
        return jsonify(error=str(error)), 400

    @app.errorhandler(ValueError)
    def handle_value_error(error):
        return jsonify(error=str(error)), 400

    @app.errorhandler(413)
    def handle_too_large(_error):
        return jsonify(error="Request too large."), 413

    @app.get("/")
    def index():
        return render_template("index.html", version=__version__)

    @app.get("/learn")
    def learn():
        return render_template("learn.html", version=__version__)

    @app.post("/api/analyze")
    def api_analyze():
        password = _password_from(_json_body())
        return jsonify(analyzer.analyze(password))

    @app.post("/api/generate")
    def api_generate():
        data = _json_body()
        result = generator.generate_password(
            length=_int_option(data, "length", 16),
            lowercase=_bool_option(data, "lowercase", True),
            uppercase=_bool_option(data, "uppercase", True),
            digits=_bool_option(data, "digits", True),
            symbols=_bool_option(data, "symbols", True),
            exclude_ambiguous=_bool_option(data, "exclude_ambiguous", False),
        )
        return jsonify(_describe_generated(result))

    @app.post("/api/passphrase")
    def api_passphrase():
        data = _json_body()
        separator = data.get("separator", "-")
        if not isinstance(separator, str):
            raise BadRequest("'separator' must be a string.")
        result = generator.generate_passphrase(
            words=_int_option(data, "words", 6),
            separator=separator,
            capitalize=_bool_option(data, "capitalize", True),
            add_number=_bool_option(data, "add_number", True),
        )
        return jsonify(_describe_generated(result))

    @app.post("/api/breach")
    def api_breach():
        password = _password_from(_json_body())
        if not password:
            raise BadRequest("Enter a password first.")
        return jsonify(breach.check_breach(password))

    return app
