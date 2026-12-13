import ipaddress
import os
import re
from urllib.parse import urlsplit

import requests
from dotenv import load_dotenv
from flask import Flask, jsonify, redirect, render_template, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.middleware.proxy_fix import ProxyFix


load_dotenv()

SAFE_BROWSING_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
SHORTENER_DOMAINS = {
    "bit.ly",
    "goo.gl",
    "is.gd",
    "ow.ly",
    "t.co",
    "tinyurl.com",
    "shorturl.at",
}
SUSPICIOUS_TLDS = {"click", "country", "gq", "icu", "link", "loan", "monster", "top", "work", "xyz"}
SUSPICIOUS_KEYWORDS = {"account", "confirm", "free", "login", "secure", "signin", "update", "verify", "wallet"}
LOOKALIKE_DOMAINS = {"paypal", "google", "apple", "amazon", "microsoft", "facebook", "netflix"}


def _edit_distance_at_most_one(first: str, second: str) -> bool:
    if abs(len(first) - len(second)) > 1:
        return False
    if first == second:
        return True

    shorter, longer = sorted((first, second), key=len)
    first_index = second_index = differences = 0
    while first_index < len(shorter) and second_index < len(longer):
        if shorter[first_index] == longer[second_index]:
            first_index += 1
            second_index += 1
            continue
        differences += 1
        if differences > 1:
            return False
        if len(shorter) == len(longer):
            first_index += 1
        second_index += 1
    return True


def _score_url(url: str) -> tuple[int, list[str], str]:
    parsed = urlsplit(url)
    hostname = (parsed.hostname or "").rstrip(".").lower()
    reasons: list[str] = []
    score = 0

    if parsed.scheme != "https":
        score += 15
        reasons.append("The link does not use HTTPS, so traffic may not be encrypted.")
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        score += 25
        reasons.append("The host is an IP address rather than a recognizable domain.")

    if parsed.username is not None or "@" in url:
        score += 25
        reasons.append("An @ symbol or embedded credentials can disguise the actual destination.")
    if len(url) > 120:
        score += 10
        reasons.append("This URL is unusually long and may conceal a misleading destination.")

    labels = hostname.split(".") if hostname else []
    if len(labels) > 4:
        score += 10
        reasons.append("The domain has an unusually large number of subdomains.")
    if any(label.startswith("xn--") for label in labels):
        score += 20
        reasons.append("The domain uses punycode, which can represent lookalike characters.")

    if len(labels) > 1 and labels[-1] in SUSPICIOUS_TLDS:
        score += 15
        reasons.append(f"The .{labels[-1]} top-level domain is often abused.")

    searchable = f"{hostname} {parsed.path} {parsed.query}".lower()
    matched_keywords = sorted(keyword for keyword in SUSPICIOUS_KEYWORDS if keyword in searchable)
    if matched_keywords:
        score += min(15, 5 * len(matched_keywords))
        reasons.append("The URL contains suspicious terms: " + ", ".join(matched_keywords) + ".")

    domain = labels[-2] if len(labels) > 1 else hostname
    for known_domain in LOOKALIKE_DOMAINS:
        if domain != known_domain and _edit_distance_at_most_one(domain, known_domain):
            score += 30
            reasons.append(f"The domain is very similar to the well-known name '{known_domain}'.")
            break

    if hostname in SHORTENER_DOMAINS:
        score += 20
        reasons.append("This is a URL shortener, so the final destination is hidden.")

    score = min(score, 100)
    if score >= 35:
        risk = "High"
    elif score >= 20:
        risk = "Medium"
    else:
        risk = "Low"

    if not reasons:
        reasons.append("No obvious warning signs were detected by the local checks.")
    return score, reasons, risk


def _check_reputation(url: str, api_key: str) -> dict:
    if not api_key:
        return {"status": "not_configured", "message": "Google Safe Browsing is not configured."}

    payload = {
        "client": {"clientId": "personal-account-security-toolkit", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        response = requests.post(
            SAFE_BROWSING_ENDPOINT,
            params={"key": api_key},
            json=payload,
            timeout=4,
        )
        response.raise_for_status()
        matches = response.json().get("matches", [])
    except (requests.RequestException, ValueError):
        return {"status": "unavailable", "message": "The reputation service could not be reached."}

    if matches:
        categories = sorted({match.get("threatType", "Known threat") for match in matches})
        return {"status": "threat", "categories": categories}
    return {"status": "clear", "message": "No known threats found by Google Safe Browsing."}


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.update(
        MAX_CONTENT_LENGTH=16 * 1024,
        FORCE_HTTPS=os.getenv("FORCE_HTTPS", "false").lower() == "true",
        SAFE_BROWSING_API_KEY=os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", ""),
    )
    if test_config:
        app.config.update(test_config)
    app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1)

    Limiter(
        get_remote_address,
        app=app,
        default_limits=["60 per hour"],
        storage_uri="memory://",
    )

    @app.after_request
    def add_security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "connect-src 'self' https://api.pwnedpasswords.com; "
            "img-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        if request.is_secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    @app.before_request
    def enforce_https():
        if app.config["FORCE_HTTPS"] and not request.is_secure:
            return redirect(request.url.replace("http://", "https://", 1), code=308)
        return None

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.post("/check-url")
    def check_url():
        body = request.get_json(silent=True)
        url = body.get("url") if isinstance(body, dict) else None
        if not isinstance(url, str) or not url.strip():
            return jsonify({"error": "Enter a URL to check."}), 400
        url = url.strip()
        if len(url) > 2048 or re.search(r"[\x00-\x20\x7f]", url):
            return jsonify({"error": "Enter a valid URL under 2,048 characters."}), 400

        try:
            parsed = urlsplit(url)
            hostname = parsed.hostname
            parsed.port
        except ValueError:
            hostname = None
            parsed = None
        if parsed is None or parsed.scheme not in {"http", "https"} or not hostname:
            return jsonify({"error": "Use a complete URL beginning with http:// or https://."}), 400
        if parsed.username is not None or parsed.password is not None:
            return jsonify({"error": "URLs containing embedded credentials are not accepted."}), 400

        score, reasons, risk = _score_url(url)
        reputation = _check_reputation(url, app.config.get("SAFE_BROWSING_API_KEY", ""))
        if reputation["status"] == "threat":
            score = min(100, max(score, 60) + 20)
            risk = "High"
            reasons.append("Google Safe Browsing reports: " + ", ".join(reputation["categories"]) + ".")

        return jsonify({"risk": risk, "score": score, "reasons": reasons, "reputation": reputation})

    return app


app = create_app()


if __name__ == "__main__":
    app.run(debug=False)