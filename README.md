# Personal Account Security Toolkit

A small Flask application with three checks: browser-only password strength analysis, a Have I Been Pwned password lookup using k-anonymity, and server-side URL heuristics with optional Google Safe Browsing reputation.

## Run locally

The workspace includes a Windows virtual environment. From PowerShell:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
.\.venv\Scripts\python.exe -m flask --app app run
```

Open http://127.0.0.1:5000. The Google Safe Browsing key is optional for local checks; set `GOOGLE_SAFE_BROWSING_API_KEY` in `.env` to enable reputation lookup. Never commit `.env`.

For Render, install dependencies from `requirements.txt`, set `GOOGLE_SAFE_BROWSING_API_KEY` in the service environment, set `FORCE_HTTPS=true`, and use `gunicorn app:app` as the start command. The app trusts one forwarded protocol value from Render's TLS proxy, redirects HTTP requests, and sends HSTS on HTTPS responses.

## Privacy and security boundaries

- Password strength scoring and SHA-1 hashing run in the browser. The breach lookup sends only the first five hexadecimal characters of the hash to Have I Been Pwned; matching is local. `Add-Padding: true` is sent.
- Passwords are not included in requests to this Flask app. The URL form sends its URL to `/check-url`; when configured, the backend sends that URL to Google Safe Browsing.
- The backend never opens, resolves, or fetches the submitted destination. It validates syntax and checks URL text only, avoiding a direct SSRF path.
- The app does not intentionally store or log user inputs. Do not deploy behind infrastructure that logs request bodies or query strings, and review hosting/provider logs and privacy terms before real use.
- A Low risk score and “No known threats found” are not guarantees that a URL is safe. “Not found” in the breach database does not mean a password is safe.
- WHOIS domain age and live TLS certificate validation are not implemented. They require separate network lookups and hardened timeouts/egress controls; the app does not claim to perform them.

## Tests

Run the backend tests with:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

See [the report and viva package](docs/report.md) for diagrams, test cases, demo steps, and the slide outline.