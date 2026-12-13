# Personal Account Security Toolkit: Report and Viva Package

## Abstract

The Personal Account Security Toolkit provides three lightweight checks: a browser-based password strength estimate, a k-anonymous lookup against known breached passwords, and a URL risk assessment. Passwords never reach the Flask server. URL assessment combines transparent local heuristics with an optional Google Safe Browsing lookup. Results are advisory and do not claim certainty.

## Introduction

People routinely reuse passwords and encounter deceptive links. This project presents a compact, privacy-conscious interface for inspecting password habits and suspicious URLs before taking action. The checks are deliberately separate: password work stays in the browser, while URL reputation credentials remain on the backend.

## Problem Statement

Users need understandable indicators of password weakness, known password exposure, and suspicious URL characteristics without handing passwords to an application server. A single score cannot prove that a password or destination is safe, so results must explain their signals and limits.

## Objectives

- Estimate password strength using length, character variety, common words, substitutions, sequences, repetition, dates, and a rough entropy model.
- Check a password against the known leaked set without sending the password or its complete hash.
- Score URL indicators and optionally consult Google Safe Browsing.
- Avoid persistent storage and application-level input logging.
- Explain uncertainty and keep secret API credentials on the server.

## Literature Survey

The design follows the Have I Been Pwned range API's k-anonymity pattern: a client submits a short prefix of a SHA-1 digest and compares returned suffixes locally. SHA-1 here is a lookup identifier, not a password-storage or authentication primitive. Google Safe Browsing provides a threat-reputation signal. Flask and Flask-Limiter provide the HTTP application and request throttling.

## System Design

### Architecture

```mermaid
flowchart LR
  U[User browser]
  UI[HTML CSS JavaScript]
  API[Flask app]
  HIBP[Have I Been Pwned range API]
  GSB[Google Safe Browsing]
  U --> UI
  UI -->|password only in memory| UI
  UI -->|5-character SHA-1 prefix| HIBP
  HIBP -->|suffix list| UI
  UI -->|URL only| API
  API -->|URL indicators| API
  API -->|URL reputation request, if configured| GSB
  GSB -->|match or no match| API
  API -->|risk, score, reasons| UI
```

### Breach Check Data Flow

```mermaid
sequenceDiagram
  participant B as Browser
  participant H as Have I Been Pwned
  B->>B: SHA-1(password)
  B->>H: Request first 5 hex characters with Add-Padding: true
  H-->>B: Candidate hash suffixes and counts
  B->>B: Compare full-hash suffix locally
  B-->>B: Show count or not-found caveat
```

### Use Case

```mermaid
flowchart LR
  User((User)) --> Strength[Analyze password strength]
  User --> Breach[Check known breach exposure]
  User --> Link[Inspect a URL]
  Breach --> HIBP[Have I Been Pwned]
  Link --> Heuristics[Local URL heuristics]
  Heuristics --> Reputation[Optional Safe Browsing lookup]
```

### URL Risk Scoring Flow

```mermaid
flowchart TD
  A[Receive JSON URL] --> B{Valid HTTP or HTTPS URL?}
  B -- No --> C[Return validation error]
  B -- Yes --> D[Score URL text only]
  D --> E[Check scheme, host, length, labels, keywords, lookalikes]
  E --> F{Safe Browsing configured?}
  F -- Yes --> G[Send URL to fixed reputation API]
  F -- No --> H[Mark reputation not configured]
  G --> I[Merge reputation result]
  H --> I
  I --> J[Return risk, score, reasons, reputation]
```

## Implementation

The strength meter runs on each input event. It estimates character-pool entropy and lowers the estimate for common terms, simple sequences, and repeated characters. The score is a teaching signal, not a calibrated password cracking benchmark.

The breach check uses the browser Web Crypto API to calculate SHA-1. Only a five-character prefix is sent directly to the range endpoint. The browser requests padded responses and compares suffixes without involving Flask.

The Flask `/check-url` endpoint validates the payload and scores URL text. It does not open the URL or perform DNS lookups. If `GOOGLE_SAFE_BROWSING_API_KEY` is configured, it makes a bounded-time request to Google's fixed endpoint. Flask-Limiter applies an in-memory default limit of 60 requests per hour. This storage is process-local and should be replaced with shared storage for a multi-instance deployment. With `FORCE_HTTPS=true`, the app trusts one forwarded protocol value from Render's TLS proxy, redirects HTTP to HTTPS, and sends HSTS on secure responses.

## Testing

Run backend tests with `python -m unittest discover -s tests -v`. The actual column records the verified local behavior; remote reputation and browser-to-HIBP live responses require network credentials/connectivity and are not represented as simulated successes.

| Input / case | Expected result | Actual result |
|---|---|---|
| `123456` | Weak; common password / sequence warnings | Browser verified: Weak, 0/100 |
| `password` | Weak; common password warning | Browser verified: Weak, 0/100 |
| `Password@123` | Weak; common word and sequence warnings | Browser verified: Weak, 9/100 |
| `Tr0ub4dor&3` | Penalized as a leetspeak dictionary word | Browser verified: Weak, 24/100 |
| `correct horse battery staple maple` | Longer passphrase should raise estimate | Browser verified: Very strong, 85/100 |
| Known leaked password | Show known occurrence count | Browser flow verified with a mocked range response; only prefix `5BAA6` and `Add-Padding: true` were sent. The demonstrated count of 42 is synthetic; live HIBP was not queried. |
| Random 20-character password | Usually not found, with caveat | Live HIBP lookup not run in backend suite |
| `http://192.0.2.5/login` | High-risk indicators | Verified by backend test |
| `https://paypa1.com/verify` | High-risk typosquat indicators | Verified by backend test |
| `https://example.com` | Low heuristic risk; no claim of safety | Verified by backend test with reputation marked not configured |
| `https://bit.ly/example` | Medium risk and destination-hidden warning | Verified by backend test |
| Invalid URL / unsupported scheme | HTTP 400 validation response | Verified by backend test |
| Empty and overlong URL | HTTP 400 validation response | Missing/invalid and overlong inputs verified by backend tests |
| API timeout | Reputation unavailable; heuristic response remains | Verified with a mocked timeout; heuristic result remained Low |

The backend test suite also verifies the homepage security header, embedded credential rejection, Safe Browsing threat-result handling, and that reputation requests go only to the fixed Safe Browsing endpoint. It does not test live third-party services. The browser layout was checked at 1,440px and 390px viewport widths; neither showed horizontal overflow.

## Results

The app renders the three checks and keeps password analysis in browser code. Backend validation and heuristic tests pass locally. Without an API key the app returns an explicit “not configured” reputation status. The app does not assert that a URL is safe.

## Limitations

- Strength and crack-time estimates are approximate and the embedded common-password list is intentionally small.
- Breach service availability, rate limits, and browser network policy affect the live lookup.
- URL heuristics can have false positives and false negatives; reputation services are not exhaustive.
- WHOIS domain age and live TLS certificate checks are omitted because this version does not make arbitrary outbound connections.
- The default rate limiter uses in-memory storage and is not shared across multiple production workers.
- Hosting provider logs and third-party API retention are outside this application's control and must be reviewed before deployment.

## Future Scope

Expand the password corpus and calibration tests, support a password generator, add optional account breach workflows with explicit consent, improve multilingual explanations, and integrate a browser extension. A separate isolated URL scanning service could add certificate and domain-age evidence under strict egress controls.

## Conclusion

The toolkit demonstrates how useful security checks can be combined with data minimization. Passwords remain client-side, breach lookup reveals only a hash prefix, and URL analysis is transparent about its limited evidence. Its results support safer decisions but cannot certify safety.

## References

- Have I Been Pwned, Pwned Passwords API: https://haveibeenpwned.com/API/v3#PwnedPasswords
- Google Safe Browsing API: https://developers.google.com/safe-browsing/v4
- MDN, SubtleCrypto.digest: https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/digest
- Flask documentation: https://flask.palletsprojects.com/
- Flask-Limiter documentation: https://flask-limiter.readthedocs.io/
- NIST SP 800-63B, Digital Identity Guidelines: https://pages.nist.gov/800-63-4/sp800-63b.html

## 10-12 Slide Presentation Outline

1. Title and project purpose
2. Problem statement and user risks
3. Objectives and privacy requirements
4. System architecture
5. Password strength model and its limitations
6. k-anonymity breach-check flow
7. URL heuristic indicators
8. Safe Browsing integration and SSRF boundary
9. Interface walkthrough and privacy notice
10. Test plan and verified backend results
11. Limitations and future work
12. Conclusion and questions

## Demo Script

1. Enter `123456` and point out the weak score, sequence warning, and length suggestions.
2. Enter a long, unique passphrase and show that length changes the estimate.
3. Enter `password`, click “Check this password,” and explain that only five SHA-1 characters leave the browser. State that the example is widely known to be breached; the live count depends on HIBP availability.
4. Inspect `https://paypa1.com/verify` and explain the typosquat and keyword signals.
5. Close by noting that “No known threats found” is not proof of safety.

## Likely Viva Questions

**Why use k-anonymity?** The service receives a prefix shared by many hashes rather than the password or full hash. The browser matches the suffix locally, reducing disclosure.

**Why SHA-1 if it is weak?** SHA-1 is used only as the range API's lookup identifier. It is not used to store passwords, authenticate users, or protect data.

**How do you avoid false positives?** Show the individual heuristic reasons and keep reputation status separate. Treat the score as an indicator, not a verdict; validate against representative test cases before tuning weights.

**How is the score better than a rule-only meter?** It considers length and approximate character-pool entropy, then discounts common words and patterns. It is still an estimate, not a security guarantee.

**How do you prevent SSRF?** The app never requests the submitted destination. It parses and scores the string, then sends it only to a fixed Safe Browsing API endpoint when configured.

**What does “not found” mean?** Only that the exact hash was not present in the returned known set at lookup time. It does not prove that the password has never leaked.
