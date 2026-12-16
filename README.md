# Brickwall Bank (fictional)

A small Flask banking site that demonstrates five web attacks and their defenses.
Everything is fictional: fake bank, fake data, runs only on your own computer.

One app, two modes, chosen by the `MODE` environment variable (default `secure`):

| Service      | Mode                            | Address               |
| ------------ | ------------------------------- | --------------------- |
| `vulnerable` | deliberately weak               | http://127.0.0.1:5000 |
| `secure`     | all defenses on                 | http://127.0.0.1:5001 |
| `attacker`   | CSRF demo page, sets no cookies | http://127.0.0.1:5002 |

Every page shows the current mode. Each mode has its own database and cookie name.
Use `127.0.0.1`, not `localhost`, in the browser: mixing them changes how cookies and SameSite behave.

## Run (Windows, Docker Desktop)

    docker compose up --build

Stop with `Ctrl+C`, then `docker compose down`. Data resets on every start.
Ports are published to `127.0.0.1` only, so other computers cannot reach them. Debug mode is off.

Demo accounts (fake): `alice / alice123`, `bob / bob123`, `charlie / charlie123`, `admin / admin123`.

## Attacks and defenses

| Attack          | Where               | Vulnerable       | Secure                                         |
| --------------- | ------------------- | ---------------- | ---------------------------------------------- |
| SQL injection   | Login, search       | f-string queries | Parameterized queries                          |
| Shell injection | Admin ping          | `shell=True`     | IP validation, argument list, timeout          |
| Stored XSS      | Transfer note       | `\|safe`         | Auto-escaping, CSP header                      |
| CSRF            | Transfer form       | No token         | `CSRFProtect`, SameSite cookie                 |
| IDOR            | Transaction receipt | Any ID readable  | Query limited to the user's accounts, else 404 |

Defense in depth in secure mode: input validation, security headers, ownership and admin role checks,
atomic transfers that reject negative amounts and overdrafts (plus database triggers), HttpOnly
cookies, 15-minute session expiry, login attempt limit, security event logging without passwords,
salted password hashes, non-root container.

Admin tools: partner ping, customer overview, freeze/unfreeze, unlock login, security log.

Every deliberate weakness is marked `# VULNERABLE:` (Windows: `findstr /s /n "VULNERABLE:" app\*.py app\templates\*.html`).
The demo steps and payloads are in [DEMO.md](DEMO.md).

## Where the code is

    compose.yaml, Dockerfile       three services, one image, non-root user
    app/__init__.py                app factory, CSRF protection, security headers hook
    app/config.py                  per-mode settings and cookie flags
    app/routes.py                  routes shared by both modes
    app/security/vulnerable.py     weak versions of each function
    app/security/secure.py         safe versions, same function names
    app/templates/macros.html      the one place a note is printed (XSS)
    app/schema.sql                 shared tables; schema_secure.sql adds triggers
    attacker/                      CSRF attacker page
    tests/                         pytest suite

## Tests

88 tests check that every weakness exists in vulnerable mode and every defense holds in secure mode.

Inside Docker (all tests, including shell injection and ping):

    docker compose run --rm tests

On Windows with Python 3.15 (two shell injection tests are skipped, because they need a Linux shell):

    py -m venv .venv
    .venv\Scripts\activate
    pip install -r requirements-dev.txt
    pytest

## Limits and honest notes

- Plain HTTP only, so the cookie `Secure` flag and HSTS are not used. A real bank needs HTTPS.
- Login lock is per username, so an attacker can lock out a real user. Real systems add per-IP limits and CAPTCHA.
- SQLite, one worker, in-memory-style resets: fine for a demo, not for production.
- Shell injection payloads use Linux syntax because the app runs in a Linux container.
- Never expose the vulnerable service to a network. Never reuse this code in a real project.

## Troubleshooting

- Code changes not showing: run `docker compose up --build`.
- Port already in use: stop other programs on 5000 to 5002, or edit the left side of the port in `compose.yaml`.
- Logged out unexpectedly in secure mode: the session expires after 15 minutes idle.
