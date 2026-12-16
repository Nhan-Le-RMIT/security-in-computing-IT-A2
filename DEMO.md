# Demo script and payloads

Run `docker compose up --build`. Use **127.0.0.1** everywhere (not `localhost`).
Open the vulnerable bank (5000) and the secure bank (5001) in two windows side by side.
Accounts: alice / alice123, bob / bob123, charlie / charlie123, admin / admin123.

Suggested order for the video: 1 SQL injection, 2 shell injection, 3 stored XSS, 4 CSRF, 5 IDOR.
For each attack: show the weak code, run the attack on 5000, show the safe code, repeat on 5001.
Find every deliberate weakness with `findstr /s /n "VULNERABLE:" app\*.py app\templates\*.html`.

## 1. SQL injection (login and search)
Code: `authenticate` and `search_transactions` in `app/security/vulnerable.py` vs `secure.py`.

| Step | Payload | Vulnerable (5000) | Secure (5001) |
|---|---|---|---|
| Login bypass | Username `admin' --`, any password | Logged in as admin | "Wrong username or password" |
| Break the query | Username `'` | Server error (500) | "Wrong username or password" |
| Data theft: log in as alice, History, search | `x' UNION SELECT id, '-', username, role, 0, password_hash FROM users-- ` | Every password hash is listed | No rows |

Note the trailing space after `--`. Also show that `alice` / `alice123` and the hash in the database
differ: SHA-256 is unsalted and fast (vulnerable), Werkzeug's hash is salted and slow (secure).

## 2. Shell injection (admin partner ping)
Code: `ping` in both files. Log in as **admin**, open "Partner ping".

| Payload | Vulnerable | Secure |
|---|---|---|
| `127.0.0.1` | Normal ping output | Normal ping output |
| `127.0.0.1; whoami` | Ping output, then the server's user name | "Rejected: enter a valid IPv4 address" |
| `127.0.0.1; cat /etc/passwd` | Contents of the container's password file | Rejected |
| `127.0.0.1 && id` | Extra command output | Rejected |

The commands run inside the Docker container, not on your Windows computer. The container runs as a
non-root user with all Linux capabilities dropped, which limits the damage (defense in depth).

## 3. Stored XSS (transfer note)
Code: `show_note` in `app/templates/macros.html` (`|safe` vs auto-escaping).
Log in as **bob**, send alice $1 with this note, then log in as **alice** (use a private window) and open History.

    <img src=x onerror="alert(document.cookie)">

| | Vulnerable | Secure |
|---|---|---|
| Result | Alert box shows alice's session cookie (JavaScript can read it) | The note appears as plain text |
| Why | `|safe` switches escaping off; the cookie has no HttpOnly flag | Escaped output; CSP also blocks inline scripts; cookie is HttpOnly |

Show the response headers (browser developer tools, Network tab): `Content-Security-Policy` exists only on 5001.

## 4. CSRF (attacker page on 5002)
Code: `transfer` and the cookie settings in `app/config.py`; `CSRFProtect` in `app/__init__.py`.
1. Log in as **alice** on both 5000 and 5001, in the same browser.
2. Open http://127.0.0.1:5002 and click "Claim prize (vulnerable bank)".
3. Check alice's History on 5000: $100 went to charlie with the note "Prize processing fee".
4. Click "Claim prize (secure bank)": error 400 "Blocked: missing or invalid CSRF token", no money moves.
5. Log in as **admin** on 5001, open "Security log": `csrf_blocked` is logged under **alice**.

Say this clearly: SameSite does **not** protect this demo. Ports do not matter for "same site", so the
browser sends alice's cookie to 5001 even with `SameSite=Lax`. The log entry under alice's name proves
the cookie arrived. Only the missing token stopped the transfer.

## 5. IDOR (transaction receipt)
Code: `get_receipt` in both files. Log in as **alice**.

| Step | Vulnerable | Secure |
|---|---|---|
| Open `/transactions/1` (alice sent it) | Receipt | Receipt |
| Open `/transactions/4` (charlie to bob, note "Private: rent share") | Receipt shown | 404 Not Found |
| Try IDs 1 to 6 | All readable | Only 1, 3 and 5 (alice's own) |

Admin can also read any receipt in vulnerable mode but gets 404 in secure mode, because only the
sender and recipient may view one. In secure mode the Security log shows `receipt_denied`.

## Extra defenses to mention (secure only)
- Negative amount: Transfer `-50` to bob. Vulnerable: bob loses $50 to alice. Secure: rejected.
- Overdraft: Transfer `99999`. Vulnerable: balance goes negative. Secure: "Insufficient funds."
- Login limit: five wrong passwords for charlie, then even the right password gives 429. Admin
  clicks "Unlock login" on the Customers page.
- Freeze: admin freezes alice; she cannot send money until unfrozen.
- Session: expires after 15 minutes idle. Cookie is HttpOnly and SameSite=Lax.
- Security log: every event above, with no passwords.

## Reset
Stop with `Ctrl+C`, then `docker compose down`. Data is recreated on every start.
