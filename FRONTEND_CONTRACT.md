# Vaultline front-end contract

Everything under `templates/` and `static/` is the front-end. `app.py` is a throwaway stub with mock data; replace it with your back-end and keep the names below.

## Run the stub

```bash
pip install -r requirements.txt
python app.py                      # http://127.0.0.1:5000
# or
docker compose up --build          # vulnerable :5001, secure :5002 (localhost only)
```

Stub logins: any `*@vaultline.test` email from `app.py`, password `demo`. Admins: `ada@` and `root@`.

## Endpoint names (used by `url_for`)

| Endpoint             | URL                        | Methods           |
| -------------------- | -------------------------- | ----------------- |
| `login`              | `/login`                   | GET, POST         |
| `logout`             | `/logout`                  | GET               |
| `dashboard`          | `/dashboard`               | GET               |
| `transfer`           | `/transfer`                | GET, POST         |
| `transactions`       | `/transactions`            | GET               |
| `transaction_detail` | `/transaction/<int:tx_id>` | GET               |
| `management`         | `/management`              | GET, POST (admin) |
| `diagnostic`         | `/diagnostic`              | GET, POST (admin) |
| `security_log`       | `/security-log`            | GET (admin)       |

## Variables available in every template

| Name         | Type                                                                             |
| ------------ | -------------------------------------------------------------------------------- |
| `mode`       | `"vulnerable"` or `"secure"`                                                     |
| `currency`   | `{code, symbol, decimals}`                                                       |
| `user`       | `None` or `{id, name, email, role}` (`role` is `customer` or `admin`)            |
| `csrf_token` | string in secure mode, `None` otherwise (the hidden field only renders when set) |

## Per-template context

- **login.html**: `error`, `next`
- **dashboard.html**: `owner {id, name}`, `accounts [{number, type, status, balance}]`, `total_balance`, `recent [{id, date, memo, amount, status}]`
- **transfer.html**: `accounts [{id, number, type, status, balance}]`, `form` (submitted values or `None`), `error`, `success`. Form fields: `from_account`, `to_account`, `amount`, `memo`
- **transactions.html**: `transactions [{id, date, memo, status, amount}]`, `query`
- **transaction.html**: `tx {id, date, status, from_account, to_account, amount, memo}`
- **management.html**: `customers [{id, name, email, account_number, status, balance}]`. Form fields: `customer_id`, `action` (`freeze`, `lock`, `unlock`). Statuses: `active`, `frozen`, `locked`
- **diagnostic.html**: `targets [{label, host, kind}]` (`kind` is `internal` or `partner`), `target`, `count`, `result`. Form fields: `target`, `count`
- **security_log.html**: `events [{ts, severity, actor, ip, event, detail}]`, `severity`. Severities: `info`, `warning`, `high`, `critical`
- **error.html**: `code`, `message`

## Where free text is rendered

All user-supplied text (memos, actor, detail, customer names) goes through the `user_text()` macro in `templates/_macros.html`. It currently auto-escapes everything. Any mode-specific rendering behaviour belongs in that one macro.

## Theme tokens

`static/css/vaultline.css` defines the palette (`--mint`, `--lilac`, `--peach`, `--butter`, `--sky`, `--rose`) and the 3px border and hard-shadow tokens at the top of the file.

## Not included yet

- The attacker-site container for the CSRF demo
- Mock partner-bank containers for the diagnostic page
- Any vulnerable-mode behaviour
