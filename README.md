# SecureBoard — Encrypted Messaging Board

An end-to-end encrypted bulletin board where users post messages that only
their intended recipients can read, even though every ciphertext is publicly
visible on the board.

## Crypto scheme

```
┌──────────────────────────────────────────────────────────────────┐
│  Sending (browser of User A)                                     │
│                                                                  │
│  plaintext ──► AES-256-GCM encrypt ──► ciphertext + IV          │
│                    ▲                                             │
│            one-time AES key                                      │
│                    │                                             │
│                    ├─► RSA-OAEP-SHA256 encrypt (pub key of B) ─► wrapped_key_B  │
│                    ├─► RSA-OAEP-SHA256 encrypt (pub key of C) ─► wrapped_key_C  │
│                    └─► RSA-OAEP-SHA256 encrypt (pub key of A) ─► wrapped_key_A  │
│                                                                  │
│  POST to PHP: { ciphertext, IV, [{ recipient_id, wrapped_key }] }│
└──────────────────────────────────────────────────────────────────┘

           Server stores everything — but only ciphertext
           (cannot decrypt; has no private keys)

┌──────────────────────────────────────────────────────────────────┐
│  Receiving (browser of User B)                                   │
│                                                                  │
│  wrapped_key_B ──► RSA-OAEP decrypt (B's private key) ──► AES key│
│  ciphertext + IV ──► AES-256-GCM decrypt ──► plaintext           │
└──────────────────────────────────────────────────────────────────┘
```

| Layer | Algorithm | Purpose |
|---|---|---|
| Symmetric | AES-256-GCM | Encrypt message body (authenticated) |
| Asymmetric | RSA-OAEP / SHA-256 / 2048-bit | Wrap the per-message AES key for each recipient |
| API | Web Crypto (`crypto.subtle`) | All crypto runs in the browser |
| Key storage | localStorage (JWK) | Private key never leaves the device |

## Stack

| Layer | Technology |
|---|---|
| Backend | PHP 8.x |
| Database | MySQL 8 / MariaDB 10.6+ |
| Frontend | Vanilla JS (ES2020), Web Crypto API |
| Styling | Plain CSS (no framework) |

## Directory layout

```
.
├── index.html              Single-page app (auth + board)
├── config.php              DB credentials & shared helpers
├── setup.sql               Create database + tables
├── api/
│   ├── register.php        POST  — create user, store public key
│   ├── login.php           POST  — look up user by username
│   ├── users.php           GET   — list all users + their public keys
│   ├── post_message.php    POST  — store encrypted message & key bundle
│   └── get_messages.php    GET   — fetch board (with per-user wrapped key)
├── js/
│   ├── crypto.js           Web Crypto API wrappers (keygen, AES, RSA)
│   └── app.js              UI logic, API calls, rendering
└── css/
    └── styles.css          Dark-themed responsive UI
```

## Setup

### 1. Database

```bash
mysql -u root -p < setup.sql
```

### 2. PHP configuration

Edit `config.php` and fill in your MySQL credentials:

```php
define('DB_HOST', 'localhost');
define('DB_USER', 'your_user');
define('DB_PASS', 'your_password');
define('DB_NAME', 'secure_board');
```

### 3. Web server

Drop the project folder inside your web root (e.g. `htdocs/`, `www/`) and
open `http://localhost/448/` in your browser.

Requires PHP 8.0+ with the `mysqli` extension enabled.

### 4. Try it with three users

Open the same URL in **three separate browser profiles** (or use
private/incognito windows so localStorage is isolated).

1. **Register** as `alice` in profile 1
2. **Register** as `bob` in profile 2
3. **Register** as `charlie` in profile 3
4. As Alice, post a message to Bob only — Charlie sees a locked card
5. As Alice, post a message to all three — everyone decrypts it

## Security model & limitations (for class discussion)

| Property | Status |
|---|---|
| Confidentiality | Server never sees plaintext |
| Integrity | AES-GCM authentication tag detects tampering |
| Key compromise | Attacker who steals localStorage gets private key |
| Server trust | Server sees sender, timestamp, ciphertext, and recipient list |
| No forward secrecy | A compromised private key can decrypt past messages |
| No authentication | Username-only login — possession of private key is the only proof |

These limitations are intentional simplifications for a course project.
Production systems would add TLS client certificates, a KDF, key rotation, etc.
