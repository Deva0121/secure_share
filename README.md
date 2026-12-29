# Secure Share: Portal

This is a web portal for sharing secrets and files inside AmbariCloud. Each secret goes through a fixed sequence:

1. The owner shares a secret.
2. Each recipient requests it and gives a justification.
3. The owner approves the request.
4. If the owner set them, the recipient enters the access key and/or signs in again with MFA.
5. The recipient sees the secret once, for a limited time.
6. The view is used up inside the same database transaction.
7. Every step is recorded in a tamper-evident audit log.

| Area | What's implemented |
|---|---|
| Sign-in | Okta (the default config), Google or Entra ID OIDC (Authorization Code + PKCE S256, RS256 only, full claim validation), server-side sessions, 15 min idle / 8 h absolute timeout, step-up re-auth (`prompt=login`, `max_age=0`) |
| Access | Managed, default-deny access list (`app_access`) with bootstrap admins, oid binding, expiry, history; or roles from IdP claims |
| Roles | `user`, `administrator`, `auditor`. Checked only in the service layer. Admins can't approve or decrypt other people's secrets. Auditors are read-only |
| Secrets | AES-256-GCM, one DEK per secret wrapped by a KEK provider, AAD bound to the object id. Approval gate, generated 40-character access key (never reused, stored only as an Argon2id+pepper hash) with exponential backoff and hard lock, one-time views, 15/30/60 s timed reveal, expiry up to 6 hours, audited copy |
| Sealing | Hybrid post-quantum, per recipient, for secrets and file keys: X25519 + ML-KEM-768 (FIPS 203), HKDF-SHA256, AES-256-GCM, signed with Ed25519 + ML-DSA-65 (FIPS 204). `pgp_mode = off/prefer/required`; `prefer` creates missing keys automatically |
| Inspection | Every file type and every text secret is checked before it is shared. Files: Microsoft Defender (`MpCmdRun`). Text: Windows AMSI, in memory. Passwords are exempt and recorded as such. Malware, or anything the engine can't check, is never shared. Results are kept for auditors under **Audit > Scan results** and in the tamper-evident log |
| Networks | The whole portal can be limited to approved public or private IP addresses. Each addition or removal is a ticket (`NET-0001`) that needs a manager and the firewall team; nobody approves their own. Tickets have a priority, an assignee, comments and a full activity history; none of these gives anyone the right to approve. Checked before every request; blocked attempts are audited |
| Files | Up to 1 GB each. Quarantine, scan, then chunked AES-256-GCM at rest. Only named recipients can download. Integrity is checked before streaming. Expired or revoked files are deleted |
| Audit | HMAC-SHA256 chain, detail allowlist, tamper banner, filters, CSV/XLSX/PDF export (formula-injection safe) |
| HTTP | Strict CSP (no `unsafe-inline`), CSRF on every POST, Host allowlist, rate limits, `no-store`, no `Server` header, generic errors, 404 for both "not found" and "not yours" |

## Quick start (Windows PowerShell)

```powershell
py -3 -m venv .venv            # Python 3.10 or newer
.\.venv\Scripts\python -m pip install -e .[dev]
.\.venv\Scripts\python -m pytest

$env:PYTHONPATH="$PWD\backend"; $env:SSD_PORTAL_CONFIG="$PWD\config\portal-dev.toml"; $env:SSD_ALLOW_DEV_LOGIN="1"
.\.venv\Scripts\python -m ssd.portal          # http://127.0.0.1:8080
```

Or just run `.\run-dev.ps1`.

Sign-in uses **Okta** (`https://your-org.okta.com`) with your AD-synced users. With `access_source = "domain"` (the default), any verified `@example.com` user who is assigned to the Okta app and completes MFA can sign in. They're added on **Access** as a *User* on first sign-in. Admins use **Access** to make someone an Administrator or Auditor, or to disable or revoke a user. Set `access_source = "managed"` instead if you want to approve every person by hand. Set `bootstrap_admins` in `config/portal-dev.toml` to your own Okta login before the first start.

### Okta app setup
1. In https://your-org-admin.okta.com go to **Applications > Applications > Create App Integration**. Choose **OIDC - OpenID Connect**, then **Web Application**.
2. Grant type: **Authorization Code**. Sign-in redirect URI: `http://127.0.0.1:8080/auth/callback`. Sign-out redirect URI: `http://127.0.0.1:8080/auth/signed-out`.
3. Under **Assignments**, assign the people or groups who may use Secure Share.
4. Copy the **Client ID** into `[auth] client_id`, and set `$env:SSD_OIDC_CLIENT_SECRET` to the **Client secret**.
5. Make the app's authentication policy require MFA. The portal rejects tokens whose `amr` claim doesn't show MFA.

For local testing without Okta, open **Developer sign-in** on the login page and pick a role: User, Administrator or Auditor.

To check the antivirus, sign in as an administrator and open **Administration > Security > Test the antivirus**. On a computer without Microsoft Defender, set `scanner = "dev-eicar"` in `config/portal-dev.toml` (development only; it recognises nothing but a test file).

## Layout

```
backend/ssd/            shared core: crypto, keystore, logging redaction, auth (rbac, tokens, oidc), core/store (audit)
backend/ssd/portal/     config, db, webauth, http hardening, service layer, secrets, files, pgp, scanner, reports, app
frontend/components/    base.html, auth_base.html, _ui.html macros
frontend/pages/         auth, dashboard, secrets, files, audit, admin, settings
frontend/styles|scripts CSS design system , CSP-safe JS (progressive enhancement)
frontend/assets/        self-hosted Schibsted Grotesk and Atkinson Hyperlegible Mono fonts (SIL Open Font License), envelope tint pattern
config/                 portal-dev.toml, portal-production.example.toml
tests/                  backend, authentication, authorization, api, security, frontend
docs/                   threat model, security test map, deployment, limitations
```

## Security self-check

```powershell
.\.venv\Scripts\python -m ssd.portal.security_scan analysis\10-security-test-results\portal-scan
```

This runs the test suite to `junit.xml`, runs pip-audit against `packaging/requirements.lock` if pip-audit is installed, and checks the malware scanner. It writes a report, which the **Security** admin page shows.

## Not done yet

See `docs/13-limitations-and-open-questions.md`. The main gap is that the production KEK provider (Azure Key Vault/HSM) isn't implemented, so a production config **refuses to start**. That's deliberate: the portal fails closed rather than run with a weak key.
