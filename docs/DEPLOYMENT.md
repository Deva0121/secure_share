# Deploying the Secure Share portal

> The production KEK provider isn't implemented yet. Until `azure-keyvault` (or an HSM provider) exists in `portal/crypto_store.py`, a production config refuses to start. The steps below describe the target deployment.

## Topology
Users connect over HTTPS to a reverse proxy (IIS ARR, nginx or an Azure App Gateway). The proxy terminates TLS and forwards to Waitress on `127.0.0.1:8080`. Set `trusted_proxy_count = 1` so the portal trusts exactly one `X-Forwarded-*` hop. The proxy must overwrite, not append, `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host`.

Turn on the hybrid post-quantum TLS 1.3 group `X25519MLKEM768` at the proxy (for example, nginx built with OpenSSL 3.5 or newer: `ssl_ecdh_curve X25519MLKEM768:X25519;`).

**Allowed networks** (Administration > Networks) compare the visitor's IP address, so the portal must see the real one. Set `trusted_proxy_count` to the exact number of proxies in front of it, and make sure the outer proxy overwrites `X-Forwarded-For`. If it's 0 behind a proxy, everyone appears to come from the proxy; if it's too high, addresses can be forged. The page shows the address the portal sees, so check it there **before the first address is approved**: from then on every page, sign-in included, answers only to approved addresses.

If a mistake locks everyone out, stop the portal on the server and run `python -m ssd.portal --allow-any-network`. It empties the list and records that in the event log. In development without HTTPS, a browser on the server itself is always let in.

Changes need two approvers, set under Administration > People: a manager and someone on the firewall team. Neither can be the person who asked, and an administrator can't make themselves one. Administrators do choose the approvers, so auditors should watch for `network.approver_added` in the event log.

## Host
1. Create a dedicated service account. Give only that account access to `data_dir` (`icacls <dir> /inheritance:r /grant:r svc-secureshare:(OI)(CI)F`).
2. Keep `data_dir` on an encrypted volume (BitLocker). It holds ciphertext, the audit DB and the quarantine folder.
3. Set these service environment variables. Never put them in TOML:
   - `SSD_PORTAL_CONFIG`: path to the production TOML
   - `SSD_OIDC_CLIENT_SECRET`: the confidential client secret
   - Optional: `SSD_AUDIT_HMAC_KEY`, `SSD_PIN_PEPPER` (base64, 32 bytes). Otherwise these are created in Windows Credential Manager for the service account.
4. Make sure Microsoft Defender is enabled and `MpCmdRun.exe` exists. If it can't be run, every upload is rejected.
5. Run as a service (for example with NSSM): `python -m ssd.portal`. A file lock prevents two instances sharing one `data_dir`.

## Identity provider
**Google (Gmail, the default config):** in Google Cloud Console, create an OAuth consent screen and then an OAuth client ID of type *Web application* with redirect `https://<origin>/auth/callback`. Set `mode = "google_oidc"`, `client_id = "<id>.apps.googleusercontent.com"`, `allowed_domains = ["gmail.com"]` and `require_mfa = false`, and put the secret in `SSD_OIDC_CLIENT_SECRET`. Google tokens carry no roles, so `access_source` must be `managed`. The portal rejects tokens where `email_verified` isn't true.

**Okta (OIDC Web app):** sign-in redirect `https://<origin>/auth/callback`, grant type Authorization Code with PKCE required, a groups claim filtered to `SecureShare-*`, and a sign-on policy that requires MFA. Fill in `[auth] issuer`, `client_id` and `group_role_map`.

**Entra ID:** register a web app with redirect `https://<origin>/auth/callback` and a client secret. Define the app roles `SecureShare.User`, `SecureShare.Admin` and `SecureShare.Auditor`. Turn on assignment required, and add a Conditional Access policy that requires MFA. Fill in `tenant_id`, `client_id` and `app_role_map`.

With `access_source = "managed"` (the default), passing IdP sign-in isn't enough. A user also needs an active grant on **Admin › Access**. The first administrators come from `bootstrap_admins`.

## Release checklist
- `python -m pytest` passes with no skipped security tests
- `pip install --require-hashes -r packaging/requirements.lock`. Regenerate the lock on Windows if pip complains about platform-only dependencies such as `colorama`.
- `cyclonedx-py environment -o sbom.json`, then produce `SHA256SUMS.txt` for the release
- `python -m ssd.portal.security_scan <outdir>`, and attach `report.json` to the change ticket
