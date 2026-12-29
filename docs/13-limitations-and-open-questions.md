# Limitations (don't let anyone claim these are done)

- **Production KEK provider (Azure Key Vault/HSM) isn't implemented.** `get_kek_provider` raises at startup for anything other than `local-dev`, and config validation only allows `local-dev` in development. This is the one blocker for production use.
- **With Google sign-in, MFA can't be enforced.** Google ID tokens don't report 2-Step Verification, so it depends on each account's own settings.
- **The desktop app (PySide6/Tor) isn't part of this delivery.** The shared modules it would reuse are in place: crypto, keystore, logging redaction, token validation, RBAC and the audit store.
- **Sealing keys live on the server.** Per-recipient sealing adds key separation and signatures, but the server holds every private key in its OS keystore, so it isn't end-to-end encryption.
- **The audit chain can't detect truncation of the newest records.** Deleting rows from the end leaves a valid shorter chain. Mitigation to add: periodically anchor the head MAC to an external store or SIEM. There's no SIEM export yet.
- **Rate limits are per process and in memory.** Use a proxy or WAF limit as well if you run more than one instance.
- **Notifications are in-app only.** No email/Teams delivery. There's no live directory lookup (Graph/Okta); recipients are typed email addresses checked against `allowed_domains`.
- **XLSX and PDF exports are minimal**, built with the standard library: no styling, PDF is Latin-1 text.
- **Device and network policy engines aren't enforced.** English only.
- **The browser can't always clear the clipboard.** Reveal pages clear it after 30 s only when the browser allows it, and only if the clipboard still holds our value.
- **Builds aren't byte-for-byte reproducible.**
- **Post-quantum protection covers sealing, not every connection.** Secrets and file keys are sealed with ML-KEM-768 and ML-DSA-65 alongside the classical algorithms. HTTPS is handled by the reverse proxy: enable the `X25519MLKEM768` TLS 1.3 group there, or recorded traffic is only classically protected. Sign-in tokens are still RS256, which the identity provider controls.
- **Rotating keys makes earlier packages unreadable**, both sent and received, because only the current key pair is kept.
- **The sealing design is built from standard algorithms but hasn't had an independent review.**
