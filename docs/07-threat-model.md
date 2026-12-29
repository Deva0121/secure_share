# Secure Share Portal: threat model

## Assets
| ID | Asset |
|---|---|
| A1 | Secret plaintext (passwords, keys, connection strings) |
| A2 | Shared files |
| A3 | Data encryption keys and the KEK |
| A4 | Session ids, CSRF tokens, OIDC state/nonce/verifier |
| A5 | Access keys (hashes) and the PIN pepper |
| A6 | Audit log and its HMAC key |
| A7 | Access grants (who may enter, with which role) |

## Data flow and trust boundaries

```mermaid
flowchart LR
  subgraph Browser["Browser (untrusted)"]
    U[User]
  end
  subgraph Edge["TLS reverse proxy"]
    P[Proxy]
  end
  subgraph Host["Portal host (trusted)"]
    W[Waitress + Flask]
    S[Service layer<br/>authorize every call]
    DB[(portal.sqlite3<br/>ciphertext only)]
    AU[(audit.sqlite3<br/>HMAC chain)]
    FS[(storage/ encrypted<br/>quarantine/)]
    KS[[OS keystore<br/>pepper, HMAC key, sealing keys]]
    KEK[[KEK provider]]
    AV[Defender MpCmdRun]
  end
  IDP[(Okta / Entra ID)]
  U -- HTTPS --> P -- HTTP loopback --> W --> S
  S --> DB & AU & FS
  S --> KS & KEK
  S --> AV
  U -. OIDC redirect .-> IDP -. code .-> W
  W -- code + PKCE verifier + client secret --> IDP
```

## STRIDE

| ID | Threat | Control | Proving test |
|---|---|---|---|
| S1 | Forged or replayed ID token | RS256 allowlist, JWKS signature, iss/aud/exp/nbf/iat (120 s skew), nonce, tid, domain allowlist | `test_tokens.py::test_rejections` (17 cases), `test_entra_wrong_tenant_and_missing_oid` |
| S2 | Login CSRF / authorization-code injection | Random state + PKCE S256, pending record bound to a cookie, single use, 10 min TTL | `test_callback_state_mismatch_rejected`, `test_callback_state_is_single_use`, `test_stray_callback_without_pending_is_ignored` |
| S3 | Mailbox re-use by a different directory object | Grant bound to the first oid seen | `test_oid_binding_blocks_mailbox_reuse` |
| T1 | Tampering with stored ciphertext | AES-GCM with AAD = object id; DEK wrap bound to id; chunked file AAD includes index and a final flag | `test_tampered_ciphertext_denied`, `test_chunked_file_roundtrip_and_tamper`, `test_chunked_file_truncation_detected`, `test_tampered_file_refused` |
| T2 | Audit log edited, deleted or reordered | HMAC-SHA256 chain over id + row; key in OS keystore | `test_edit_detected`, `test_delete_detected`, `test_reorder_detected`, `test_chain_banner_reports_tamper` |
| T3 | Sealed package swapped or altered | Ed25519 and ML-DSA-65 signatures over metadata + ciphertext, both required; metadata bound to object id, use and recipient | `test_tampered_package_rejected`, `test_every_field_is_authenticated`, `test_package_is_bound_to_use_object_and_recipient` |
| T4 | Database copied today, opened later with a quantum computer | Hybrid X25519 + ML-KEM-768 key agreement; AES-256 for data; fixed suite, no downgrade | `test_both_shared_secrets_are_needed`, `test_classical_only_package_rejected` |
| R1 | User denies an action | Every success and denial audited with actor oid/upn | `test_full_happy_path`, `test_admin_grant_requires_stepup_and_is_audited` |
| I1 | Secret leaks into DB/logs/audit/cookies | Only ciphertext stored; RedactingFilter on all handlers; detail allowlist; access key shown via direct render, never flashed | `test_no_secret_in_db_logs_audit_or_urls`, `test_details_allowlist_drops_secrets`, `test_redaction_patterns` |
| I2 | IDOR on secrets/files | Owner/recipient check in the service; uniform 404 | `test_idor_non_recipient_gets_404`, `test_non_recipient_and_owner_download_404` |
| I3 | Secret cached by browser/proxy | `Cache-Control: no-store` on every dynamic response; reveal only in a POST response | `test_full_happy_path`, `test_security_headers_present` |
| I4 | Error messages reveal internals or auth failure reasons | Generic pages; safe auth messages | `test_error_pages_do_not_leak_exceptions`, `test_idp_error_and_bad_token_fail_closed` |
| I5 | Exports leak secrets / spreadsheet formula injection | Exports built from audit rows only; cells neutralised | `test_exports_contain_no_secret_values`, `test_csv_formula_injection_neutralised` |
| D1 | Brute force / flooding | Per-IP rate limits (general, auth, access key); Waitress body/connection limits | `test_rate_limit`, `test_pin_backoff_and_lockout` |
| D2 | Disk exhaustion via uploads | Per-file and count limits; free-space check | `test_size_limit` |
| M1 | Malware shared as a file or as text | Everything but passwords inspected; blocked unless explicitly clean; stored bytes must match the scanned hash; results kept for auditors | `test_inspection.py` |
| E1 | Standard user reaches admin functions | `PortalService.require()` on every operation | `test_standard_user_cannot_call_admin_ops`, `test_admin_pages_forbidden_for_user` |
| E2 | Admin bypasses owner approval | Approve is owner-only in the service; no admin path | `test_only_owner_can_approve_no_admin_bypass` |
| E3 | Auditor decrypts data | Auditor role has no secret/file permissions | `test_auditor_read_only`, `test_idor_non_recipient_gets_404` |
| E4 | Stale session performs a sensitive action | Step-up (`auth_time` within 300 s) for audit, access changes, key rotation, opted-in secrets | `test_audit_requires_stepup`, `test_fresh_auth_required`, `test_stepup_uses_prompt_login_max_age_zero` |
| E5 | Double-spend of a one-time view | `BEGIN IMMEDIATE` + conditional `UPDATE ... WHERE status='approved'` | `test_concurrent_one_time_retrieve_succeeds_exactly_once` |
| E6 | Dev sign-in reachable in production | Three switches; config refuses `dev_login` outside development | `test_dev_login_404_unless_all_three_switches`, `test_invalid_portal_fields_rejected` |
