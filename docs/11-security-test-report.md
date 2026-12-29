# Security rules and the tests that prove them (Part B self-review)

Regenerate the run results with `python -m ssd.portal.security_scan <outdir>`. That writes `junit.xml` and `report.json`.

| Rule | Status | Tests |
|---|---|---|
| 1. Fail closed (config, IdP, unknown role, overage) | Done | `test_missing_config_fails_closed`, `test_invalid_*_fields_rejected`, `test_unimplemented_kek_provider_refuses_to_start`, `test_production_requires_client_secret_env`, `test_rejections[overage_*,no_role]`, `test_idp_error_and_bad_token_fail_closed` |
| 2. Authorization in the service layer | Done | `test_standard_user_cannot_call_admin_ops`, `test_auditor_read_only`, `test_local_os_admin_is_irrelevant`, `test_only_owner_can_approve_no_admin_bypass` |
| 3. Token validation, PKCE, state | Done | `test_tokens.py` (all), `test_pkce_s256_rfc7636_vector`, `test_callback_*` |
| 4. Capability tokens, Argon2id access key + pepper, backoff/lock | Done | `test_tokens_are_256_bit_and_unique`, `test_pin_hash_and_verify`, `test_pin_backoff_and_lockout`, `test_correct_pin_unlocks` |
| 5. AES-256-GCM, AAD, DEK per object, SealedValue | Done | `test_gcm_roundtrip_tamper_and_aad`, `test_vault_value_binds_object_id`, `test_sealed_value_*`, `test_chunked_file_*` |
| 6. One-time semantics; GET never consumes | Done | `test_get_never_consumes`, `test_concurrent_one_time_retrieve_succeeds_exactly_once` |
| 7. No identity leaks; generic errors; uniform 404 | Done | `test_idor_non_recipient_gets_404`, `test_unknown_route_and_wrong_method_are_generic_404`, `test_live_waitress_strips_server_header` |
| 8. HTTP hardening | Done | `test_security_headers_present`, `test_bad_host_rejected`, `test_csrf_required_on_every_post`, `test_rate_limit`, `test_oidc_happy_path_and_session_cookie_flags`, `test_secure_cookie_and_host_prefix_on_https`, `test_no_inline_script_or_style` |
| 9. Files: sanitize, safe_join, scan, quarantine | Done | `test_sanitize_filename`, `test_safe_join_blocks_traversal`, `test_infected_file_rejected`, `test_unknown_verdict_rejected`, `test_size_limit` |
| 10. Redacted logging; audit detail allowlist | Done | `test_redaction_patterns`, `test_filter_applied_to_args_and_tracebacks`, `test_details_allowlist_drops_secrets` |
| 11. HMAC audit chain | Done | `test_chain_verifies`, `test_edit_detected`, `test_delete_detected`, `test_reorder_detected`, `test_wrong_key_fails_verification` |
| 12. Tor binary pinning | N/A to the portal | Desktop product, not built in this delivery |
| 13. No secrets in TOML; three dev switches | Done | `test_invalid_auth_fields_rejected[client_secret]`, `test_dev_login_needs_all_three_switches` |
| 14. Pinned, hash-locked deps; SBOM | Partly done | `packaging/requirements.lock` (hashes). SBOM: `cyclonedx-py environment -o sbom.json` at build time |
