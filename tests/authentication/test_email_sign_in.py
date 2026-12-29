"""The sign-in page takes an email address only to pre-fill the identity provider's page."""
from __future__ import annotations

import pytest

from conftest import DOMAIN, Browser


def test_email_is_passed_to_the_identity_provider(app, provider):
    b = Browser(app)
    b.refresh_csrf()
    r = b.post("/auth/start", {"email": f" Alice@{DOMAIN} ", "next": "/files"})
    assert r.status_code == 302 and r.headers["Location"].startswith("https://idp.")
    assert provider.last_begin["login_hint"] == f"alice@{DOMAIN}"
    assert "ssp_oidc" in r.headers["Set-Cookie"] and b.get("/dashboard").status_code == 302  # not signed in


@pytest.mark.parametrize("email", ["", "alice", "x@evil.example", f"x@{DOMAIN}.evil.example", "a" * 300 + f"@{DOMAIN}"])
def test_other_addresses_are_refused_before_leaving_the_site(app, provider, email):
    b = Browser(app)
    b.refresh_csrf()
    r = b.post("/auth/start", {"email": email})
    assert r.status_code == 400 and DOMAIN in r.get_data(as_text=True) and not provider.last_begin


def test_sign_in_form_needs_csrf_and_has_no_password_field(app):
    b = Browser(app)
    assert b.post("/auth/start", {"email": f"a@{DOMAIN}"}, csrf=False).status_code == 400
    assert 'type="password"' not in b.get("/login").get_data(as_text=True)


def test_only_the_configured_identity_provider_may_receive_form_redirects(app):
    csp = app.test_client().get("/login").headers["Content-Security-Policy"]
    assert "form-action 'self' https://idp.ambaricloud.example;" in csp
    assert csp.count("https://") == 1 and "unsafe" not in csp and "*" not in csp
