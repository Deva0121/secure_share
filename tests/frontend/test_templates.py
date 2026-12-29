from __future__ import annotations

import re

import pytest

from conftest import stepup
from ssd.paths import FRONTEND_ROOT

TEMPLATES = sorted(p for p in FRONTEND_ROOT.rglob("*.html"))


@pytest.mark.parametrize("path", TEMPLATES, ids=lambda p: str(p.relative_to(FRONTEND_ROOT)))
def test_no_inline_script_or_style(path):
    text = path.read_text(encoding="utf-8")
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", text, re.I), "inline <script> breaks CSP"
    assert not re.search(r"\sstyle\s*=", text, re.I), "style= attribute breaks CSP"
    assert not re.search(r"<style\b", text, re.I)
    assert not re.search(r"\son[a-z]+\s*=", text, re.I), "inline event handler"
    assert not re.search(r"(src|href)=\"https?://", text, re.I), "external asset"


USER_PAGES = ["/dashboard", "/secrets/new", "/secrets/sent", "/secrets/received", "/approvals", "/requests",
              "/files", "/settings", "/settings/keys", "/settings/notifications"]
ADMIN_PAGES = ["/admin/access", "/admin/access/history", "/admin/networks", "/tickets", "/admin/security", "/admin/roles", "/audit"]


@pytest.mark.parametrize("url", USER_PAGES)
def test_user_pages_render_for_user(login, url):
    r = login("bob").get(url)
    assert r.status_code == 200
    assert "Secure Share" in r.get_data(as_text=True)


@pytest.mark.parametrize("url", ADMIN_PAGES)
def test_admin_pages_render_for_admin(login, url):
    a = login("admin")
    stepup(a)
    assert a.get(url).status_code == 200


@pytest.mark.parametrize("url", ADMIN_PAGES)
def test_admin_pages_forbidden_for_user(login, url):
    assert login("bob").get(url).status_code == 403


@pytest.mark.parametrize("url,code", [("/secrets/new", 403), ("/files", 403), ("/approvals", 403),
                                      ("/settings/keys", 403), ("/admin/access", 403), ("/audit", 200),
                                      ("/admin/roles", 200), ("/dashboard", 200)])
def test_auditor_page_access(login, url, code):
    a = login("aud", role="auditor")
    stepup(a)
    assert a.get(url).status_code == code


def test_nav_filtered_by_permissions(login):
    user_html = login("bob").get("/dashboard").get_data(as_text=True)
    assert "/admin/access" not in user_html and "/audit" not in user_html
    admin = login("admin")
    admin_html = admin.get("/dashboard").get_data(as_text=True)
    assert "/admin/access" in admin_html and "/audit" in admin_html
    aud_html = login("aud", role="auditor").get("/dashboard").get_data(as_text=True)
    assert "/secrets/new" not in aud_html and "/audit" in aud_html


def test_anonymous_pages_redirect_to_login(app):
    c = app.test_client()
    for url in USER_PAGES + ADMIN_PAGES:
        r = c.get(url)
        assert r.status_code == 302 and "/login" in r.headers["Location"], url


def test_forms_carry_csrf_token(login):
    html = login("bob").get("/secrets/new").get_data(as_text=True)
    assert 'name="csrf_token"' in html and 'name="csrf-token"' in html


def test_works_without_javascript_reveal_has_meta_refresh_fallback():
    text = (FRONTEND_ROOT / "pages" / "secrets" / "reveal.html").read_text()
    assert 'http-equiv="refresh"' in text
