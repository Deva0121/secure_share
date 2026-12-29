"""After an update, a browser must never show a new page with an old stylesheet."""
from __future__ import annotations

import os
import re

import pytest

from ssd.paths import FRONTEND_ROOT
from ssd.portal.app import Assets

TEMPLATES = sorted(FRONTEND_ROOT.rglob("*.html"))


@pytest.mark.parametrize("path", TEMPLATES, ids=lambda p: str(p.relative_to(FRONTEND_ROOT)))
def test_templates_never_link_an_unversioned_file(path):
    assert not re.search(r'(href|src)="/ui/', path.read_text(encoding="utf-8")), "use {{ asset('...') }}"


def test_every_linked_file_exists_and_is_kept_by_the_browser(app):
    c = app.test_client()
    links = re.findall(r'(?:href|src)="(/ui/[^"]+)"', c.get("/login").get_data(as_text=True))
    assert len(links) >= 4
    for url in links:
        r = c.get(url)
        assert r.status_code == 200 and "immutable" in r.headers["Cache-Control"], url


def test_address_changes_with_the_content(tmp_path):
    f = tmp_path / "a.css"
    f.write_text("one")
    a = Assets(tmp_path)
    first = a.url("a.css")
    assert a.url("a.css") == first
    f.write_text("two")
    os.utime(f, ns=(1, 1))
    assert a.url("a.css") != first


@pytest.mark.parametrize("url", ["/ui/styles/base.css", "/ui/styles/base.css?v=old"])
def test_other_addresses_are_checked_every_time(app, url):
    c = app.test_client()
    r = c.get(url)
    assert r.status_code == 200 and r.headers["Cache-Control"] == "no-cache" and r.headers["ETag"]
    again = c.get(url, headers={"If-None-Match": r.headers["ETag"]})
    assert again.status_code == 304 and again.headers["Cache-Control"] == "no-cache"


def test_missing_files_are_not_found(app):
    c = app.test_client()
    for url in ("/ui/styles/nope.css", "/ui/styles/nope.css?v=1", "/ui/styles/../../config/portal-dev.toml"):
        assert c.get(url).status_code == 404


def test_fonts_and_icons_do_not_use_up_the_request_limit(app):
    css = (FRONTEND_ROOT / "styles" / "base.css").read_text(encoding="utf-8")
    urls = set(re.findall(r'url\("(/ui/[^"]+)"\)', css))
    assert urls
    c = app.test_client()
    for url in urls:
        r = c.get(url)
        assert r.status_code == 200 and "max-age=3600" in r.headers["Cache-Control"], url
