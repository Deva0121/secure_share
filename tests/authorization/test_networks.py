"""The portal limited to approved addresses, changed only by tickets that a manager and the firewall team approve."""
from __future__ import annotations

import pytest

from conftest import DOMAIN, grant, stepup
from ssd.portal.networks import parse_network, show
from ssd.portal.service import Invalid

OFFICE, HOME = "203.0.113.10", "198.51.100.7"
WHY = "New office opens"


def at(ip):
    return {"environ_overrides": {"REMOTE_ADDR": ip}}


def count(portal, table="share_networks"):
    return portal.db.one(f"SELECT COUNT(*) n FROM {table}")["n"]


@pytest.fixture
def admin(login):
    a = login("admin")
    stepup(a)
    return a


def make_approver(admin, portal, name, team):
    if not portal.db.one("SELECT 1 FROM app_access WHERE email=?", (f"{name}@{DOMAIN}",)):
        grant(portal, f"{name}@{DOMAIN}")
    return admin.post("/admin/access/approver", {"email": f"{name}@{DOMAIN}", "team": team})


@pytest.fixture
def team(admin, portal, login):
    make_approver(admin, portal, "mona", "manager")
    make_approver(admin, portal, "fred", "firewall")
    out = login("mona"), login("fred")
    for b in out:
        stepup(b)
    return out


def ask(admin, network=OFFICE, label="Head office", reason=WHY):
    return admin.post("/admin/networks/add", {"network": network, "label": label, "reason": reason})


def decide(b, tid=1, decision="approve", note=""):
    return b.post(f"/tickets/{tid}/decide", {"decision": decision, "note": note})


def allow(admin, team, network=OFFICE):
    assert ask(admin, network).status_code == 302
    for b in team:
        decide(b, admin.app.extensions["ssp"].db.one("SELECT MAX(id) n FROM network_tickets")["n"])


# ---- approval ---------------------------------------------------------------------------------
def test_an_address_is_added_only_after_both_teams_approve(portal, admin, team):
    mona, fred = team
    ask(admin)
    assert count(portal) == 0
    page = mona.get("/tickets/1").get_data(as_text=True)
    assert "NET-0001" in page and WHY in page and "first network" in page
    decide(mona)
    assert count(portal) == 0 and portal.networks.allows(HOME)
    decide(fred)
    row = portal.db.one("SELECT * FROM share_networks")
    assert row["network"] == f"{OFFICE}/32" and row["ticket_id"] == 1
    assert portal.db.one("SELECT status FROM network_tickets")["status"] == "approved"


def test_removing_needs_a_ticket_and_both_teams_too(portal, admin, team):
    allow(admin, team)
    nid = portal.db.one("SELECT id FROM share_networks")["id"]
    admin.post("/admin/networks/remove", {"id": nid, "reason": "Office closed"})
    assert count(portal) == 1
    assert "any address" in team[0].get("/tickets/2").get_data(as_text=True)
    decide(team[1], 2)
    assert count(portal) == 1
    decide(team[0], 2)
    assert count(portal) == 0


def test_either_team_can_reject_with_a_reason(portal, admin, team):
    ask(admin)
    decide(team[0])
    decide(team[1], decision="reject")
    assert portal.db.one("SELECT status FROM network_tickets")["status"] == "pending"  # no reason given
    decide(team[1], decision="reject", note="Not one of ours")
    assert portal.db.one("SELECT status FROM network_tickets")["status"] == "rejected"
    assert decide(team[1]).status_code == 302 and count(portal) == 0
    assert "Not one of ours" in admin.get("/tickets/1").get_data(as_text=True)


def test_one_team_cannot_approve_twice(portal, admin, team, login):
    make_approver(admin, portal, "max", "manager")
    mel = login("max")
    stepup(mel)
    ask(admin)
    for b in (team[0], team[0], mel):
        decide(b)
    assert count(portal) == 0 and count(portal, "network_decisions") == 1


def test_one_person_cannot_approve_for_both_teams(portal, admin, team):
    ask(admin)
    decide(team[0])
    make_approver(admin, portal, "mona", "firewall")
    decide(team[0])
    assert count(portal) == 0 and count(portal, "network_decisions") == 1


def test_nobody_approves_their_own_ticket(portal, admin, team):
    portal.db.run("INSERT INTO network_approvers VALUES (?,?,?,?)", (f"admin@{DOMAIN}", "manager", "test", 0))
    ask(admin)
    decide(admin)
    assert count(portal, "network_decisions") == 0


def test_administrators_cannot_approve_or_appoint_themselves(portal, admin, team):
    ask(admin)
    assert decide(admin).status_code == 404
    admin.post("/admin/access/approver", {"email": f"admin@{DOMAIN}", "team": "manager"})
    assert count(portal, "network_approvers") == 2 and count(portal, "network_decisions") == 0


def test_a_ticket_needs_someone_who_can_approve_it(portal, admin):
    assert ask(admin).status_code == 409 and count(portal, "network_tickets") == 0
    make_approver(admin, portal, "mona", "manager")
    assert "Firewall team" in ask(admin).get_data(as_text=True)
    make_approver(admin, portal, "fred", "firewall")
    portal.db.run("UPDATE app_access SET status='disabled' WHERE email=?", (f"fred@{DOMAIN}",))
    assert ask(admin).status_code == 409


def test_auditors_and_strangers_cannot_be_approvers(portal, admin):
    grant(portal, f"aud@{DOMAIN}", "auditor")
    for email in (f"aud@{DOMAIN}", f"nobody@{DOMAIN}", "x@evil.example", "junk"):
        admin.post("/admin/access/approver", {"email": email, "team": "manager"})
    assert count(portal, "network_approvers") == 0


def test_an_approver_who_was_removed_cannot_decide(portal, admin, team):
    ask(admin)
    admin.post("/admin/access/approver", {"email": f"mona@{DOMAIN}", "action": "remove"})
    assert decide(team[0]).status_code == 404 and team[0].get("/tickets").status_code == 403


def test_decisions_and_requests_need_a_recent_sign_in(portal, admin, team):
    ask(admin)
    portal.db.run("UPDATE sessions SET auth_time=0")
    assert decide(team[0]).headers["Location"].endswith("next=/tickets/1")
    assert "/auth/stepup" in ask(admin, HOME).headers["Location"]
    assert count(portal, "network_tickets") == 1 and count(portal, "network_decisions") == 0


def test_cancel_and_duplicates(portal, admin, team):
    ask(admin)
    assert ask(admin).status_code == 409
    assert team[0].post("/tickets/1/cancel").status_code == 403
    admin.post("/tickets/1/cancel")
    decide(team[0])
    assert portal.db.one("SELECT status FROM network_tickets")["status"] == "cancelled"
    assert count(portal, "network_decisions") == 0 and ask(admin).status_code == 302


def test_who_can_see_tickets(login, portal, admin, team):
    ask(admin)
    aud, bob = login("aud", role="auditor"), login("bob")
    assert aud.get("/tickets/1").status_code == 200 and "NET-0001" in aud.get("/tickets").get_data(as_text=True)
    assert bob.get("/tickets").status_code == 403 and bob.get("/tickets/1").status_code == 404
    assert 'href="/tickets"' not in bob.get("/dashboard").get_data(as_text=True)
    assert "1 network ticket needs" in team[0].get("/dashboard").get_data(as_text=True)
    assert "/tickets/1" in team[1].get("/settings/notifications").get_data(as_text=True)


@pytest.mark.parametrize("role", ["user", "auditor"])
def test_only_administrators_ask_and_appoint(login, portal, role):
    b = login("someone", role=role)
    stepup(b)
    assert b.get("/admin/networks").status_code == 403 and ask(b).status_code == 403
    assert b.post("/admin/networks/remove", {"id": 1, "reason": WHY}).status_code == 403
    assert b.post("/admin/access/approver", {"email": f"x@{DOMAIN}", "team": "manager"}).status_code == 403


def test_every_step_is_recorded(portal, admin, team):
    allow(admin, team)
    for event in ("network.approver_added", "network.ticket_open", "network.ticket_approve", "network.add"):
        assert portal.audit.query(event=event), event
    assert portal.audit.query(event="network.add")[0]["share_ref"] == "NET-0001"


# ---- the gate ---------------------------------------------------------------------------------
def test_no_list_means_no_limit(login):
    assert login("alice").get("/dashboard", **at(HOME)).status_code == 200


def test_every_page_is_closed_to_other_addresses(app, login, portal, admin, team):
    allow(admin, team)
    alice = login("alice")
    for url in ("/login", "/dashboard", "/secrets/new", "/admin/networks", "/nope"):
        r = alice.get(url, **at(HOME))
        assert r.status_code == 403 and HOME in r.get_data(as_text=True), url
        assert alice.email not in r.get_data(as_text=True)
    assert alice.post("/secrets/new", {}, **at(HOME)).status_code == 403
    r = alice.post("/files/upload", {}, headers={"Accept": "application/json"}, **at(HOME))
    assert r.status_code == 403 and "approved network" in r.get_json()["error"]
    assert alice.get("/dashboard", **at(OFFICE)).status_code == 200
    assert app.test_client().get("/ui/styles/base.css", **at(HOME)).status_code == 200
    assert len(portal.audit.query(event="network.blocked")) == 1  # one record, not one per request


def test_private_ranges_ipv6_and_mapped_addresses(login, admin, team):
    for n in ("10.20.0.0/16", "192.168.1.5", "2001:db8:5::/48"):
        allow(admin, team, n)
    alice = login("alice")
    for ip, ok in (("10.20.9.9", True), ("10.21.0.1", False), ("192.168.1.5", True), ("192.168.1.6", False),
                   ("2001:db8:5::9", True), ("2001:db8:6::9", False), ("::ffff:10.20.0.5", True)):
        assert (alice.get("/dashboard", **at(ip)).status_code == 200) is ok, ip


def test_the_servers_own_browser_is_let_in_but_not_a_proxy_on_it(login, admin, team):
    allow(admin, team)
    assert admin.get("/dashboard").status_code == 200
    for header in ("X-Forwarded-For", "X-Real-IP", "Forwarded", "Via"):
        assert admin.get("/dashboard", headers={header: "127.0.0.1"}).status_code == 403, header


def test_local_addresses_get_no_exception_behind_https(make_app):
    app = make_app(public_origin="https://share.example.test")
    p = app.extensions["ssp"]
    p.db.run("INSERT INTO share_networks(network, label, added_by, added_at) VALUES ('203.0.113.10/32','x','x',0)")
    assert app.test_client().get("/login", base_url="https://share.example.test").status_code == 403


def test_forwarded_header_is_only_believed_with_a_trusted_proxy(make_app):
    for n, code in ((0, 403), (1, 200)):
        app = make_app(trusted_proxy_count=n)
        db = app.extensions["ssp"].db
        db.run("INSERT OR IGNORE INTO share_networks(network, label, added_by, added_at)"
               " VALUES ('203.0.113.10/32','x','x',0)")
        r = app.test_client().get("/login", headers={"X-Forwarded-For": OFFICE}, **at("10.0.0.2"))
        assert r.status_code == code


def test_recovery_from_the_server(portal, admin, team):
    allow(admin, team)
    assert portal.networks.clear_from_server() == 1
    assert count(portal) == 0 and portal.audit.query(event="network.clear")


@pytest.mark.parametrize("bad", ["", "office", "203.0.113", "0.0.0.0/0", "0.0.0.0", "224.0.0.1", "10.0.0.0/7", "::/0",
                                 "203.0.113.1/33", "::ffff:203.0.113.5", "127.0.0.1", "::1", "<script>"])
def test_bad_addresses_are_refused(admin, portal, team, bad):
    assert ask(admin, bad).status_code == 400
    assert count(portal, "network_tickets") == 0
    with pytest.raises(Invalid):
        parse_network(bad)


def test_display():
    assert show("203.0.113.10/32") == "203.0.113.10" and show("203.0.113.0/24") == "203.0.113.0/24"


# ---- working on a ticket ------------------------------------------------------------------------
def update(b, tid=1, priority="medium", assignee=""):
    return b.post(f"/tickets/{tid}/update", {"priority": priority, "assignee": assignee})


def row(portal, tid=1):
    return portal.db.one("SELECT * FROM network_tickets WHERE id=?", (tid,))


def told(portal, name, kind):
    return portal.db.one("SELECT COUNT(*) n FROM notifications WHERE email=? AND kind=?", (f"{name}@{DOMAIN}", kind))["n"]


def test_comments_are_kept_escaped_and_announced(portal, admin, team):
    ask(admin)
    team[0].post("/tickets/1/comment", {"text": " <b>Is this</b> the new\r\nrouter? "})
    page = admin.get("/tickets/1").get_data(as_text=True)
    assert "&lt;b&gt;Is this&lt;/b&gt; the new\nrouter?" in page and "<b>Is this" not in page
    assert told(portal, "admin", "ticket.comment") == 1 and told(portal, "mona", "ticket.comment") == 0
    assert "router" not in admin.get("/settings/notifications").get_data(as_text=True)
    assert portal.audit.query(event="network.ticket_comment")[0]["share_ref"] == "NET-0001"
    for bad in ("", "   ", "x" * 2001):
        team[0].post("/tickets/1/comment", {"text": bad})
    assert count(portal, "network_ticket_events") == 1


def test_priority_and_assignee(portal, admin, team):
    ask(admin)
    assert row(portal)["priority"] == "medium" and row(portal)["assignee"] is None
    update(team[0], priority="high", assignee=f"fred@{DOMAIN}")
    assert (row(portal)["priority"], row(portal)["assignee"]) == ("high", f"fred@{DOMAIN}")
    assert told(portal, "fred", "ticket.assigned") == 1 and count(portal, "network_ticket_events") == 2
    update(team[0], priority="high", assignee=f"fred@{DOMAIN}")
    assert count(portal, "network_ticket_events") == 2  # saving the same thing is not a change
    assert "NET-0001" in team[1].get("/tickets?show=mine").get_data(as_text=True)
    assert "NET-0001" not in team[0].get("/tickets?show=mine").get_data(as_text=True)
    update(team[0], priority="high")
    assert row(portal)["assignee"] is None


def test_updates_are_checked(portal, admin, team):
    grant(portal, f"bob@{DOMAIN}")
    ask(admin)
    before = row(portal)
    update(admin, priority="urgent")
    update(admin, assignee=f"bob@{DOMAIN}")
    update(admin, assignee="x@evil.example")
    assert row(portal) == before
    assert admin.post("/admin/networks/add", {"network": HOME, "label": "Home", "reason": WHY, "priority": "x"}).status_code == 400
    assert count(portal, "network_tickets") == 1


def test_being_assigned_gives_no_right_to_approve(portal, admin, team, login):
    grant(portal, f"adam@{DOMAIN}", "administrator")
    adam = login("adam", role="administrator")
    stepup(adam)
    ask(admin)
    update(admin, assignee=f"adam@{DOMAIN}")
    assert row(portal)["assignee"] == f"adam@{DOMAIN}"
    assert decide(adam).status_code == 404 and count(portal, "network_decisions") == 0


def test_only_people_working_on_tickets_can_write_to_them(portal, admin, team, login):
    ask(admin)
    before = row(portal)
    for name, role, code in (("aud", "auditor", 403), ("bob", "user", 404)):
        b = login(name, role=role)
        assert b.post("/tickets/1/comment", {"text": "hello"}).status_code == code
        assert update(b, priority="high").status_code == code
    aud = login("aud", role="auditor").get("/tickets/1").get_data(as_text=True)
    assert "Add a comment" not in aud and "Update ticket" not in aud and "Activity" in aud
    assert row(portal) == before and count(portal, "network_ticket_events") == 0
    assert admin.post("/tickets/99/comment", {"text": "hello"}).status_code == 404
    assert admin.post("/tickets/1/comment", {"text": "hello"}, csrf=False).status_code in (400, 403)


def test_history_shows_every_step_in_order(portal, admin, team):
    ask(admin)
    update(team[0], priority="high")
    team[1].post("/tickets/1/comment", {"text": "Looks right"})
    decide(team[0], note="Agreed")
    decide(team[1])
    from conftest import actor_for
    t = portal.networks.ticket(actor_for(portal, f"mona@{DOMAIN}"), 1)
    assert [e["kind"] for e in t["activity"]] == ["opened", "priority", "comment", "approved", "approved", "applied"]
    update(admin, priority="low")
    assert row(portal)["priority"] == "high"  # closed tickets are settled
    ask(admin, HOME)
    admin.post("/tickets/2/cancel")
    assert "cancelled the ticket" in admin.get("/tickets/2").get_data(as_text=True)


def test_ticket_views_and_order(portal, admin, team):
    allow(admin, team)
    ask(admin, HOME)
    admin.post("/admin/networks/add", {"network": "10.1.0.0/16", "label": "VPN", "reason": WHY, "priority": "high"})
    ask(admin, "10.2.0.0/16")
    page = lambda q="": admin.get("/tickets" + q).get_data(as_text=True).split("<tbody>")[1]
    shown = page()
    assert "NET-0001" not in shown and shown.index("NET-0003") < shown.index("NET-0004") < shown.index("NET-0002")
    assert "NET-0001" in page("?show=closed") and "NET-0002" not in page("?show=closed")
    assert "NET-0001" in page("?show=all") and page("?show=junk").count("NET-") == shown.count("NET-")


def test_tickets_from_before_this_version_still_open(tmp_path):
    import sqlite3

    from ssd.portal.db import PortalDB
    con = sqlite3.connect(tmp_path / "old.sqlite3")
    con.execute("CREATE TABLE network_tickets (id INTEGER PRIMARY KEY AUTOINCREMENT, action TEXT NOT NULL, network TEXT NOT NULL,"
                " label TEXT NOT NULL, reason TEXT NOT NULL, requested_by TEXT NOT NULL, requested_at REAL NOT NULL,"
                " status TEXT NOT NULL, closed_at REAL)")
    con.execute("INSERT INTO network_tickets VALUES (1,'add','10.0.0.0/8','x','why it','a@b.co',1,'pending',NULL)")
    con.commit()
    con.close()
    r = PortalDB(tmp_path / "old.sqlite3").one("SELECT priority, assignee FROM network_tickets")
    assert r == {"priority": "medium", "assignee": None}
