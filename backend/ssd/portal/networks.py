"""Where people may use the portal from, and the tickets that change it.

An empty list means no restriction. Once it has an entry, every page (sign-in included) only answers to listed
public or private addresses. Nobody edits the list directly: an administrator opens a ticket to add or remove an
address, and it takes effect when a manager and someone on the firewall team have both approved it. The requester
can't approve, and one person can't approve for both teams.

Tickets also carry a priority, an assignee and comments. Those organize the work; none of them grants a right to approve.
"""
from __future__ import annotations

import ipaddress
import time
from dataclasses import dataclass

from ..auth.emails import canonical_email
from ..auth.rbac import Permission, Role
from .config import EMAIL
from .display import mask_email
from .service import Actor, Conflict, Forbidden, Invalid, NotFound, PortalService, ServiceError

MAX_NETWORKS = 200
WIDEST = {4: 8, 6: 19}  # anything wider is almost certainly a typing mistake


class NetworkBlocked(ServiceError):
    status = 403


def _ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        ip = ipaddress.ip_address((text or "").strip().split("%")[0])
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def parse_network(text: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    try:
        net = ipaddress.ip_network((text or "").strip(), strict=False)
    except ValueError:
        raise Invalid("Enter an IP address like 203.0.113.10, or a range like 203.0.113.0/24.") from None
    if net.version == 6 and net.network_address.ipv4_mapped:
        raise Invalid("Enter this address in its IPv4 form.")
    if net.prefixlen < WIDEST[net.version]:
        raise Invalid("This range is too wide. Enter a smaller one.")
    if net.is_loopback:
        raise Invalid("This is the server's own address. Enter the address people connect from.")
    if net.is_multicast or net.is_unspecified or net.network_address.is_unspecified:
        raise Invalid("People can't connect from this address. Enter your office or VPN's address.")
    return net


def show(network: str) -> str:
    """A single address reads better without its /32 or /128."""
    net = ipaddress.ip_network(network)
    return str(net.network_address) if net.num_addresses == 1 else str(net)


TEAMS = {"manager": "Manager", "firewall": "Firewall team"}
PRIORITIES = ("high", "medium", "low")
VIEWS = {"open": "Open", "mine": "Assigned to me", "closed": "Closed", "all": "All"}
MAX_COMMENT = 2000


def ticket_number(ticket_id: int) -> str:
    return f"NET-{ticket_id:04d}"


@dataclass(frozen=True)
class Outcome:
    number: str
    status: str
    action: str
    shown: str


class NetworkPolicy:
    def __init__(self, svc: PortalService) -> None:
        self.svc, self.db, self.cfg = svc, svc.db, svc.cfg
        self._reported: dict[str, float] = {}

    # ---- enforcement -----------------------------------------------------------------------
    def _listed(self) -> list[str]:
        return [r["network"] for r in self.db.all("SELECT network FROM share_networks")]

    @staticmethod
    def _covers(listed: list[str], address: str) -> bool:
        ip = _ip(address)
        return not listed or (ip is not None and any(ip in net for net in map(ipaddress.ip_network, listed)
                                                     if net.version == ip.version))

    def allows(self, address: str) -> bool:
        return self._covers(self._listed(), address)

    def _on_server(self, address: str) -> bool:
        ip = _ip(address)
        return ip is not None and ip.is_loopback and not self.cfg.https

    def enforce(self, address: str, *, forwarded: bool) -> None:
        """Called for every request before anything else happens.

        The server's own browser is let in so a mistake can be put right, but only where the portal is served directly.
        Behind HTTPS there is always a proxy, and a badly configured one makes everyone look local.
        """
        if (self._on_server(address) and not forwarded) or self.allows(address):
            return
        now = time.time()
        if now - self._reported.get(address, 0) > 600:  # one record per address every 10 minutes
            if len(self._reported) > 5000:
                self._reported.clear()
            self._reported[address] = now
            self.svc.audit("network.blocked", "denied", details={"reason": "network_not_approved", "ip": address})
        raise NetworkBlocked(f"Secure Share only works from an approved network. You're connecting from {address or 'an unknown address'}. "
                             "Connect to the office network or VPN, or ask an administrator to request access for this address.")

    # ---- approvers -------------------------------------------------------------------------
    def approvers(self, actor: Actor) -> list[dict]:
        self.svc.require(actor, Permission.GRANT_ACCESS)
        active = {e for people in self._active().values() for e in people}
        return [dict(r, active=r["email"] in active)
                for r in self.db.all("SELECT * FROM network_approvers ORDER BY team DESC, email")]

    def _active(self) -> dict[str, list[str]]:
        """Approvers who can still sign in. Where roles come from the identity provider, it decides that."""
        out: dict[str, list[str]] = {t: [] for t in TEAMS}
        for r in self.db.all("SELECT n.email, n.team, a.role, a.status, a.expires_at FROM network_approvers n"
                             " LEFT JOIN app_access a ON a.email = n.email"):
            if self.cfg.access_source != "idp" and (
                    r["status"] != "active" or (r["expires_at"] or time.time() + 1) < time.time()
                    or r["role"] == Role.AUDITOR.value):
                continue
            out[r["team"]].append(r["email"])
        return out

    def team_of(self, actor: Actor) -> str | None:
        if not actor.can(Permission.APPROVE_REQUEST):  # auditors stay read-only
            return None
        r = self.db.one("SELECT team FROM network_approvers WHERE email=?", (actor.email,))
        return r["team"] if r else None

    def set_approver(self, actor: Actor, email: str, team: str) -> None:
        self.svc.require(actor, Permission.GRANT_ACCESS, stepup=True)
        email = (email or "").strip()
        if not EMAIL.match(email):
            raise Invalid("Enter a valid email address.")
        email = canonical_email(email)
        if email.rsplit("@", 1)[1] not in self.cfg.auth.allowed_domains:
            raise Invalid("Enter an address in an allowed domain.")
        if team not in TEAMS:
            raise Invalid("Choose Manager or Firewall team.")
        if email == actor.email:
            raise Conflict("You can't make yourself an approver. Ask another administrator.")
        if self.cfg.access_source != "idp":
            r = self.db.one("SELECT role, status FROM app_access WHERE email=?", (email,))
            if r is None or r["status"] != "active":
                raise Invalid("Give this person access first, then make them an approver.")
            if r["role"] == Role.AUDITOR.value:
                raise Invalid("Auditors are read-only, so they can't approve tickets.")
        self.db.run("INSERT INTO network_approvers(email, team, added_by, added_at) VALUES (?,?,?,?) ON CONFLICT(email)"
                    " DO UPDATE SET team=excluded.team, added_by=excluded.added_by, added_at=excluded.added_at",
                    (email, team, actor.email, time.time()))
        self._history(email, "approver_added", team, actor)

    def remove_approver(self, actor: Actor, email: str) -> None:
        self.svc.require(actor, Permission.GRANT_ACCESS, stepup=True)
        r = self.db.one("SELECT team FROM network_approvers WHERE email=?", (email,))
        if r is None:
            raise Conflict("This person is no longer an approver.")
        self.db.run("DELETE FROM network_approvers WHERE email=?", (email,))
        self._history(email, "approver_removed", r["team"], actor)

    def _history(self, email: str, action: str, team: str, actor: Actor) -> None:
        self.db.run("INSERT INTO access_history(ts, email, action, role, actor, justification) VALUES (?,?,?,?,?,?)",
                    (time.time(), email, action, None, actor.email, f"Network tickets: {TEAMS[team]}"))
        self.svc.audit("network." + action, "success", actor, details={"target": mask_email(email), "kind": team})

    # ---- the list and its tickets ----------------------------------------------------------
    def list(self, actor: Actor) -> list[dict]:
        self.svc.require(actor, Permission.MANAGE_NETWORKS)
        rows = self.db.all("SELECT s.*, (SELECT t.id FROM network_tickets t WHERE t.network = s.network"
                           " AND t.status='pending') AS open_ticket FROM share_networks s ORDER BY added_at")
        for r in rows:
            r["shown"] = show(r["network"])
            r["here"] = self._covers([r["network"]], actor.ip)
        return rows

    def missing_teams(self, actor: Actor) -> list[str]:
        """Teams with nobody who could approve a ticket from this person."""
        return [TEAMS[t] for t, people in self._active().items() if not set(people) - {actor.email}]

    def request_add(self, actor: Actor, network: str, label: str, reason: str, priority: str = "medium") -> str:
        self.svc.require(actor, Permission.MANAGE_NETWORKS, stepup=True)
        net = str(parse_network(network))
        label = (label or "").strip()
        if not 2 <= len(label) <= 80:
            raise Invalid("Give this network a name, such as Head office.")
        listed = self._listed()
        if net in listed:
            raise Conflict(f"{show(net)} is already on the list.")
        if len(listed) >= MAX_NETWORKS:
            raise Conflict(f"The list is full ({MAX_NETWORKS} networks). Combine some into ranges.")
        return self._open(actor, "add", net, label, reason, priority)

    def request_remove(self, actor: Actor, network_id: int, reason: str) -> str:
        self.svc.require(actor, Permission.MANAGE_NETWORKS, stepup=True)
        r = self.db.one("SELECT network, label FROM share_networks WHERE id=?", (network_id,))
        if r is None:
            raise Conflict("This network was already removed.")
        return self._open(actor, "remove", r["network"], r["label"], reason)

    def _open(self, actor: Actor, action: str, net: str, label: str, reason: str, priority: str = "medium") -> str:
        self._check_priority(priority)
        reason = (reason or "").strip()
        if not 5 <= len(reason) <= 500:
            raise Invalid("Say why this change is needed (5-500 characters).")
        missing = self.missing_teams(actor)
        if missing:
            raise Conflict(f"Nobody can approve this yet. Add an approver for: {', '.join(missing)}.")
        with self.db.tx() as con:
            dup = con.execute("SELECT id FROM network_tickets WHERE network=? AND status='pending'", (net,)).fetchone()
            if dup:
                raise Conflict(f"{ticket_number(dup['id'])} is already open for {show(net)}.")
            tid = con.execute("INSERT INTO network_tickets(action, network, label, reason, requested_by, requested_at,"
                              " priority, status) VALUES (?,?,?,?,?,?,?,'pending')",
                              (action, net, label, reason, actor.email, time.time(), priority)).lastrowid
        number = ticket_number(tid)
        self.svc.audit("network.ticket_open", "success", actor, ref=number, details={"action": action, "target": net})
        for people in self._active().values():
            for email in people:
                if email != actor.email:
                    self.svc.notify(email, "ticket.new", str(tid), f"{number} needs your approval: {action} {show(net)} ({label}).")
        return number

    def can_view(self, actor: Actor) -> bool:
        return actor.can(Permission.VIEW_AUDIT) or self.team_of(actor) is not None

    def tickets(self, actor: Actor) -> list[dict]:
        if not self.can_view(actor):
            self.svc.audit("authz.denied", "denied", actor, details={"reason": "network_tickets"})
            raise Forbidden()
        rows = self.db.all("SELECT * FROM network_tickets ORDER BY status='pending' DESC, CASE WHEN status='pending' THEN"
                           " CASE priority WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END END, id DESC LIMIT 500")
        return [self._describe(r, actor) for r in rows]

    def waiting(self, actor: Actor) -> int:
        """Open tickets this person can decide."""
        if self.team_of(actor) is None:
            return 0
        return sum(1 for t in self.tickets(actor) if t["can_decide"])

    def ticket(self, actor: Actor, tid: int) -> dict:
        r = self.db.one("SELECT * FROM network_tickets WHERE id=?", (tid,))
        if r is None or not self.can_view(actor):
            raise NotFound()
        t = self._describe(r, actor)
        if t["status"] == "pending":
            t["effect"] = self._effect(t, actor.ip)
            if t["can_work"]:
                t["people"] = self._workers(actor) | ({t["assignee"]} if t["assignee"] else set())
        t["activity"] = self._activity(r)
        return t

    # ---- working on a ticket ---------------------------------------------------------------
    def can_work(self, actor: Actor) -> bool:
        """Comment, assign and prioritize. Auditors can read tickets but never write to them."""
        return actor.can(Permission.MANAGE_NETWORKS) or self.team_of(actor) is not None

    def _workers(self, actor: Actor) -> set[str]:
        """People a ticket can be assigned to: approvers and administrators who can still sign in."""
        people = {e for team in self._active().values() for e in team} | {actor.email}
        if self.cfg.access_source != "idp":
            people |= {r["email"] for r in self.db.all(
                "SELECT email FROM app_access WHERE role=? AND status='active' AND (expires_at IS NULL OR expires_at > ?)",
                (Role.ADMIN.value, time.time()))}
        return people

    @staticmethod
    def _check_priority(priority: str) -> None:
        if priority not in PRIORITIES:
            raise Invalid("Choose a high, medium or low priority.")

    def _for_work(self, actor: Actor, tid: int) -> dict:
        t = self.db.one("SELECT * FROM network_tickets WHERE id=?", (tid,))
        if t is None or not self.can_view(actor):
            raise NotFound()
        if not self.can_work(actor):
            self.svc.audit("authz.denied", "denied", actor, details={"reason": "network_ticket_write"})
            raise Forbidden()
        return t

    @staticmethod
    def _event(con, tid: int, actor: Actor, kind: str, text: str = "") -> None:
        con.execute("INSERT INTO network_ticket_events(ticket_id, ts, email, kind, text) VALUES (?,?,?,?,?)",
                    (tid, time.time(), actor.email, kind, text))

    def comment(self, actor: Actor, tid: int, text: str) -> str:
        t = self._for_work(actor, tid)
        text = (text or "").replace("\r\n", "\n").strip()
        if not text:
            raise Invalid("Write a comment first.")
        if len(text) > MAX_COMMENT:
            raise Invalid(f"Keep comments to {MAX_COMMENT} characters.")
        with self.db.tx() as con:
            self._event(con, tid, actor, "comment", text)
        number = ticket_number(tid)
        self.svc.audit("network.ticket_comment", "success", actor, ref=number)
        # Only people who can still open the ticket hear about it. The comment itself stays on the ticket.
        involved = {t["requested_by"], t["assignee"]} | {r["email"] for r in self.db.all(
            "SELECT email FROM network_ticket_events WHERE ticket_id=? UNION SELECT email FROM network_decisions"
            " WHERE ticket_id=?", (tid, tid))}
        for email in (involved & self._workers(actor)) - {actor.email}:
            self.svc.notify(email, "ticket.comment", str(tid), f"{actor.name} commented on {number}.")
        return number

    def update_ticket(self, actor: Actor, tid: int, priority: str, assignee: str) -> bool:
        """Set the priority and assignee. Returns False when nothing was different."""
        self._for_work(actor, tid)
        self._check_priority(priority)
        assignee = canonical_email(assignee.strip()) if (assignee or "").strip() else None
        workers = self._workers(actor)
        number = ticket_number(tid)
        with self.db.tx() as con:
            t = con.execute("SELECT * FROM network_tickets WHERE id=?", (tid,)).fetchone()
            if t["status"] != "pending":
                raise Conflict("This ticket is already closed.")
            new_priority, new_assignee = t["priority"] != priority, t["assignee"] != assignee
            if new_assignee and assignee and assignee not in workers:
                raise Invalid("Assign it to an approver or an administrator.")
            con.execute("UPDATE network_tickets SET priority=?, assignee=? WHERE id=?", (priority, assignee, tid))
            if new_priority:
                self._event(con, tid, actor, "priority", f"{t['priority']} to {priority}")
            if new_assignee:
                self._event(con, tid, actor, "assigned", assignee or "")
        if new_priority:
            self.svc.audit("network.ticket_priority", "success", actor, ref=number, details={"status": priority})
        if new_assignee:
            self.svc.audit("network.ticket_assign", "success", actor, ref=number,
                           details={"target": mask_email(assignee) if assignee else "nobody"})
            if assignee and assignee != actor.email:
                self.svc.notify(assignee, "ticket.assigned", str(tid), f"{actor.name} assigned {number} to you.")
        return new_priority or new_assignee

    def _activity(self, r: dict) -> list[dict]:
        """Everything that happened, oldest first. Opening and decisions come from their own records."""
        out = [{"ts": r["requested_at"], "email": r["requested_by"], "kind": "opened", "text": ""}]
        out += [{"ts": d["decided_at"], "email": d["email"], "kind": "approved" if d["approved"] else "rejected",
                 "text": d["note"], "team": TEAMS[d["team"]]}
                for d in self.db.all("SELECT * FROM network_decisions WHERE ticket_id=?", (r["id"],))]
        out += self.db.all("SELECT ts, email, kind, text FROM network_ticket_events WHERE ticket_id=? ORDER BY id", (r["id"],))
        if r["status"] == "approved":
            out.append({"ts": r["closed_at"], "email": "", "kind": "applied", "text": ""})
        return sorted(out, key=lambda e: e["ts"])

    def _describe(self, r: dict, actor: Actor) -> dict:
        done = {d["team"]: d for d in self.db.all("SELECT * FROM network_decisions WHERE ticket_id=?", (r["id"],))}
        team = self.team_of(actor)
        pending = r["status"] == "pending"
        return dict(r, number=ticket_number(r["id"]), shown=show(r["network"]),
                    steps=[(TEAMS[t], done.get(t)) for t in TEAMS],
                    waiting_for=[TEAMS[t] for t in TEAMS if t not in done] if pending else [],
                    my_team=TEAMS.get(team or ""),
                    can_decide=pending and team is not None and team not in done and r["requested_by"] != actor.email
                    and all(d["email"] != actor.email for d in done.values()),
                    can_work=self.can_work(actor), mine=r["assignee"] == actor.email,
                    can_cancel=pending and actor.can(Permission.MANAGE_NETWORKS))

    def _effect(self, t: dict, address: str) -> str:
        now = self._listed()
        after = [n for n in now if n != t["network"]] + ([t["network"]] if t["action"] == "add" else [])
        if not after:
            return "This is the last network on the list. Once it's removed, people can use Secure Share from any address."
        text = ("This is the first network on the list. Once it's added, Secure Share works only from there."
                if not now else "People will be able to use Secure Share from this network." if t["action"] == "add"
                else "People will no longer be able to use Secure Share from this network.")
        return text if self._on_server(address) or self._covers(after, address) else f"{text} The address you're using now, {address}, won't be allowed."

    def decide(self, actor: Actor, tid: int, approve: bool, note: str) -> Outcome:
        self.svc.require(actor, Permission.APPROVE_REQUEST, stepup=True)
        note = (note or "").strip()[:500]
        team = self.team_of(actor)
        if team is None:
            raise NotFound()
        if not approve and len(note) < 5:
            raise Invalid("Say why you're rejecting it (at least 5 characters).")
        now = time.time()
        number = ticket_number(tid)
        with self.db.tx() as con:
            t = con.execute("SELECT * FROM network_tickets WHERE id=?", (tid,)).fetchone()
            if t is None:
                raise NotFound()
            if t["status"] != "pending":
                raise Conflict("This ticket is already closed.")
            if t["requested_by"] == actor.email:
                raise Forbidden("You can't decide on your own ticket.")
            done = con.execute("SELECT team, email FROM network_decisions WHERE ticket_id=?", (tid,)).fetchall()
            if any(d["team"] == team for d in done):
                raise Conflict(f"{TEAMS[team]} approval was already given.")
            if any(d["email"] == actor.email for d in done):
                raise Forbidden("A different person must approve for the other team.")
            con.execute("INSERT INTO network_decisions(ticket_id, team, email, approved, note, decided_at)"
                        " VALUES (?,?,?,?,?,?)", (tid, team, actor.email, int(approve), note, now))
            status = "rejected" if not approve else "approved" if len(done) + 1 == len(TEAMS) else "pending"
            if status != "pending":
                con.execute("UPDATE network_tickets SET status=?, closed_at=? WHERE id=?", (status, now, tid))
            if status == "approved" and t["action"] == "add":
                con.execute("INSERT OR IGNORE INTO share_networks(network, label, added_by, added_at, ticket_id)"
                            " VALUES (?,?,?,?,?)", (t["network"], t["label"], t["requested_by"], now, tid))
            elif status == "approved":
                con.execute("DELETE FROM share_networks WHERE network=?", (t["network"],))
            t = dict(t)
        self.svc.audit("network.ticket_approve" if approve else "network.ticket_reject", "success", actor, ref=number,
                       details={"action": t["action"], "target": t["network"], "kind": team})
        if status == "approved":
            self.svc.audit("network." + t["action"], "success", actor, ref=number, details={"target": t["network"]})
        result = {"pending": f"was approved by the {TEAMS[team].lower()} and needs one more approval",
                  "approved": "was approved and is now in effect", "rejected": f"was rejected by the {TEAMS[team].lower()}"}
        self.svc.notify(t["requested_by"], "ticket." + status, str(tid), f"{number} ({show(t['network'])}) {result[status]}.")
        return Outcome(number, status, t["action"], show(t["network"]))

    def cancel(self, actor: Actor, tid: int) -> str:
        self.svc.require(actor, Permission.MANAGE_NETWORKS)
        with self.db.tx() as con:
            if not con.execute("UPDATE network_tickets SET status='cancelled', closed_at=? WHERE id=? AND status='pending'",
                               (time.time(), tid)).rowcount:
                raise Conflict("This ticket is already closed.")
            self._event(con, tid, actor, "cancelled")
        self.svc.audit("network.ticket_cancel", "success", actor, ref=ticket_number(tid))
        return ticket_number(tid)

    def clear_from_server(self) -> int:
        """Recovery from the server's command line, for when nobody can reach the portal."""
        n = self.db.run("DELETE FROM share_networks")
        self.svc.audit("network.clear", "success", details={"count": n, "method": "server command"})
        return n
