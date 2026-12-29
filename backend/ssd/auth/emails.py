"""Email canonicalisation so one mailbox can't appear under several spellings."""
from __future__ import annotations

GMAIL_DOMAINS = frozenset({"gmail.com", "googlemail.com"})


def canonical_email(email: str) -> str:
    """Lower-case; for Gmail also drop dots and +tags and map googlemail.com to gmail.com.

    Gmail ignores dots and anything after '+' in the local part, so 'J.Doe+x@googlemail.com'
    and 'jdoe@gmail.com' are the same inbox. Grants, recipients and sign-ins all use this form.
    """
    email = (email or "").strip().lower()
    if email.count("@") != 1:
        return email
    local, domain = email.split("@")
    if domain in GMAIL_DOMAINS:
        local = local.split("+", 1)[0].replace(".", "")
        domain = "gmail.com"
    return f"{local}@{domain}"
