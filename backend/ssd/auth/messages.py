"""User-facing auth messages. They never reveal *why* a sign-in failed."""
from __future__ import annotations

SAFE_AUTH_MESSAGES = {
    "signin_failed": "Sign-in could not be completed. Try again or contact your administrator.",
    "access_required": "Your account does not have access to Secure Share.",
    "session_expired": "Your session has ended. Sign in again to continue.",
    "stepup_required": "Confirm your identity to continue.",
    "signed_out": "You have been signed out.",
}


def safe(key: str) -> str:
    return SAFE_AUTH_MESSAGES.get(key, SAFE_AUTH_MESSAGES["signin_failed"])
