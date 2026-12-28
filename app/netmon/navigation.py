"""Return destinations shared by sign-in, inventory and finding triage."""
import re
from urllib.parse import parse_qsl, quote, unquote, urlencode

from starlette.datastructures import URL
from starlette.responses import RedirectResponse

_UNSAFE = re.compile(r"[\x00-\x1f\x7f\\]")


def _safe_path(path: str) -> bool:
    # Reject segments a browser or proxy could normalize outside the selected route.
    # Inspect decoded forms without changing how legitimate data is encoded on return.
    for _ in range(4):
        if _UNSAFE.search(path) or any(part in (".", "..") for part in path.split("/")):
            return False
        try:
            decoded = unquote(path, errors="strict")
        except UnicodeDecodeError:
            return False
        if decoded == path:
            return True
        path = decoded
    return False


def safe_next(n: str) -> str:
    """Build a local URL from an allowed route and its suffix, or go to the overview."""
    if not n or _UNSAFE.search(n) or n in ("/netmon", "/netmon/"):
        return "/"
    path = n.partition("#")[0].partition("?")[0]
    if not _safe_path(path):
        return "/"
    if path.startswith("/netmon/"):
        return "/netmon/" + n.removeprefix("/netmon/")
    if path == "/visualize" or path.startswith("/visualize/"):
        return "/visualize" + n.removeprefix("/visualize")
    if path == "/docs" or path.startswith("/docs/"):
        return "/docs" + n.removeprefix("/docs")
    if path == "/api/v0/console" or path.startswith("/api/v0/console/"):
        return "/api/v0/console" + n.removeprefix("/api/v0/console")
    return "/"


def message_redirect(url: str, msg: str) -> RedirectResponse:
    """Set one status message on a validated local destination."""
    target = URL(safe_next(url))
    # Keep repeated filters, but only the current operation may supply the banner.
    fields = [(k, v) for k, v in parse_qsl(target.query, keep_blank_values=True) if k != "msg"]
    fields.append(("msg", msg))
    return RedirectResponse(target.replace(query=urlencode(fields, quote_via=quote)), 303)
