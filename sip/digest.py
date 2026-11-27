"""SIP Digest authentication verification.

The public functions operate on a mutable server-side store.  The store has
three conventional sections:

``nonces``
    Mapping of issued nonce values to their expiry as a POSIX timestamp.
``used``
    Set of nonce values that have already been consumed.
``counts``
    Mapping of nonce values to the last accepted nonce count.

Callers own the store and may keep it in memory or in a shared cache.  All
timestamps are seconds since the epoch.
"""

from __future__ import annotations

import hashlib
import re

ALLOWED_QOP = frozenset({"auth"})

_PARAM_RE = re.compile(
    r"([A-Za-z][A-Za-z0-9_-]*)\s*=\s*(?:\"([^\"]*)\"|([^,\s]+))"
)


def _md5(value: str) -> str:
    return hashlib.md5(value.encode("utf-8")).hexdigest()


def parse_auth(header: str) -> dict:
    """Parse a Digest authorization header into a parameter dictionary."""
    if not isinstance(header, str) or not header.strip():
        raise ValueError("empty digest header")

    text = header.strip()
    if text[:7].lower() == "digest ":
        text = text[7:]

    params: dict[str, str] = {}
    for match in _PARAM_RE.finditer(text):
        key = match.group(1).lower()
        value = match.group(2) if match.group(2) is not None else match.group(3)
        params[key] = value

    if not params:
        raise ValueError("invalid digest header")

    if not params.get("nonce"):
        raise ValueError("missing nonce")

    return params


def check_nonce(store: dict, nonce: str, now: float) -> bool:
    """Return whether a nonce is usable and spend it for this request.

    A nonce is usable only when it was issued by this server, has not
    expired, and has not been consumed before.  A usable nonce is recorded
    in ``used`` immediately so the same value can never authenticate a
    second request.
    """
    if not nonce:
        return False

    nonces = store.get("nonces", {})
    if nonce not in nonces:
        return False

    # Reject nonces whose validity window has elapsed.
    if float(nonces[nonce]) <= float(now):
        return False

    used = store.setdefault("used", set())
    if nonce in used:
        return False

    # Spend the nonce before returning so a replay cannot reuse it.
    used.add(nonce)
    return True


def check_nc(nonce: str, nc: str, store: dict) -> bool:
    """Return whether a nonce count is acceptable for the given nonce.

    The count is a hexadecimal value that must increase strictly on every
    request using the same nonce.  Reusing a count (replay) or sending a
    non-increasing one is rejected.  The last accepted count is only
    advanced on success.
    """
    counts = store.setdefault("counts", {})
    try:
        value = int(str(nc), 16)
    except (TypeError, ValueError):
        return False

    previous = counts.get(nonce)
    if previous is not None and value <= previous:
        return False

    counts[nonce] = value
    return True


def compute_response(auth: dict, method: str, uri: str, password: str) -> str:
    """Compute the Digest response value for a request."""
    username = auth.get("username", "")
    realm = auth.get("realm", "")
    nonce = auth.get("nonce", "")
    nc = auth.get("nc", "")
    cnonce = auth.get("cnonce", "")
    qop = auth.get("qop", "")

    ha1 = _md5(f"{username}:{realm}:{password}")
    # HA2 binds the digest to the request method and URI so that changing
    # either of them invalidates the response.
    ha2 = _md5(f"{method}:{uri}")

    if qop:
        material = f"{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}"
    else:
        material = f"{ha1}:{nonce}:{ha2}"
    return _md5(material)


def check_qop(auth: dict, allowed) -> bool:
    """Return whether the request qop is allowed.

    A missing qop or one outside the configured allowed set is rejected.
    """
    qop = auth.get("qop")
    if not qop:
        return False
    return qop in frozenset(allowed)


def verify(
    store: dict,
    header: str,
    method: str,
    uri: str,
    password: str,
    now: float,
) -> dict:
    """Verify one Digest authorization header for one request."""
    try:
        auth = parse_auth(header)
    except ValueError as exc:
        return {"ok": False, "reason": str(exc)}

    nonce = auth.get("nonce", "")
    if not check_nonce(store, nonce, now):
        return {"ok": False, "reason": "nonce not usable"}

    if not check_nc(nonce, auth.get("nc", ""), store):
        return {"ok": False, "reason": "nonce count rejected"}

    if not check_qop(auth, ALLOWED_QOP):
        return {"ok": False, "reason": "qop not allowed"}

    expected = compute_response(auth, method, uri, password)
    if auth.get("response", "") != expected:
        return {"ok": False, "reason": "response mismatch"}

    return {"ok": True, "reason": "ok"}


def validate_auth(auth: dict) -> list[str]:
    """Return a list of problems found in a parsed authorization object."""
    problems: list[str] = []
    if not auth.get("nonce"):
        problems.append("missing nonce")
    if not auth.get("nc"):
        problems.append("missing nc")
    if not auth.get("qop"):
        problems.append("missing qop")
    return problems


def auth_batch(requests, store: dict, now: float) -> dict:
    """Verify a sequence of request mappings independently.

    Each request carries its own authorization header and is verified on
    its own merits; nonces or other state are never shared between
    requests.  State changes caused by one request (consuming a nonce,
    advancing a nonce count) still apply to the shared server store, so a
    replay inside the batch is rejected like any other.
    """
    results = []
    for request in requests:
        results.append(
            verify(
                store,
                request["header"],
                request["method"],
                request["uri"],
                request["password"],
                now,
            )
        )

    return {
        "ok": bool(results) and all(item.get("ok") is True for item in results),
        "results": results,
    }