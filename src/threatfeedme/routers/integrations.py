"""Integrations endpoints: dashboard-driven UniFi push management.

Settings (enabled/host/site/tier) live in a DB settings row that overrides
the config.yaml seed block — the "no config editing" promise. Credentials
follow the feed-API-key model exactly: write-only through this API, stored
in the data-volume .env, applied to the process environment immediately,
never echoed back in any response.
"""
import json
import logging
import os
import re
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from threatfeedme.auth import csrf_check, require_auth
from threatfeedme.feed_ingestor import _redact
from threatfeedme import core
from threatfeedme.pusher_unifi import (DEFAULT_MAX_ENTRIES, DEFAULT_MAX_PER_GROUP,
                                       ENV_PASSWORD, ENV_USER, SETTINGS_KEY,
                                       LAST_PUSH_KEY, MAX_LIST_COUNT, TIER_LIST_COUNTS, UniFiPusher,
                                       effective_block, list_counts, push_to_unifi)
from threatfeedme.routers.feeds import MAX_KEY_CHARS, _write_env_var

router = APIRouter()
logger = logging.getLogger(__name__)

_VALID_TIERS = ("high", "medium", "low")
# Bare hostname/IP or http(s) URL — enough to catch pastes of whole URLs
# with paths, which the pusher would mangle into bad API endpoints.
_HOST_RE = re.compile(r'^(https?://)?[A-Za-z0-9.:\[\]-]+/?$')
# The site id is interpolated into authenticated gateway API paths, so '/',
# '?', or '..' would retarget those calls; UniFi site ids are short slugs.
_SITE_RE = re.compile(r'^[A-Za-z0-9_-]{1,64}$')


def _failure_reason(e: Exception) -> str:
    """A fixed category, never the exception text. The gateway and LAPI hosts
    are exempt from the SSRF guard by design, and the raw requests message
    (refused vs timed out vs TLS vs HTTP status) let anyone who can use the
    dashboard map LAN ports with the Test button (review 2026-10-24). The
    detail still goes to the server log for the operator."""
    import requests
    logger.info("[integrations] %s: %s", type(e).__name__, _redact(str(e)))
    if isinstance(e, requests.exceptions.SSLError):
        return "TLS handshake failed (certificate not trusted, or the gateway's certificate changed)"
    if isinstance(e, (requests.exceptions.ConnectionError, requests.exceptions.Timeout)):
        return "could not reach the host"
    if isinstance(e, requests.exceptions.HTTPError):
        status = getattr(getattr(e, "response", None), "status_code", None)
        if status in (401, 403):
            return "login refused"
        return "unexpected response from the host"
    if isinstance(e, RuntimeError):
        return str(e)          # our own messages (credentials unset, certificate pin)
    return "failed"


def _scheme_downgraded(old_url: str, new_url: str) -> bool:
    """True when a URL moved from https:// to http:// (same host or not)."""
    return ((old_url or "").strip().lower().startswith("https://")
            and (new_url or "").strip().lower().startswith("http://"))


def _validate_credential(value: str) -> None:
    """Reject control characters (including CR/LF/NUL/C1) and oversized values
    BEFORE writing to .env, while allowing printable UTF-8 passwords (e.g.
    accented characters on a UniFi or CrowdSec gateway)."""
    if any(ord(c) < 32 or ord(c) == 127 or (0x80 <= ord(c) <= 0x9F) for c in value):
        raise HTTPException(status_code=400, detail="Credential contains control characters")
    if len(value) > MAX_KEY_CHARS:
        raise HTTPException(status_code=400,
                            detail=f"Credential is longer than {MAX_KEY_CHARS} characters")


def _host_key(host: str) -> str:
    """Comparable form of a gateway host: scheme, trailing slash, case gone."""
    h = (host or "").strip().lower()
    for prefix in ("https://", "http://"):
        if h.startswith(prefix):
            h = h[len(prefix):]
    return h.rstrip("/")


def _clear_credentials() -> None:
    for var in (ENV_USER, ENV_PASSWORD):
        _write_env_var(core.env_file(), var, None)
        os.environ.pop(var, None)


def _status() -> dict:
    block = effective_block(core.db, core.config)
    last = None
    try:
        raw = core.db.get_setting(LAST_PUSH_KEY)
        if raw:
            last = json.loads(raw)
    except Exception:
        pass
    return {
        "enabled": bool(block.get("enabled")),
        "host": block.get("host") or "",
        "site": block.get("site", "default"),
        "tier": block.get("tier", "high"),
        # Lists per tier, and what each holds: the panel shows both.
        "list_counts": list_counts(block),
        "max_per_group": block.get("max_per_group", DEFAULT_MAX_PER_GROUP),
        # The domain push was retired in 2.7.5 (pusher_unifi). The tier an
        # install had it set to is reported so the panel can tell that
        # operator what happened to the list on their gateway; "" = never on.
        "domain_push_retired": True,
        "domain_tier_was": (block.get("domain_tier")
                            if block.get("domain_tier") in _VALID_TIERS else ""),
        # Policy id whose destination must reference the pushed groups
        # (issue #21 read-back); "" = no check.
        "ip_policy_id": block.get("ip_policy_id", ""),
        "group_prefix": block.get("group_prefix", "threatfeedme"),
        # Presence only — the values are write-only by design.
        "credentials_configured": bool(os.environ.get(ENV_USER)) and bool(os.environ.get(ENV_PASSWORD)),
        # The pinned gateway certificate (trust-on-first-use); "" = none yet.
        "cert_sha256": block.get("cert_sha256") or "",
        "verify_ssl": bool(block.get("verify_ssl", False)),
        "last_push": last,
        "ownership_guard": _guard_status(),
    }


def _guard_status() -> dict:
    from threatfeedme import ownership_guard
    return ownership_guard.status(core.db, core.config)


def _saved_block() -> dict:
    try:
        raw = core.db.get_setting(SETTINGS_KEY)
        stored = json.loads(raw) if raw else {}
        return stored if isinstance(stored, dict) else {}
    except Exception:
        return {}


@router.get("/api/integrations/unifi")
def unifi_status(_=Depends(require_auth)):
    """Current effective settings + last push outcome. Never credentials."""
    return _status()


class UniFiSettingsRequest(BaseModel):
    enabled: Optional[bool] = None
    host: Optional[str] = None
    site: Optional[str] = None
    tier: Optional[str] = None
    # Number of lists for the tier being saved (one policy each).
    list_count: Optional[int] = Field(default=None, ge=1, le=MAX_LIST_COUNT)
    # Zone-based policy id to read back after the push (issue #21).
    ip_policy_id: Optional[str] = None
    # domain_tier, domain_check_resolver and domain_policy_id belonged to the
    # retired domain push. A dashboard tab left open across the upgrade still
    # sends them; unknown fields are ignored, so its Save keeps working.
    # True clears what that push had saved, which takes the panel's
    # "domain push was retired" notice down once the operator has read it.
    dismiss_domain_notice: Optional[bool] = None


@router.post("/api/integrations/unifi")
def unifi_save(request: UniFiSettingsRequest, _=Depends(require_auth), _csrf=Depends(csrf_check)):
    """Update the runtime settings (merged over previously saved values)."""
    if request.tier is not None and request.tier not in _VALID_TIERS:
        raise HTTPException(status_code=400, detail="tier must be high, medium, or low")
    if request.host is not None:
        host = request.host.strip()
        if host and not _HOST_RE.match(host):
            raise HTTPException(status_code=400,
                                detail="host must be an IP/hostname or http(s) URL without a path")
    if request.site is not None and not _SITE_RE.match(request.site.strip()):
        raise HTTPException(status_code=400,
                            detail="site must be the UniFi site id (letters, digits, - or _)")
    stored = {}
    try:
        raw = core.db.get_setting(SETTINGS_KEY)
        if raw:
            stored = json.loads(raw) or {}
    except Exception:
        stored = {}
    # The saved login is bound to the gateway it was entered for. Repointing
    # the host must not silently carry it along — otherwise saving
    # {"host": "attacker"} and pressing Test posts the gateway admin's
    # password to that host (review 2026-09-22). First-time setup (no host
    # yet) keeps credentials, since they may be entered before the host.
    credentials_cleared = False
    previous_host = effective_block(core.db, core.config).get("host") or ""
    if (request.host is not None and _host_key(previous_host)
            and _host_key(request.host) != _host_key(previous_host)):
        _clear_credentials()
        credentials_cleared = True
        stored.pop("cert_sha256", None)     # the pin belongs to the old gateway
    for field in ("enabled", "host", "site", "tier", "ip_policy_id"):
        value = getattr(request, field)
        if value is not None:
            stored[field] = value.strip() if isinstance(value, str) else value
    if request.list_count is not None:
        block = effective_block(core.db, core.config)
        tier = stored.get("tier") or block.get("tier")
        counts = dict(list_counts(block))
        counts[tier if tier in _VALID_TIERS else "high"] = request.list_count
        # Only what differs from the shipped counts, so a later change to
        # those still reaches the tiers nobody touched. Written even when
        # empty: it must also override a count set in the config.yaml block.
        stored["list_counts"] = {
            t: n for t, n in counts.items()
            if n != TIER_LIST_COUNTS[t] or t in (block.get("list_counts") or {})}
    if request.dismiss_domain_notice:
        # "" rather than removed: it must also override a domain_tier still
        # set in the config.yaml seed block.
        stored["domain_tier"] = ""
        for field in ("domain_check_resolver", "domain_policy_id"):
            stored.pop(field, None)
    core.db.set_setting(SETTINGS_KEY, json.dumps(stored))
    status = _status()
    status["credentials_cleared"] = credentials_cleared
    return status


class UniFiCredentialsRequest(BaseModel):
    username: str = ""
    password: str = ""


@router.post("/api/integrations/unifi/credentials")
def unifi_credentials(request: UniFiCredentialsRequest,
                      _=Depends(require_auth), _csrf=Depends(csrf_check)):
    """Save (or clear, with empty values) the UniFi login. Same mechanics as
    feed API keys: data-volume .env + process env, write-only, never logged,
    never echoed. Use a dedicated local-only UniFi admin, not a real account."""
    for value in (request.username, request.password):
        _validate_credential(value)
    pairs = ((ENV_USER, request.username.strip()), (ENV_PASSWORD, request.password))
    for var, value in pairs:
        _write_env_var(core.env_file(), var, value or None)
        if value:
            os.environ[var] = value
        else:
            os.environ.pop(var, None)
    return {"success": True,
            "credentials_configured": bool(os.environ.get(ENV_USER)) and bool(os.environ.get(ENV_PASSWORD))}


def _unifi_test_and_pin() -> dict:
    block = effective_block(core.db, core.config)
    pusher = UniFiPusher.from_block(block)
    if pusher is None:
        raise HTTPException(status_code=400, detail="Set the gateway host first")
    if not pusher.credentials_configured():
        raise HTTPException(status_code=400, detail="Set the UniFi credentials first")
    try:
        result = pusher.test_connection()
    except Exception as e:
        return {"ok": False, "message": f"Connection failed: {_failure_reason(e)}"}
    n = len(result["our_groups"])
    message = (f"Connected — {result['groups_total']} firewall group(s) on the gateway"
               + (f", {n} maintained by threat-feed-me" if n else
                  "; none pushed yet (Push now, or wait for the next refresh)"))
    # First successful test with verification off pins the certificate it
    # saw; a later test against the same pin just confirms it (a changed one
    # never gets here: login refuses it).
    seen = result.get("cert_sha256")
    if seen and not block.get("verify_ssl"):
        if not block.get("cert_sha256"):
            stored = _saved_block()
            stored["cert_sha256"] = seen
            core.db.set_setting(SETTINGS_KEY, json.dumps(stored))
            message += f"; certificate pinned (sha256 {seen[:16]}…)"
        else:
            message += "; certificate matches the pin"
    return {"ok": True, "message": message, **result}


@router.post("/api/integrations/unifi/test")
def unifi_test(_=Depends(require_auth), _csrf=Depends(csrf_check)):
    """Login + read the gateway's firewall groups. NO writes to the gateway —
    safe to run before enabling. Errors come back as ok:false so the panel
    can show them inline instead of a bare 500."""
    return _unifi_test_and_pin()


@router.post("/api/integrations/unifi/trust-certificate")
def unifi_trust_certificate(_=Depends(require_auth), _csrf=Depends(csrf_check)):
    """Forget the pinned gateway certificate and test again, pinning whatever
    the gateway presents now. For an operator who replaced the gateway's
    certificate on purpose; a silent re-pin would defeat the pin."""
    stored = _saved_block()
    if stored.pop("cert_sha256", None) is not None:
        core.db.set_setting(SETTINGS_KEY, json.dumps(stored))
    return _unifi_test_and_pin()


@router.post("/api/integrations/unifi/push")
def unifi_push(_=Depends(require_auth), _csrf=Depends(csrf_check)):
    """Push the configured tier now. Requires the integration to be enabled
    (the scheduled path pushes after every refresh once enabled)."""
    block = effective_block(core.db, core.config)
    if not block.get("enabled"):
        raise HTTPException(status_code=400, detail="Enable the integration first (and Save)")
    try:
        summary = push_to_unifi(core.db, core.config)
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Push failed: {_failure_reason(e)}")
    if summary is None:  # enabled flag raced off, or host missing
        raise HTTPException(status_code=400, detail="Integration is not fully configured")
    return {"success": True, "summary": summary}


@router.get("/api/integrations/unifi/withheld")
def unifi_withheld(kind: str = "ip", tier: Optional[str] = None,
                   _=Depends(require_auth)):
    """What the current tier selection would withhold at the gateway's group
    cap, so coverage is inspectable without an API call to the gateway
    (issue #20): the strongest entries are enforced first and these are the
    ones that missed, in the same deterministic order. Recomputed from the
    live corpus and contacts NO gateway, so it is safe to poll before the
    integration is even enabled.

    `kind` is 'ip'; `tier` defaults to the configured push tier. 'domain'
    is still accepted, for callers written against the retired domain push,
    and always reports nothing (and `retired`): no domain is pushed."""
    if kind not in ("ip", "domain"):
        raise HTTPException(status_code=400, detail="kind must be ip or domain")
    block = effective_block(core.db, core.config)
    use_tier = tier if tier is not None else block.get("tier", "high")
    if kind == "domain" or use_tier not in _VALID_TIERS:
        return {"kind": kind, "tier": use_tier or "", "cap": 0, "entries": 0,
                "tier_total": 0, "withheld_count": 0, "withheld": [],
                "withheld_score_cutoff": None, "kept_score_floor": None,
                "retired": kind == "domain"}
    # Hostless on purpose: select() only reads the local corpus, so the
    # coverage view works before the operator has committed to a gateway.
    # The guard is built from the operator's config, as the push builds it:
    # left to the pusher's default it would ignore safety.ownership_guard
    # (a switched-off guard, an allowed range) and this preview would
    # disagree with what the push then sends.
    from threatfeedme.ownership_guard import OwnershipGuard
    pusher = UniFiPusher(host="", tier=use_tier,
                         group_prefix=block.get("group_prefix", "threatfeedme"),
                         max_entries=block.get("max_entries", DEFAULT_MAX_ENTRIES),
                         max_per_group=block.get("max_per_group", DEFAULT_MAX_PER_GROUP),
                         tier_list_counts=list_counts(block),
                         ownership_guard=OwnershipGuard.from_config(core.config, db=core.db))
    sel = pusher.select(core.db, kind, use_tier)
    return {"kind": kind, "tier": use_tier, "cap": sel.cap, "retired": False,
            "entries": len(sel.values), "tier_total": sel.total,
            "withheld_count": max(0, sel.total - len(sel.values)),
            "withheld_score_cutoff": sel.score_cutoff,
            "kept_score_floor": sel.kept_floor,
            "withheld": sel.withheld,
            "ownership_refused_count": sel.ownership_refused_count,
            "ownership_refused_by_vendor": sel.ownership_refused_by_vendor,
            "ownership_refused": sel.ownership_refused}


# ---------------------------------------------------------------------------
# CrowdSec (v2.5.0): push the tier into the operator's LAPI as decisions, and
# pull its decisions back as feeds. Same credential model as UniFi: write-only,
# data-volume .env, bound to the configured LAPI (cleared on a host change).
# ---------------------------------------------------------------------------
from threatfeedme import crowdsec as _cs


def _cs_stored() -> dict:
    try:
        raw = core.db.get_setting(_cs.SETTINGS_KEY)
        return (json.loads(raw) or {}) if raw else {}
    except Exception:
        return {}


def _cs_status() -> dict:
    block = _cs.effective_block(core.db, core.config)
    last = None
    try:
        raw = core.db.get_setting(_cs.LAST_PUSH_KEY)
        if raw:
            last = json.loads(raw)
    except Exception:
        pass
    return {
        "enabled": bool(block.get("enabled")),
        "lapi_url": _cs.lapi_url(core.db, core.config),
        "tier": block.get("tier", _cs.DEFAULT_TIER),
        "duration_hours": _cs.duration_hours(block),
        "verify_ssl": bool(block.get("verify_ssl", True)),
        "console_integration_id": _cs.console_integration_id(core.db, core.config),
        # presence only, never values
        "machine_configured": _cs.CrowdSecPusher.credentials_configured(),
        "bouncer_configured": bool(os.environ.get(_cs.ENV_BOUNCER_KEY)),
        "last_push": last,
        "ownership_guard": _guard_status(),
    }


@router.get("/api/integrations/crowdsec")
def crowdsec_status(_=Depends(require_auth)):
    return _cs_status()


class CrowdSecSettingsRequest(BaseModel):
    enabled: Optional[bool] = None
    lapi_url: Optional[str] = None
    tier: Optional[str] = None
    duration_hours: Optional[int] = None
    verify_ssl: Optional[bool] = None
    console_integration_id: Optional[str] = None


@router.post("/api/integrations/crowdsec")
def crowdsec_save(request: CrowdSecSettingsRequest, _=Depends(require_auth),
                  _csrf=Depends(csrf_check)):
    if request.tier is not None and request.tier not in _VALID_TIERS:
        raise HTTPException(status_code=400, detail="tier must be high, medium, or low")
    new_url = None
    if request.lapi_url is not None:
        try:
            new_url = _cs.normalize_lapi_url(request.lapi_url)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
    if request.duration_hours is not None and not (
            _cs._MIN_DURATION_H <= request.duration_hours <= _cs._MAX_DURATION_H):
        raise HTTPException(status_code=400, detail=(
            f"duration_hours must be {_cs._MIN_DURATION_H}-{_cs._MAX_DURATION_H}"))
    if request.console_integration_id is not None:
        cid = request.console_integration_id.strip()
        if cid and not _cs._CONSOLE_ID_RE.match(cid):
            raise HTTPException(status_code=400, detail="console_integration_id must be the "
                                "integration's id (letters, digits, - or _)")
    stored = _cs_stored()
    # The LAPI credentials are bound to the LAPI they were entered for:
    # repointing it must not carry them along (else saving an attacker's URL
    # and pressing Test posts the machine password there).
    credentials_cleared = False
    previous = _cs.lapi_url(core.db, core.config)
    previous_verify = bool(_cs.effective_block(core.db, core.config).get("verify_ssl", True))
    host_changed = bool(new_url is not None and previous
                        and (_host_key(new_url) != _host_key(previous)
                             or _scheme_downgraded(previous, new_url)))
    tls_weakened = bool(previous and previous_verify and request.verify_ssl is False)
    if host_changed or tls_weakened:
        for var in _cs.CREDENTIAL_VARS:
            _write_env_var(core.env_file(), var, None)
            os.environ.pop(var, None)
        credentials_cleared = True
    for field in ("enabled", "tier", "duration_hours", "verify_ssl"):
        value = getattr(request, field)
        if value is not None:
            stored[field] = value
    if new_url is not None:
        stored["lapi_url"] = new_url
    if request.console_integration_id is not None:
        stored["console_integration_id"] = request.console_integration_id.strip()
    core.db.set_setting(_cs.SETTINGS_KEY, json.dumps(stored))
    status = _cs_status()
    status["credentials_cleared"] = credentials_cleared
    return status


class CrowdSecCredentialsRequest(BaseModel):
    # None = leave unchanged, "" = clear
    machine_id: Optional[str] = None
    machine_password: Optional[str] = None
    bouncer_key: Optional[str] = None


@router.post("/api/integrations/crowdsec/credentials")
def crowdsec_credentials(request: CrowdSecCredentialsRequest,
                         _=Depends(require_auth), _csrf=Depends(csrf_check)):
    """Write-only. Values are never echoed, logged or returned."""
    pairs = ((_cs.ENV_MACHINE_ID, request.machine_id),
             (_cs.ENV_MACHINE_PASSWORD, request.machine_password),
             (_cs.ENV_BOUNCER_KEY, request.bouncer_key))
    for _var, value in pairs:
        if value is not None:
            _validate_credential(value)
    for var, value in pairs:
        if value is None:
            continue
        value = value.strip() if var != _cs.ENV_MACHINE_PASSWORD else value
        _write_env_var(core.env_file(), var, value or None)
        if value:
            os.environ[var] = value
        else:
            os.environ.pop(var, None)
    s = _cs_status()
    return {"success": True, "machine_configured": s["machine_configured"],
            "bouncer_configured": s["bouncer_configured"]}


@router.post("/api/integrations/crowdsec/test")
def crowdsec_test(_=Depends(require_auth), _csrf=Depends(csrf_check)):
    """Read-only checks of whatever is configured: the machine login (push)
    and a decisions read with the bouncer key (pull). Nothing is written."""
    url = _cs.lapi_url(core.db, core.config)
    if not url:
        raise HTTPException(status_code=400, detail="Set the LAPI URL first")
    block = _cs.effective_block(core.db, core.config)
    out = {"ok": True, "checks": {}}
    if _cs.CrowdSecPusher.credentials_configured():
        try:
            _cs.CrowdSecPusher.from_block(block).test_connection()
            out["checks"]["push"] = "machine login OK"
        except Exception as e:
            out["ok"] = False
            out["checks"]["push"] = f"machine login failed: {_failure_reason(e)}"
    key = os.environ.get(_cs.ENV_BOUNCER_KEY)
    if key:
        try:
            session = _cs._session(verify=bool(block.get("verify_ssl", True)))
            r = _cs._check(session.get(
                f"{url}/v1/decisions", headers={"X-Api-Key": key},
                params={"type": "ban", "scenarios_not_containing": "threatfeedme"},
                timeout=30, allow_redirects=False), "pull")
            n = len(_cs.decision_values(r.json()))
            out["checks"]["pull"] = f"bouncer key OK, {n} active ban decision(s) to ingest"
        except Exception as e:
            out["ok"] = False
            out["checks"]["pull"] = f"bouncer read failed: {_failure_reason(e)}"
    if not out["checks"]:
        raise HTTPException(status_code=400, detail="Set the machine login and/or bouncer key first")
    out["message"] = "; ".join(f"{k}: {v}" for k, v in out["checks"].items())
    return out


@router.post("/api/integrations/crowdsec/push")
def crowdsec_push(_=Depends(require_auth), _csrf=Depends(csrf_check)):
    block = _cs.effective_block(core.db, core.config)
    if not block.get("enabled"):
        raise HTTPException(status_code=400, detail="Enable the push first (and Save)")
    try:
        summary = _cs.push_to_crowdsec(core.db, core.config, force=True)
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Push failed: {_failure_reason(e)}")
    if summary is None:
        raise HTTPException(status_code=400, detail="Set the LAPI URL and machine login first")
    return {"success": True, "summary": summary}
