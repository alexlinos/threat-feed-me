"""Merged-indicator API endpoints and the firewall-facing public feed routes."""
import threading
import time
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse, Response, StreamingResponse

from threatfeedme import feed_cache
from threatfeedme import lookup
from threatfeedme import pipeline
from threatfeedme import quick_block
from threatfeedme.auth import csrf_check, require_auth
from threatfeedme import core
from threatfeedme.feed_helpers import _FEEDS_BY_NAME, _normalize_indicator, _value_kind
from threatfeedme.models import ALL_FEEDS
from threatfeedme.schemas import IndicatorRequest, WhitelistResponse

router = APIRouter()

# The scorer and the listed networks behind the vote breakdown. Loading them
# reads every attribution, so they are kept until the next rescore or roster
# change, and one request loads them for everybody.
_explain_lock = threading.Lock()
_explain_cache: dict = {}
_EXPLAIN_TTL = 600.0


# ==================== FEED ENDPOINTS (firewall-facing, unauthenticated) ======
# The same tier catalogue is served twice, once per indicator kind:
#   /feeds/{tier}.{fmt}          -> IPs/CIDRs only (never a domain — a
#                                   FortiGate address feed errors the whole
#                                   import on a hostname)
#   /feeds/domains/{tier}.{fmt}  -> domains only (DNS-filter / RPZ consumers)
# One shared body builder per format so the two kinds can never drift apart.


# Rendering lives in feed_cache: lean row tuples instead of a model object per
# indicator, a reused .txt body with an ETag, and streamed .csv/.json. The
# optional ?limit=N serves the top N by score, for firewalls with an entry cap.
_LIMIT = Query(None, ge=1, le=10_000_000,
               description="Serve only the top N entries by confidence score")
# ?hosts=1: single addresses only, network entries left out (Sophos Firewall
# rejects ranges and networks in a third-party feed; see feed_cache.iter_rows).
_HOSTS = Query(None, ge=0, le=1,
               description="1 = serve single addresses only; network entries are omitted")
# ?family=4|6: one IP version only (Sophos rejects IPv6 lines too; pfBlockerNG
# keeps v4 and v6 lists apart). Ignored on the domain URLs. Unknown query
# parameters stay ignored here, as they always were: a 400 would break a
# firewall that already polls a URL carrying one.
_FAMILY = Query(None, pattern="^[46]$",
                description="4 or 6 = serve only that IP version")


def _known(name: str) -> None:
    if name not in _FEEDS_BY_NAME:
        raise HTTPException(status_code=404, detail="Unknown feed")


def _polled(request: Request, name: str, kind: str, ext: str) -> None:
    """Note the poll for the dashboard's "last polled" line. The key is built
    from the validated route name, never from the raw path. The dashboard's
    URL builder sends X-TFM-Probe on its count requests: recording those
    would show the operator's browser as the poller, and that line is the
    only proof a firewall really pulls the list."""
    if request.headers.get("x-tfm-probe"):
        return
    from threatfeedme import polls
    polls.record(core.db, f"{'domains/' if kind == 'domain' else ''}{name}.{ext}",
                 request.headers.get("user-agent", ""))


def _fam(family: Optional[str]) -> Optional[int]:
    return int(family) if family else None


def _feed_txt(request: Request, name: str, kind: str, limit: Optional[int],
              hosts: Optional[int] = None, family: Optional[str] = None) -> Response:
    _known(name)
    _polled(request, name, kind, "txt")
    body, etag, total = feed_cache.txt_with_count(core.db, name, kind, limit,
                                                  hosts_only=bool(hosts), family=_fam(family))
    # X-Entry-Count is the size before ?limit, so ?limit=1 is a cheap way to
    # ask how big a URL's list is (the dashboard's URL builder does).
    headers = {"Cache-Control": "no-cache", "ETag": etag, "X-Entry-Count": str(total)}
    if request.headers.get("if-none-match") == etag:
        return Response(status_code=304, headers=headers)
    return Response(body, media_type="text/plain; charset=utf-8", headers=headers)


def _feed_csv(request: Request, name: str, kind: str, limit: Optional[int],
              hosts: Optional[int] = None, family: Optional[str] = None) -> StreamingResponse:
    _known(name)
    _polled(request, name, kind, "csv")
    return StreamingResponse(feed_cache.stream_csv(core.db, name, kind, limit, bool(hosts),
                                                   _fam(family)),
                             media_type="text/csv; charset=utf-8")


def _feed_json(request: Request, name: str, kind: str, limit: Optional[int],
               hosts: Optional[int] = None, family: Optional[str] = None) -> StreamingResponse:
    _known(name)
    _polled(request, name, kind, "json")
    return StreamingResponse(feed_cache.stream_json(core.db, name, kind, limit, bool(hosts),
                                                    _fam(family)),
                             media_type="application/json")


@router.get("/feeds/{name}.txt", response_class=PlainTextResponse)
def feed_txt(name: str, request: Request, limit: Optional[int] = _LIMIT,
             hosts: Optional[int] = _HOSTS,
             family: Optional[str] = _FAMILY):
    """Plain-text block list, one IP/CIDR per line — the firewall feed format."""
    return _feed_txt(request, name, "ip", limit, hosts, family)


@router.get("/feeds/{name}.csv")
def feed_csv(name: str, request: Request, limit: Optional[int] = _LIMIT,
             hosts: Optional[int] = _HOSTS,
             family: Optional[str] = _FAMILY):
    """CSV with metadata (for SIEM / spreadsheet use)."""
    return _feed_csv(request, name, "ip", limit, hosts, family)


@router.get("/feeds/{name}.json")
def feed_json(name: str, request: Request, limit: Optional[int] = _LIMIT,
             hosts: Optional[int] = _HOSTS,
             family: Optional[str] = _FAMILY):
    """JSON with full details (for programmatic / SIEM ingestion)."""
    return _feed_json(request, name, "ip", limit, hosts, family)


@router.get("/feeds/domains/{name}.txt", response_class=PlainTextResponse)
def domain_feed_txt(name: str, request: Request, limit: Optional[int] = _LIMIT,
             hosts: Optional[int] = _HOSTS,
             family: Optional[str] = _FAMILY):
    """Plain-text domain block list, one domain per line (DNS filter / RPZ)."""
    return _feed_txt(request, name, "domain", limit, hosts, family)


@router.get("/feeds/domains/{name}.csv")
def domain_feed_csv(name: str, request: Request, limit: Optional[int] = _LIMIT,
             hosts: Optional[int] = _HOSTS,
             family: Optional[str] = _FAMILY):
    """Domain CSV with metadata (for SIEM / spreadsheet use)."""
    return _feed_csv(request, name, "domain", limit, hosts, family)


@router.get("/feeds/domains/{name}.json")
def domain_feed_json(name: str, request: Request, limit: Optional[int] = _LIMIT,
             hosts: Optional[int] = _HOSTS,
             family: Optional[str] = _FAMILY):
    """Domain JSON with full details (for programmatic / SIEM ingestion)."""
    return _feed_json(request, name, "domain", limit, hosts, family)


# ==================== JSON API (authenticated when auth enabled) ============

@router.get("/api/indicators")
def get_indicators(q: Optional[str] = None, limit: int = 50, offset: int = 0,
                         _=Depends(require_auth)):
    """Searchable, paginated view of the merged indicators (removed/globally
    whitelisted IPs excluded)."""
    limit = max(1, min(limit, 500))
    offset = max(0, offset)
    result = core.db.query_indicators(q=q, limit=limit, offset=offset)
    return {
        "total": result["total"],
        "count": len(result["rows"]),
        "offset": offset,
        "limit": limit,
        "indicators": result["rows"],
        "quick_block": quick_block.matching(core.db, q or "")[:20],
    }


@router.get("/api/lookup/{value}")
def lookup_value(value: str, _=Depends(require_auth)):
    """Is this address or domain on the served lists? For log enrichment
    (a Graylog lookup table, a script): 200 with listed true or false for
    anything valid, 400 for what is not one address or domain."""
    try:
        return lookup.lookup(core.db, value)
    except ValueError:
        raise HTTPException(status_code=400, detail="Not a single IP address or domain")


@router.post("/api/indicators", response_model=WhitelistResponse)
def add_indicator(request: "IndicatorRequest", _=Depends(require_auth), _csrf=Depends(csrf_check)):
    """Manually add an IP/CIDR/domain to the merged set (source 'manual')."""
    try:
        stored_ip, pattern = _normalize_indicator(request.ip)
    except ValueError:
        raise HTTPException(status_code=400, detail="Not a valid IP, CIDR, or domain")
    # A CIDR is a real indicator (stored as network + prefix metadata); a
    # wildcard is only a whitelist matcher pattern — there is nothing to score.
    if pattern is not None and pattern.startswith("*."):
        raise HTTPException(status_code=400,
                            detail="A wildcard can be whitelisted, not added as an indicator")

    # Safety guard: refuse to add internal/reserved space, special-use TLDs,
    # or well-known good infrastructure (e.g. 8.8.8.8, update.microsoft.com)
    # that must never be blocked.
    reason = core.SAFETY.excluded_reason(pattern or stored_ip)
    if reason:
        raise HTTPException(status_code=400, detail=f"Refusing to add {pattern or stored_ip}: {reason}")

    # If it was previously removed (globally whitelisted), un-remove it.
    core.db.remove_from_whitelist(stored_ip, feed_name=ALL_FEEDS)

    meta = {"cidr": pattern} if pattern else {}
    core.db.add_indicator(ip=stored_ip, source="manual", metadata=meta,
                          kind=_value_kind(stored_ip))

    # Score just this indicator so it lands in the right tier immediately.
    from threatfeedme.scorer import ConfidenceScorer
    scorer = ConfidenceScorer(core.db, pipeline.scorer_config(core.db, core.config))
    score, tier = scorer.calculate_score(stored_ip)
    core.db.set_indicator_score(stored_ip, score, tier.value)
    return WhitelistResponse(success=True, message=f"Added {pattern or stored_ip}")


@router.get("/api/indicators/{ip}")
def get_indicator_detail(ip: str, _=Depends(require_auth)):
    """Detail for one IP, including which feeds reported it (for the whitelist
    dialog so the operator can see the source before choosing a scope)."""
    ind = core.db.get_indicator(ip)
    if not ind:
        raise HTTPException(status_code=404, detail="Indicator not found")
    return {
        "ip": ind.ip,
        "value": ind.metadata.get("cidr") or ind.ip,
        "tier": ind.tier.value,
        "confidence_score": round(ind.confidence_score, 3),
        # Overlap-discounted independent-witness count from the last rescore.
        # Includes netblock-derived votes, so it can exceed len(sources) —
        # this is what explains the tier when the source list looks short.
        "effective_votes": (round(ind.effective_votes, 2)
                            if ind.effective_votes is not None else None),
        "sources": ind.sources,
        # The URL a URL-shaped feed line submitted (issue #17), when this row
        # has one: the difference between a payload parked on a shared platform
        # and malware on a domain the attacker owns, without a SQL query.
        # Rendered escaped by the dashboard (see openWhitelistModal).
        "submitted_url": ind.metadata.get("url"),
    }


def _explainer():
    """(scorer, netblocks) for explain_votes, cached between rescores."""
    from threatfeedme.scorer import ConfidenceScorer
    db = core.db
    key = (id(db), id(core.config), db.get_setting(pipeline._RESCORE_KEY),
           db.get_setting(feed_cache.SERVE_STAMP_KEY),
           tuple(sorted(db.disabled_feed_names())))
    with _explain_lock:
        hit = _explain_cache.get("entry")
        if hit and hit[0] == key and time.monotonic() - hit[1] < _EXPLAIN_TTL:
            return hit[2]
        scorer = ConfidenceScorer(db, pipeline.scorer_config(db, core.config))
        scorer._load_overlap()
        loaded = (scorer, scorer._load_netblock_sources())
        _explain_cache["entry"] = (key, time.monotonic(), loaded)
        return loaded


@router.get("/api/indicators/{ip}/votes")
def get_indicator_votes(ip: str, _=Depends(require_auth)):
    """How the entry's votes add up, feed by feed. Its own endpoint: the
    whitelist dialog opens at once and this fills in after."""
    ind = core.db.get_indicator(ip)
    if not ind:
        raise HTTPException(status_code=404, detail="Indicator not found")
    scorer, netblocks = _explainer()
    out = scorer.explain_votes(ip, netblocks)
    if out is None:
        return {"available": False}
    # Listings move between rescores; say so rather than contradict the badge.
    stale = (out["tier"] != ind.tier.value or ind.effective_votes is None
             or abs(out["votes"] - ind.effective_votes) > 0.05)
    return {"available": True, "stored_tier": ind.tier.value, "stale": stale, **out}


@router.delete("/api/indicators/{ip}")
def remove_indicator(ip: str, _=Depends(require_auth), _csrf=Depends(csrf_check)):
    """Remove an IP from the merged set.

    This globally whitelists it (so a feed refresh won't bring it back) and
    deletes the current row for immediate effect."""
    # Normalize so a CIDR value (e.g. 1.2.3.0/24) maps to the stored network
    # address the same way the add path does; reject junk so nothing invalid
    # is persisted to the whitelist.
    try:
        stored_ip, _pattern = _normalize_indicator(ip)
    except ValueError:
        raise HTTPException(status_code=400, detail="Not a valid IP, CIDR, or domain")
    core.db.add_to_whitelist(stored_ip, reason="removed via dashboard", added_by="dashboard",
                        feed_name=ALL_FEEDS)
    core.db.delete_indicator(stored_ip)
    return {"success": True, "message": f"{stored_ip} removed and won't return on refresh"}
