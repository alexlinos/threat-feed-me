"""Application-list management and serving endpoints (issue #26).

Two surfaces with deliberately different trust levels:

  * /lists/<name>.txt|csv|json — public, host-check exempt, ETag/304, the
    firewall-facing shape. No auth: the same rule as /feeds is that
    firewalls must always be able to poll. Serving reads only the approved
    entry set; a held refresh cannot reach this path.
  * /api/applications... — dashboard, auth + CSRF on every mutation, like
    every other /api surface.

The safety gate (prefix floors, special-use rejection, change guard) lives
in threatfeedme.applications, applied at write time; there is no second
filter here, and notably NOT the known-good output filter, which would
strip these entries by design.
"""
import csv
import hashlib
import io
import json
import logging
from typing import Annotated, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse, Response

from threatfeedme import applications, core, vendor_catalog
from threatfeedme.auth import csrf_check, require_auth
from threatfeedme.feed_ingestor import UnsafeURLError, _require_public_url
from threatfeedme.schemas import ApplicationListRequest, CatalogToggleRequest

logger = logging.getLogger(__name__)

router = APIRouter()

_LIMIT = Query(None, ge=1, le=1_000_000,
               description="Serve only the first N entries (entries are sorted)")


def _row_or_404(name: str) -> dict:
    row = core.db.get_application_list(name)
    if row is None:
        raise HTTPException(status_code=404, detail="Unknown application list")
    return row


def _allow_private() -> bool:
    """The feed URL policy (safety.allow_private_feed_urls) governs list URLs too."""
    return bool((core.config.get('safety', {}) or {}).get('allow_private_feed_urls', False))


def _catalog_enabled() -> bool:
    """app_catalog.enabled (default on): off stops the manifest fetch, for
    air-gapped installs and anyone who doesn't want the GitHub request."""
    return bool((core.config.get('app_catalog', {}) or {}).get('enabled', True))


def _validate(req: ApplicationListRequest) -> None:
    if req.name in applications.RESERVED_NAMES:
        raise HTTPException(status_code=400,
                            detail=f"'{req.name}' is reserved (/lists/{req.name}.json "
                                   "is the list index); pick another name")
    if not applications.valid_name(req.name):
        raise HTTPException(status_code=400,
                            detail="Name must be lowercase letters, digits and dashes (2-64)")
    if not req.url.startswith(("http://", "https://")):
        raise HTTPException(status_code=400, detail="URL must be http(s)")
    # Early SSRF feedback, as on the feeds page: an internal or metadata URL
    # is refused with a clear reason instead of being stored. Not the
    # enforcing check (applications.fetch arms the connect-time guard); an
    # unresolvable or malformed host (DNS failure, an IDNA-invalid label, a
    # bad IPv6 literal) is accepted and reports its error when fetched, as
    # on the feeds page; only a refusal is a 400.
    if not _allow_private():
        try:
            _require_public_url(req.url)
        except UnsafeURLError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except Exception:
            pass
    if req.format not in ("list", "json"):
        raise HTTPException(status_code=400, detail="Format is 'list' or 'json'")
    if req.format == "json" and not req.filter_expr:
        raise HTTPException(status_code=400, detail="JSON lists need a filter expression")
    if not (300 <= req.update_interval <= 7 * 86400):
        raise HTTPException(status_code=400, detail="update_interval must be 300..604800 s")
    if not (0 <= req.min_v4_prefix <= 32) or not (0 <= req.min_v6_prefix <= 128):
        raise HTTPException(status_code=400, detail="prefix floors out of range")
    if not (0.0 <= req.change_threshold_pct <= 100.0):
        raise HTTPException(status_code=400, detail="change_threshold_pct must be 0..100")


# ---------------------------------------------------------------- serving --

# URL options (applications.select_entries has the semantics). Annotated, not
# Query-object defaults, so a direct call in a test gets None.
_Kind = Annotated[Optional[str], Query(pattern="^(ip|domain|url)$",
                                       description="Only IPs, domains or URLs")]
_Family = Annotated[Optional[str], Query(pattern="^[46]$",
                                         description="Drop IP entries of the other version")]
_Hosts = Annotated[Optional[int], Query(ge=0, le=1,
                                        description="1 = single addresses only, no networks")]
_Wildcards = Annotated[Optional[str], Query(pattern="^(keep|drop)$",
                                            description="drop = leave *.example.com entries out")]
# Unlike /feeds (where unknown parameters were always ignored and a 400 would
# break polls that already work), these URLs are new in 2.7 and composed by
# the dashboard's builder: an unknown or misspelt option is an error, never a
# silently different list.
_OPTIONS = frozenset({"limit", "kind", "family", "hosts", "wildcards"})


def _served(request: Request, name: str, ext: str, limit: Optional[int],
            kind: Optional[str] = None, family: Optional[str] = None,
            hosts: Optional[int] = None, wildcards: Optional[str] = None):
    """The entries one list URL serves, plus the count before ?limit."""
    unknown = set(getattr(request, "query_params", {}) or {}) - _OPTIONS
    if unknown:
        raise HTTPException(status_code=400, detail=(
            f"Unknown option(s): {', '.join(sorted(unknown))}; "
            f"list URLs take {', '.join(sorted(_OPTIONS))}"))
    row = _row_or_404(name)
    if not row["enabled"]:
        # A switched-off list (catalog toggle, issue #28) is not served:
        # its URL 404s exactly like an unknown list's.
        raise HTTPException(status_code=404, detail="Unknown application list")
    raw_entries = core.db.get_entries(name)
    entries = applications.select_entries(
        raw_entries, kind=kind, family=int(family) if family else None,
        hosts=bool(hosts), wildcards=wildcards or "keep")
    total = len(entries)
    if limit is not None:
        entries = entries[:limit]
    if not request.headers.get("x-tfm-probe"):   # the URL builder's count probe
        from threatfeedme import polls
        polls.record(core.db, f"lists/{name}.{ext}", request.headers.get("user-agent", ""))
    return entries, total, row, raw_entries


def _respond(request: Request, body: str, media_type: str, total: int,
             extra_headers: Optional[Dict[str, str]] = None) -> Response:
    """Every format gets an ETag (from the body, so each option combination
    has its own) and X-Entry-Count, the size before ?limit: ?limit=1 reads a
    list's size without downloading it."""
    etag = '"' + hashlib.sha256(body.encode()).hexdigest() + '"'
    headers = {"Cache-Control": "no-cache", "ETag": etag, "X-Entry-Count": str(total)}
    if extra_headers:
        headers.update(extra_headers)
    if request.headers.get("if-none-match") == etag:
        return Response(status_code=304, headers=headers)
    return Response(body, media_type=media_type, headers=headers)


def _probe_headers(request: Request, raw_entries: List[str]) -> Optional[Dict[str, str]]:
    """Return X-List-Shape only for dashboard URL builder probes."""
    if not request.headers.get("x-tfm-probe"):
        return None
    shape = applications.list_shape(raw_entries)
    return {"X-List-Shape": json.dumps(shape, separators=(",", ":"))}


@router.get("/lists/index.json")
def list_index(request: Request):
    """Every served application list with its version, checksum and counts
    (issue #39), so a sync can decide there is nothing to do before it
    fetches a single entry. Declared before /lists/{name}.json, and "index"
    is a reserved list name. Unauthenticated like the rest of /lists/: the
    same reach that can poll a list can enumerate them. Switched-off lists
    are left out, as their URLs 404."""
    if set(request.query_params):
        raise HTTPException(status_code=400, detail="The index takes no options")
    changed = core.db.application_lists_changed_at()
    lists = []
    for row in core.db.get_application_lists(enabled_only=True):
        if row["name"] in applications.RESERVED_NAMES:
            continue    # an older list named "index" has no .json to point at
        lists.append({"name": row["name"], **applications.list_summary(core.db, row),
                      "changed_at": changed.get(row["name"]),
                      "url": f"/lists/{row['name']}.json"})
    if not request.headers.get("x-tfm-probe"):
        from threatfeedme import polls
        polls.record(core.db, "lists/index.json", request.headers.get("user-agent", ""))
    return _respond(request, json.dumps({"lists": lists}), "application/json", len(lists))


@router.get("/lists/{name}.txt", response_class=PlainTextResponse)
def list_txt(name: str, request: Request, limit: Optional[int] = _LIMIT,
             kind: _Kind = None, family: _Family = None, hosts: _Hosts = None,
             wildcards: _Wildcards = None):
    entries, total, _row, raw = _served(request, name, "txt", limit, kind, family, hosts, wildcards)
    body = "\n".join(entries) + ("\n" if entries else "")
    return _respond(request, body, "text/plain; charset=utf-8", total, _probe_headers(request, raw))


@router.get("/lists/{name}.csv")
def list_csv(name: str, request: Request, limit: Optional[int] = _LIMIT,
             kind: _Kind = None, family: _Family = None, hosts: _Hosts = None,
             wildcards: _Wildcards = None):
    entries, total, _row, raw = _served(request, name, "csv", limit, kind, family, hosts, wildcards)
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\r\n")
    for e in entries:
        writer.writerow([e])
    return _respond(request, buf.getvalue(), "text/csv; charset=utf-8", total, _probe_headers(request, raw))


@router.get("/lists/{name}.json")
def list_json(name: str, request: Request, limit: Optional[int] = _LIMIT,
              kind: _Kind = None, family: _Family = None, hosts: _Hosts = None,
              wildcards: _Wildcards = None):
    """One list as one consistent document for sync consumers (issue #39):
    a firewall-object sync reads it in a single request, so a refresh can
    never land between "the IPv4 entries" and "the IPv6 entries".

    `version` and `checksum` describe the whole stored list (the same values
    /lists/index.json reports), whatever options this URL carries; `entries`
    and the per-kind arrays are what this URL serves after its options."""
    entries, total, row, raw = _served(request, name, "json", limit, kind, family, hosts, wildcards)
    summary = applications.list_summary(core.db, row)
    history = core.db.get_history(name, limit=1)
    doc = {"name": name, "version": summary["version"], "checksum": summary["checksum"],
           "changed_at": history[0]["refreshed_at"] if history else None,
           "entries": entries, **applications.split_entries(entries)}
    return _respond(request, json.dumps(doc), "application/json", total, _probe_headers(request, raw))


# ------------------------------------------------------------------- API --

@router.get("/api/applications")
def list_applications(_=Depends(require_auth)):
    rows = core.db.get_application_lists()
    for row in rows:
        row["pending"] = core.db.get_pending(row["name"]) is not None
    return {"applications": rows}


@router.get("/api/applications/catalog")
def get_catalog(_=Depends(require_auth)):
    # Declared before /api/applications/{name} so "catalog" is not read as
    # a list name. Renders from the published manifest only; no list data
    # is downloaded to answer this.
    return vendor_catalog.catalog_view(core.db, enabled=_catalog_enabled(),
                                       allow_private=_allow_private())


@router.post("/api/applications/catalog/{slug}/toggle")
def toggle_catalog(slug: str, req: CatalogToggleRequest,
                   _=Depends(require_auth), _csrf=Depends(csrf_check)):
    try:
        summary = vendor_catalog.set_enabled(core.db, slug, req.enabled,
                                             allow_private=_allow_private(),
                                             catalog_enabled=_catalog_enabled())
    except KeyError:
        raise HTTPException(status_code=404, detail="Not in the catalog")
    except vendor_catalog.NameTakenError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=502, detail=str(exc))
    return {"success": summary.get("outcome") != "error", **summary}


@router.get("/api/applications/{name}")
def get_application(name: str, _=Depends(require_auth)):
    row = _row_or_404(name)
    pending = core.db.get_pending(name)
    if pending:
        pending = {k: pending[k] for k in
                   ("received_at", "reason", "added", "removed",
                    "added_sample", "removed_sample")}
    return {
        "application": row,
        "history": core.db.get_history(name),
        "pending": pending,
        "entries_preview": core.db.get_entries(name)[:200],
        "served_url": f"/lists/{name}.txt",
    }


@router.post("/api/applications")
def add_application(req: ApplicationListRequest, _=Depends(require_auth),
                    _csrf=Depends(csrf_check)):
    _validate(req)
    if core.db.get_application_list(req.name):
        raise HTTPException(status_code=409, detail="A list with that name exists")
    try:
        core.db.add_application_list(
            req.name, req.url, req.format, req.filter_expr, req.update_interval,
            req.min_v4_prefix, req.min_v6_prefix, req.change_threshold_pct)
        if not req.enabled:
            core.db.update_application_list(req.name, {"enabled": 0})
    except Exception:
        logger.exception("[applications] creating %s failed", req.name)
        raise HTTPException(status_code=500, detail="Could not create the list")
    return {"success": True, "message": f"List '{req.name}' created; "
            "it serves after its first successful refresh"}


@router.put("/api/applications/{name}")
def update_application(name: str, req: ApplicationListRequest,
                       _=Depends(require_auth), _csrf=Depends(csrf_check)):
    old = _row_or_404(name)
    _validate(req)
    core.db.update_application_list(name, {
        "source_url": req.url, "format": req.format, "filter_expr": req.filter_expr,
        "enabled": 1 if req.enabled else 0, "update_interval": req.update_interval,
        "min_v4_prefix": req.min_v4_prefix, "min_v6_prefix": req.min_v6_prefix,
        "change_threshold_pct": req.change_threshold_pct})
    # A fetch-affecting edit invalidates the stored ETag and any held refresh:
    # tightening a prefix floor must not be skipped by a 304, and a pending row
    # produced under the old source/settings must not survive an approval.
    # Enabled/interval/threshold edits are scheduling policy, not the shape of
    # the served data, so they keep the validator and the pending row.
    if (old["source_url"] != req.url
            or old["format"] != req.format
            or (old["filter_expr"] or "") != (req.filter_expr or "")
            or old["min_v4_prefix"] != req.min_v4_prefix
            or old["min_v6_prefix"] != req.min_v6_prefix):
        core.db.reset_application_list_fetch(name)
        return {"success": True,
                "message": f"List '{name}' saved; it refetches in full on the next scheduler tick"}
    return {"success": True, "message": f"List '{name}' saved"}


@router.delete("/api/applications/{name}")
def delete_application(name: str, _=Depends(require_auth), _csrf=Depends(csrf_check)):
    _row_or_404(name)
    core.db.delete_application_list(name)
    return {"success": True, "message": f"List '{name}' deleted"}


@router.post("/api/applications/{name}/refresh")
def refresh_application(name: str, _=Depends(require_auth), _csrf=Depends(csrf_check)):
    _row_or_404(name)
    # Sync route: FastAPI runs it in the threadpool, so one vendor poll
    # cannot block the event loop. Manual refresh bypasses the schedule's
    # due check but not the change guard — the guard is a property of the
    # write path, not of the scheduler.
    summary = applications.refresh_list(core.db, name, allow_private=_allow_private())
    return {"success": summary["outcome"] != "error", **summary}


@router.post("/api/applications/{name}/pending/approve")
def approve(name: str, _=Depends(require_auth), _csrf=Depends(csrf_check)):
    _row_or_404(name)
    if core.db.approve_pending(name) is None:
        raise HTTPException(status_code=404, detail="Nothing pending for this list")
    return {"success": True, "message": f"Held refresh for '{name}' is now served"}


@router.post("/api/applications/{name}/pending/reject")
def reject(name: str, _=Depends(require_auth), _csrf=Depends(csrf_check)):
    _row_or_404(name)
    if not core.db.reject_pending(name):
        raise HTTPException(status_code=404, detail="Nothing pending for this list")
    return {"success": True, "message": f"Held refresh for '{name}' discarded"}
