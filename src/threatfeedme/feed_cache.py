"""
Lean, cached rendering of the firewall-facing feed URLs (/feeds/*).

Why (review 2026-09-22): every poll used to materialize the whole tier as
ThreatIndicator objects (plus a json.loads of each row's metadata) before
writing a byte. A /feeds/low.txt poll over ~560k IPs peaked around 1.6 GB and
took ~15 s, anyone on the LAN could trigger it, and two overlapping polls
could exceed the container's 3 GB cap. Now:

  * rows stream from the DB as plain tuples (Database.iter_served_rows);
  * .txt — the format firewalls poll — is built once per data version into a
    compact bytes body with line offsets, then reused: repeat polls cost a
    fingerprint query, return an ETag, and honour If-None-Match (304);
  * .csv / .json stream straight from the cursor in constant memory;
  * ?limit=N serves the top N by score (the list is score-ordered). That is
    what lets a firewall with an entry cap — ~131k on mid-range FortiGates —
    keep the strongest entries instead of an arbitrary slice, and it is where
    the recurrence predictor's within-tier ordering finally changes what a
    capped firewall blocks.

Same entries, same formats, same score order as the old renderer (txt and CSV
byte-identical under that order). Two deliberate differences: ties in score
are now ordered by value — the old SQL left them in unspecified order, and a
deterministic tie-break is what keeps ?limit=N stable between polls instead
of flickering entries in and out of a capped firewall's list — and the JSON's
total_count follows the indicators array (a streamed body can't know the count
first; key order carries no meaning in JSON; the on-disk export always did
this). Measured on 300k IPs: build peak 772 MB -> 12 MB, 9.2 s -> 3.5 s, and
a repeat poll of an unchanged list 8 ms.
"""
import csv
import hashlib
import io
import json
import threading
from array import array
from datetime import datetime, timezone
from typing import Dict, Iterator, Optional, Tuple

from threatfeedme.exporter import row_included
from threatfeedme.models import ConfidenceTier, CUMULATIVE_TIERS

SERVE_STAMP_KEY = "serve_stamp"

# Output feed name -> (stored tiers served, tier whose scoped whitelist
# entries apply). Cumulative: medium serves high+medium; low and all serve
# everything ("all" honours tier:low scopes, exactly as before).
_FEEDS = {
    "high": (CUMULATIVE_TIERS[ConfidenceTier.HIGH], ConfidenceTier.HIGH),
    "medium": (CUMULATIVE_TIERS[ConfidenceTier.MEDIUM], ConfidenceTier.MEDIUM),
    "low": (CUMULATIVE_TIERS[ConfidenceTier.LOW], ConfidenceTier.LOW),
    "all": (tuple(ConfidenceTier), ConfidenceTier.LOW),
}


def _dt_str(raw):
    """The old CSV wrote str(datetime) (space-separated); keep it identical."""
    try:
        return str(datetime.fromisoformat(raw))
    except (TypeError, ValueError):
        return raw


def _dt_iso(raw):
    """The old JSON wrote datetime.isoformat(); keep it identical."""
    try:
        return datetime.fromisoformat(raw).isoformat()
    except (TypeError, ValueError):
        return raw


def _family(value: str) -> int:
    """IP version of a served IP value (address or netblock): 6 if it has a
    colon. Only called on kind='ip' rows, which are validated addresses."""
    return 6 if ":" in value else 4


def iter_rows(db, name: str, kind: str, limit: Optional[int] = None,
              hosts_only: bool = False, family: Optional[int] = None) -> Iterator[tuple]:
    """Whitelist-filtered served rows for one feed URL, score order, <= limit.

    hosts_only (?hosts=1) leaves out every network entry: Sophos Firewall's
    third-party feeds take "one indicator per line" and reject ranges and
    networks outright, and a CIDR is never expanded (a Spamhaus DROP /16
    would be 65k lines). The row's own value is unchanged, so an entry with
    a netblock is omitted, not shown as its anchor address.

    family (?family=4|6) leaves out the other IP version, for consumers that
    take one family per list: Sophos third-party feeds reject IPv6 as well
    as networks, pfBlockerNG keeps v4 and v6 lists apart. No-op on domains."""
    tiers, scope = _FEEDS[name]
    wl_map = db.get_whitelist_map()
    served = 0
    for row in db.iter_served_rows(kind, tiers):
        if limit is not None and served >= limit:
            return
        if hosts_only and row[1]:
            continue
        if family and kind == "ip" and _family(_value(row)) != family:
            continue
        if row_included(row[0], row[2], wl_map, tier=scope, cidr=row[1]):
            served += 1
            yield row


def _value(row) -> str:
    return row[1] or row[0]      # firewall_value: the netblock if there is one


# ---- .txt: built once per data version, then reused -------------------------

class _TxtEntry:
    __slots__ = ("version", "body", "offsets", "etag")

    def __init__(self, version, body, offsets, etag):
        self.version, self.body, self.offsets, self.etag = version, body, offsets, etag


_txt: Dict[Tuple[str, str], _TxtEntry] = {}
_locks: Dict[Tuple[str, str], threading.Lock] = {}
_locks_guard = threading.Lock()


def _lock_for(key) -> threading.Lock:
    with _locks_guard:
        return _locks.setdefault(key, threading.Lock())


def _build_txt(db, name: str, kind: str, version: str, hosts_only: bool = False,
               family: Optional[int] = None) -> _TxtEntry:
    buf = io.BytesIO()
    offsets = array("Q", [0])        # offsets[i] = byte offset after i lines
    for row in iter_rows(db, name, kind, hosts_only=hosts_only, family=family):
        buf.write(_value(row).encode() + b"\n")
        offsets.append(buf.tell())
    # stable across restarts (hash() is salted per process)
    variant = (":hosts" if hosts_only else "") + (f":v{family}" if family else "")
    digest = hashlib.sha1(f"{kind}:{name}:{version}{variant}".encode()).hexdigest()[:16]
    etag = f'"{digest}"'
    return _TxtEntry(version, buf.getvalue(), offsets, etag)


def _policy_part(version: str) -> str:
    """The non-row-count portion of serve_fingerprint() (rescore stamp,
    whitelist, disabled feeds, Quick Block). Row counts (n:top) move on every
    feed batch during fetch_feeds; policy parts only move on rescores and
    operator edits that must be visible immediately."""
    parts = version.split(":", 2)
    return parts[2] if len(parts) == 3 else version


def txt_with_count(db, name: str, kind: str, limit: Optional[int] = None,
                   hosts_only: bool = False,
                   family: Optional[int] = None) -> Tuple[bytes, str, int]:
    """The .txt body (optionally the top `limit` lines), its ETag, and how
    many entries the URL serves before `limit` (the X-Entry-Count header:
    ?limit=1 reads a list's size without downloading it). Single-flight per
    URL: concurrent polls wait for one build, never run their own. Each
    hosts/family variant is its own cached body."""
    if kind != "ip":
        family = None                # one cached body for every domain URL
    key = (getattr(db, "db_path", None), kind, name, hosts_only, family)
    version = db.serve_fingerprint()
    entry = _txt.get(key)
    seen_version = entry.version if entry is not None else None
    if entry is None or entry.version != version:
        with _lock_for(key):
            entry = _txt.get(key)
            # If another thread already built a fresh body while we waited on
            # the lock, reuse it unless a policy/override/rescore change
            # occurred. Otherwise a continuous stream of feed ingests during
            # fetch_feeds (moving only n:top) causes every queued waiter to
            # trigger another full rebuild back-to-back, starving readers.
            if (entry is not None and entry.version != seen_version
                    and _policy_part(entry.version) == _policy_part(version)):
                pass
            else:
                # Re-read fingerprint inside the lock so a slower thread cannot
                # overwrite a newer cached body built while it waited.
                version = db.serve_fingerprint()
                if entry is None or entry.version != version:
                    entry = _build_txt(db, name, kind, version, hosts_only, family)
                    _txt[key] = entry
    total = len(entry.offsets) - 1
    if limit is None or limit >= total:
        return entry.body, entry.etag, total
    return entry.body[:entry.offsets[limit]], entry.etag[:-1] + f"-top{limit}\"", total


def txt(db, name: str, kind: str, limit: Optional[int] = None,
        hosts_only: bool = False, family: Optional[int] = None) -> Tuple[bytes, str]:
    """The .txt body and its ETag (txt_with_count without the count)."""
    return txt_with_count(db, name, kind, limit, hosts_only, family)[:2]


def invalidate() -> None:
    _txt.clear()


def mark_scores_changed(db) -> None:
    """Called after a rescore: tiers/scores changed in place, which row counts
    can't see. Bumps the stamp that serve_fingerprint reads."""
    db.set_setting(SERVE_STAMP_KEY, datetime.now(timezone.utc).isoformat())


# ---- .csv / .json: streamed straight from the cursor -------------------------

def stream_csv(db, name: str, kind: str, limit: Optional[int] = None,
               hosts_only: bool = False, family: Optional[int] = None) -> Iterator[bytes]:
    out = io.StringIO()
    writer = csv.writer(out)
    # The first column is the indicator value; the header keeps the historical
    # name "ip" for both kinds so existing SIEM column mappings don't break.
    writer.writerow(["ip", "confidence_score", "tier", "first_seen", "last_seen", "sources"])
    n = 0
    for row in iter_rows(db, name, kind, limit, hosts_only, family):
        writer.writerow([_value(row), row[3], row[4], _dt_str(row[5]), _dt_str(row[6]),
                         ";".join(row[2])])
        n += 1
        if n % 2000 == 0:
            yield out.getvalue().encode()
            out.seek(0); out.truncate()
    yield out.getvalue().encode()


def stream_json(db, name: str, kind: str, limit: Optional[int] = None,
                hosts_only: bool = False, family: Optional[int] = None) -> Iterator[bytes]:
    # Compact separators + ensure_ascii=False: exactly what Starlette's
    # JSONResponse rendered before, so the values and bytes match.
    def dump(v):
        return json.dumps(v, ensure_ascii=False, separators=(",", ":")).encode()

    feed = name if kind == "ip" else f"domains/{name}"
    yield (b'{"feed":' + dump(feed) + b',"generated_at":' +
           dump(datetime.now(timezone.utc).isoformat()) + b',"indicators":[')
    n = 0
    chunk = []
    for row in iter_rows(db, name, kind, limit, hosts_only, family):
        chunk.append((b"," if n else b"") + dump({
            "value": _value(row), "ip": row[0], "confidence_score": row[3],
            "tier": row[4], "sources": row[2], "last_seen": _dt_iso(row[6]),
        }))
        n += 1
        if len(chunk) >= 1000:
            yield b"".join(chunk); chunk = []
    yield b"".join(chunk) + b'],"total_count":' + str(n).encode() + b"}"
