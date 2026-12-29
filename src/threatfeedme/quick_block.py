"""Quick Block: addresses an operator forces onto every IP list at once.

For an attack in progress: paste the attacker's addresses, and High, Medium
and Everything carry them from the next request on, without waiting for feeds
to agree. The entries live in their own table and are merged in where the
lists are read (Database.quick_block_rows). They never become indicators, so
they add no votes, move no tier, and leave without a rescore.

Everything an entry must not do is refused here (check) and again wherever a
list is served (exporter.row_included plus the safety filter), because the
whitelist, the never-block list and the vendor ranges can change after an
entry was added.
"""
import ipaddress
import logging
import re
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

from threatfeedme.exporter import row_included
from threatfeedme.models import ConfidenceTier

logger = logging.getLogger(__name__)

MAX_TEXT = 100_000          # characters in one paste
MAX_PASTE = 1_000           # entries one paste may add
MAX_TOTAL = 5_000           # entries the list may hold
MAX_NOTE = 200

# Far stricter than the feeds' floor (/10, /24): a person typing under
# pressure gets no second source to correct a slip.
MIN_PREFIX = {4: 16, 6: 48}
# Ranges wider than this are allowed, with their size spelled out first.
WARN_PREFIX = {4: 24, 6: 64}

EXPIRY = {"never": None, "24h": timedelta(hours=24), "7d": timedelta(days=7)}

_SPLIT = re.compile(r"[\s,;]+")
_V4_PORT = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$")
_V6_PORT = re.compile(r"^\[([0-9A-Fa-f:.]+)\](?::\d{1,5})?$")
# Control characters and bidi overrides would make a note read as something
# else than what was stored, or forge a line in the log.
_UNSAFE_TEXT = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069\u200e\u200f]")


def clean_note(note: str) -> str:
    return _UNSAFE_TEXT.sub(" ", note or "").strip()[:MAX_NOTE]


# ---- Reading a paste ----

def parse_token(token: str):
    """One pasted item as a network, or None. Takes the shapes addresses are
    copied in: defanged dots and colons, a trailing port, quotes."""
    v = token.strip("\"'`<>")
    v = v.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
    m = _V4_PORT.match(v) or _V6_PORT.match(v)
    if m:
        v = m.group(1)
    if "%" in v or not v:
        return None
    try:
        net = ipaddress.ip_network(v, strict=False)
    except ValueError:
        return None
    # Dual-stack servers log IPv4 clients as ::ffff:a.b.c.d.
    if net.version == 6 and net.prefixlen == 128 and net.network_address.ipv4_mapped:
        net = ipaddress.ip_network(net.network_address.ipv4_mapped)
    return net


def _text(net) -> str:
    return str(net.network_address) if net.num_addresses == 1 else str(net)


def _size_text(net) -> str:
    if net.version == 4:
        return f"{net.num_addresses:,} IPs"
    return f"{2 ** (64 - net.prefixlen):,} IPv6 networks (/64)"


_SAFETY_WORDS = (
    ("private / reserved", "Private or reserved address, not one from the internet"),
    ("protected public", "Public DNS or a big shared service that many sites use"),
)


def refusal(net, safety, wl_map) -> Optional[str]:
    """Why this network must not be blocked, in plain words, or None."""
    value = _text(net)
    reason = safety.excluded_reason(value)
    if reason and not reason.startswith("netblock too wide"):
        for start, words in _SAFETY_WORDS:
            if reason.startswith(start):
                return words
        return reason
    if reason or net.prefixlen < MIN_PREFIX[net.version]:
        return (f"Too wide to block safely. /{MIN_PREFIX[net.version]} is the "
                f"widest IPv{net.version} range allowed")
    nb = getattr(wl_map, "never_block", None)
    if nb and nb.matches(value):
        return "On your never-block list"
    guard = getattr(wl_map, "ownership_guard", None)
    if guard is not None and guard.match(value) is not None:
        return "Public DNS or a big shared service that many sites use"
    # Any scope: even "not on High" is a reason to stop and look.
    if wl_map.scoped_feeds(value):
        return "On your whitelist. Take it off there first if you mean it"
    return None


def check(db, safety, text: str) -> Dict:
    """Sort a paste into what would be blocked, what is left out and why,
    and what is on the list already. Writes nothing."""
    wl_map = db.get_whitelist_map()
    active = {e["cidr"] or e["ip"] for e in db.quick_block_entries()}
    ready: List[Dict] = []
    rejected: List[Dict] = []
    already: List[str] = []
    seen = set()
    for token in _SPLIT.split(text):
        if not token:
            continue
        net = parse_token(token)
        value = _text(net) if net is not None else token[:80]
        if value in seen:
            continue
        seen.add(value)
        if net is None:
            rejected.append({"value": value, "reason": "Not an IP address or a range"})
            continue
        if value in active:
            already.append(value)
            continue
        reason = refusal(net, safety, wl_map)
        if reason:
            rejected.append({"value": value, "reason": reason})
            continue
        single = net.num_addresses == 1
        ready.append({
            "value": value, "ip": str(net.network_address),
            "cidr": None if single else value,
            "size": (_size_text(net)
                     if net.prefixlen < WARN_PREFIX[net.version] else None)})
    return {"ready": ready, "rejected": rejected, "already": already}


# ---- Changing the list ----

def add(db, safety, text: str, note: str = "", expires: str = "24h",
        added_by: str = "dashboard") -> Dict:
    """Block what check() lets through, and move the expiry of what is on
    the list already when the new one is later. ValueError on a paste that is
    too big or an unknown expiry."""
    if expires not in EXPIRY:
        raise ValueError("Unknown expiry")
    result = check(db, safety, text)
    if len(result["ready"]) > MAX_PASTE:
        raise ValueError(f"At most {MAX_PASTE:,} entries at a time")
    span = EXPIRY[expires]
    until = (datetime.now(timezone.utc) + span).isoformat() if span else None
    note = clean_note(note)
    # First, so an address whose old entry just ran out can be added again.
    if db.quick_block_expire():
        db.set_setting(PENDING_KEY, "1")
    added = db.quick_block_add([(r["ip"], r["cidr"]) for r in result["ready"]],
                               note, added_by, until, MAX_TOTAL)
    extended = db.quick_block_extend(result["already"], until)
    if extended:
        logger.warning("[quick-block] extended %d entr%s (expires: %s)", len(extended),
                       "y" if len(extended) == 1 else "ies", until or "never")
    if added:
        db.set_setting(PENDING_KEY, "1")
        logger.warning("[quick-block] added %d entr%s (expires: %s; note: %r)",
                       len(added), "y" if len(added) == 1 else "ies", until or "never", note)
    return {"added": added, "extended": extended, "rejected": result["rejected"], "already": result["already"]}


def remove(db, entry_id: Optional[int] = None) -> int:
    n = db.quick_block_remove(entry_id)
    if n:
        db.set_setting(PENDING_KEY, "1")
        logger.warning("[quick-block] %s (%d removed)",
                       "removed all entries" if entry_id is None else "removed one entry", n)
    return n


def listing(db) -> Dict:
    """What the Manage dialog and the banner show. An entry a later whitelist
    or never-block change holds back is on the list but not blocked, so it is
    named as held, not counted as blocked."""
    wl_map = db.get_whitelist_map()
    served = {r["id"] for r in db.quick_block_rows()
              if row_included(r["ip"], r["sources"], wl_map,
                              tier=ConfidenceTier.HIGH, cidr=r["cidr"])}
    entries = [{"id": e["id"], "value": e["cidr"] or e["ip"], "note": e["note"],
                "added_at": e["added_at"], "expires_at": e["expires_at"],
                "held": e["id"] not in served} for e in db.quick_block_entries()]
    return {"entries": entries, "total": len(entries), "blocked": len(served)}


def matching(db, q: str) -> List[Dict]:
    """Entries the indicator search should mention: they are not indicators,
    so without this it says "no match" about an address blocked here."""
    from threatfeedme.lookup import _covers, normalize
    q = q.strip().lower()
    if not q:
        return []
    try:
        single = normalize(q)
        ipaddress.ip_address(single)
    except ValueError:
        single = None
    found = []
    for e in listing(db)["entries"]:
        net, _, prefix = e["value"].partition("/")
        if q in e["value"] or (single and _covers(net, e["value"] if prefix else None, single)):
            found.append({"value": e["value"], "held": e["held"]})
    return found


# ---- Telling UniFi and CrowdSec ----
#
# One worker, its own thread: the push waits for jobs.write_lock, which a
# refresh can hold for a while, and the request that added the entry must not.
# Each change takes a number; the dialog asks about its number until a push
# that began after the change has finished.

# "1" from a change until every connected integration has taken it. Kept in
# the database so a failed push, or a restart in the middle of one, is tried
# again by the scheduler: a removal that never arrives keeps blocking someone.
PENDING_KEY = "quick_block_push_pending"
RETRY_SECONDS = 300

_state = threading.Lock()
_requested = 0
_finished = 0
_running = False
_results: Dict[str, Dict] = {}
_last_try = -float(RETRY_SECONDS)   # nothing tried yet: a restart retries at once


def _outcome(state: str, detail: str = "", entries: int = 0) -> Dict:
    """state: ok, partial (it took the list but cannot hold all of it) or
    failed (tried again until it works)."""
    return {"state": state, "detail": detail, "entries": entries}


def _push_one(module, enabled: bool, ready: bool, push) -> Optional[Dict]:
    """One integration's outcome, or None when it is switched off."""
    if not enabled:
        return None
    if not ready:
        return _outcome("failed", "switched on, but its address or login is missing")
    try:
        return push()
    except Exception as e:
        logger.exception("[quick-block] push failed")
        # The categorised text the integration already shows in the browser.
        return _outcome("failed", module._stored_error_text(e))


def push_now(db, config: Dict) -> Dict[str, Dict]:
    """Push to every connected integration and say how each one went."""
    from threatfeedme import crowdsec, pusher_unifi
    wl_map = db.get_whitelist_map()
    rows = db.quick_block_rows()

    def served(tier: str) -> List[str]:
        return [r["value"] for r in rows if row_included(
            r["ip"], r["sources"], wl_map, tier=ConfidenceTier(tier), cidr=r["cidr"])]

    def unifi():
        s = pusher_unifi.push_to_unifi(db, config) or {}
        entries, left = s.get("entries", 0), s.get("withheld", 0)
        mine = served(pusher_unifi.effective_block(db, config).get("tier", "high"))
        v6 = sum(":" in v for v in mine)
        # Quick Block entries are first in line, so the cap costs feed
        # entries unless there are more of them than the cap itself.
        if len(mine) - v6 > entries:
            return _outcome("partial", "full, so some Quick Block entries did not fit", entries)
        if v6:
            return _outcome("partial", f"IPv4 only, so {v6} IPv6 "
                            f"{'entry is' if v6 == 1 else 'entries are'} not blocked there", entries)
        return _outcome("ok", f"full, so {left:,} weaker feed entries were left out"
                        if left else "", entries)

    def crowd():
        s = crowdsec.push_to_crowdsec(db, config) or {}
        entries = s.get("entries", 0)
        tier = crowdsec.effective_block(db, config).get("tier", crowdsec.DEFAULT_TIER)
        if len(served(tier)) > entries:
            return _outcome("partial", "full, so some Quick Block entries did not fit", entries)
        return _outcome("ok", "", entries)

    outcomes = {
        "unifi": _push_one(
            pusher_unifi, bool(pusher_unifi.effective_block(db, config).get("enabled")),
            pusher_unifi.push_ready(db, config), unifi),
        "crowdsec": _push_one(
            crowdsec, bool(crowdsec.effective_block(db, config).get("enabled")),
            crowdsec.push_ready(db, config), crowd),
    }
    return {k: v for k, v in outcomes.items() if v is not None}


def push_async(db, config: Dict) -> int:
    """Schedule a push that covers every change made so far; returns its
    number for push_status. Changes that arrive while one runs share the next."""
    global _requested, _running, _last_try
    with _state:
        _requested += 1
        ticket = _requested
        _last_try = time.monotonic()
        if _running:
            return ticket
        _running = True
    threading.Thread(target=_worker, args=(db, config), name="quick-block-push",
                     daemon=True).start()
    return ticket


def _worker(db, config: Dict) -> None:
    global _finished, _running, _results
    from threatfeedme import pipeline
    while True:
        with _state:
            target = _requested
        try:
            results = push_now(db, config)
            failed = any(r["state"] == "failed" for r in results.values())
            with _state:
                newer = _requested != target
            db.set_setting(PENDING_KEY, "1" if (failed or newer) else "")
        except Exception:
            logger.exception("[quick-block] push worker failed")
            results = {}
        with _state:
            _results, _finished = results, target
        # The files on disk last: a gateway enforces, a file only informs.
        try:
            pipeline.export_tiers(db, config)
        except Exception:
            logger.exception("[quick-block] export after a change failed")
        with _state:
            if _requested == target:
                _running = False
                return


def push_status(ticket: int) -> Dict:
    with _state:
        # A number never given out is from before a restart: nobody is working
        # on it, so the dialog must not wait for it.
        done = _finished >= ticket or ticket > _requested
        return {"done": done, "results": dict(_results) if _finished >= ticket else {}}


def connected(db, config: Dict) -> List[str]:
    """The integrations that are switched on, for wording the dialog."""
    from threatfeedme import crowdsec, pusher_unifi
    return [name for name, module in (("unifi", pusher_unifi), ("crowdsec", crowdsec))
            if module.effective_block(db, config).get("enabled")]


def tick(db, config: Dict) -> None:
    """Scheduler step, once a minute: drop what has expired and retry a push
    that failed. Expired entries are off the list URLs already; this is what
    takes them off UniFi and CrowdSec."""
    expired = db.quick_block_expire()
    if expired:
        db.set_setting(PENDING_KEY, "1")
        logger.warning("[quick-block] %d expired and removed", expired)
    elif not db.get_setting(PENDING_KEY) or time.monotonic() - _last_try < RETRY_SECONDS:
        return
    push_async(db, config)
