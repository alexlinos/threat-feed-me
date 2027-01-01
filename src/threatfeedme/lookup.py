"""One-value lookup for log enrichment (GET /api/lookup/{value}).

Answers "would the served lists block this?", so it applies the same rule as
the list URLs (exporter.row_included): a whitelisted, never-block or vendor
guarded value is not listed, and an address inside a listed range is.

The shape is for a Graylog lookup table, whose usual pipeline rule copies
every returned field onto the log message:
  * every value is a scalar (feeds is one comma-separated string);
  * an unlisted value returns ONLY query and listed. A deployment that alerts
    when an enrichment field exists must not find a tier on a clean address.
"""
import ipaddress
from typing import List

from threatfeedme.exporter import row_included
from threatfeedme.feed_helpers import _normalize_indicator
from threatfeedme.models import ConfidenceTier, QUICK_BLOCK_SOURCE, effective_sources

MAX_VALUE = 253          # the longest DNS name

_STRONGEST_FIRST = (ConfidenceTier.HIGH, ConfidenceTier.MEDIUM, ConfidenceTier.LOW)


def normalize(value: str) -> str:
    """The stored form of one address or domain; ValueError otherwise."""
    v = value.strip()
    if not v or len(v) > MAX_VALUE or "/" in v or "*" in v or "%" in v:
        raise ValueError("not a single address or domain")
    try:
        addr = ipaddress.ip_address(v)
    except ValueError:
        return _normalize_indicator(v)[0]
    # Dual-stack servers log IPv4 clients as ::ffff:a.b.c.d.
    return str(getattr(addr, "ipv4_mapped", None) or addr)


def candidates(stored: str) -> List[str]:
    """Every value a row covering `stored` can be keyed under: itself and,
    for an address, its network address at each prefix length."""
    try:
        addr = ipaddress.ip_address(stored)
    except ValueError:
        return [stored]
    return list(dict.fromkeys(
        str(ipaddress.ip_network((addr, n), strict=False).network_address)
        for n in range(addr.max_prefixlen, -1, -1)))


def _covers(row_ip: str, cidr, stored: str) -> bool:
    if row_ip == stored:
        return True
    return bool(cidr) and ipaddress.ip_address(stored) in ipaddress.ip_network(cidr, strict=False)


def _served_tier(ip, sources, wl_map, tier, cidr):
    """The strongest list that serves this row, or None. Lists are
    cumulative, so a row kept out of High by a tier-scoped whitelist entry
    is still on Medium."""
    order = [t.value for t in _STRONGEST_FIRST]
    if tier not in order:          # never scored: on no list yet
        return None
    for out in _STRONGEST_FIRST[order.index(tier):]:
        if row_included(ip, sources, wl_map, tier=out, cidr=cidr):
            return out
    return None


def lookup(db, value: str) -> dict:
    stored = normalize(value)
    rows = [r for r in db.lookup_rows(candidates(stored)) if _covers(r[0], r[1], stored)]
    # Quick Block entries as lookup_rows tuples; "current" is what lists it now.
    rows += [(q["ip"], q["cidr"], q["sources"], q["sources"], 1.0, "high",
              q["feed_votes"], q["first_seen"], q["last_seen"])
             for q in db.quick_block_rows() if _covers(q["ip"], q["cidr"], stored)]
    best = None
    if rows:                       # most lookups miss: skip the whitelist read
        wl_map = db.get_whitelist_map()
        for ip, cidr, sources, current, score, tier, votes, first, last in rows:
            out = _served_tier(ip, sources, wl_map, tier, cidr)
            if out is None:
                continue
            rank = (-_STRONGEST_FIRST.index(out), score or 0.0)
            if best is None or rank > best[0]:
                # Feeds listing it now; the whole history when none does.
                feeds = (effective_sources(ip, current, wl_map, cidr=cidr)
                         or effective_sources(ip, sources, wl_map, cidr=cidr) or [])
                best = (rank, {
                    "query": stored,
                    "listed": True,
                    "match": cidr or ip,
                    "tier": out.value,
                    "score": round(score or 0.0, 3),
                    # Never null: a consumer that copies every field would get one.
                    "votes": round(votes or 0.0, 2),
                    "feeds": ",".join(sorted(feeds)),
                    "feed_count": len(feeds),
                    "first_seen": first,
                    "last_seen": last,
                })
    return best[1] if best else {"query": stored, "listed": False}
