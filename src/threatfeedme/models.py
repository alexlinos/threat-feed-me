"""
Threat Feed Me! - Core Data Models
"""
import ipaddress
from pydantic import BaseModel, ConfigDict, field_validator
from typing import Optional, List, Dict, Any, Set, Tuple
from datetime import datetime
from enum import Enum


# Sentinel feed name meaning "all feeds" for a whitelist entry. A whitelist
# entry scoped to ALL_FEEDS excludes the IP everywhere; an entry scoped to a
# specific feed name only suppresses that feed's report of the IP.
ALL_FEEDS = "*"

# The source name a Quick Block entry carries on the served lists. Reserved: a
# feed may not take it, or switching that feed off would unblock the entries.
QUICK_BLOCK_SOURCE = "quick_block"

# Why an IP was whitelisted. Only FALSE_POSITIVE feeds back into feed scoring
# (it means the feed was wrong); the others mean the feed was right but the org
# is choosing not to block, so the feed is not penalized.
REASON_FALSE_POSITIVE = "false_positive"
REASON_RISK_ACCEPTED = "risk_accepted"
REASON_INTERNAL_ASSET = "internal_asset"
REASON_OTHER = "other"
WHITELIST_REASONS = {
    REASON_FALSE_POSITIVE: "False positive (feed was wrong — lowers feed score)",
    REASON_RISK_ACCEPTED: "Risk accepted (known-bad but allowed)",
    REASON_INTERNAL_ASSET: "Internal/known asset",
    REASON_OTHER: "Other",
}


class WhitelistMatcher(dict):
    """Whitelist scoping map: exact indicator value (str) -> set(feed_names).

    Subclasses ``dict`` so existing callers/tests that treat the whitelist map
    as a plain dict (``.get(ip)``, ``in``, ``==`` comparison, iteration) keep
    working unchanged. On top of the exact map it also holds parsed range
    rules, one flavour per indicator kind:

      - CIDR rules ("10.0.0.0/8") suppress every IP the network contains,
        mirroring the containment the Spamhaus overlap path already does. A
        bare host or an explicit /32 (or /128) stays an exact entry only.
      - Wildcard domain rules ("*.example.com") suppress the apex domain and
        every subdomain — the D6 domain analogue of a CIDR (a phishing kit
        rotates hostnames under one domain the way a botnet rotates IPs
        inside one netblock).
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # Parsed CIDR rules: list of (ip_network, set(feed_names)). Built only
        # from entries that are real networks with a non-host prefix.
        self.cidr_rules: List[Tuple[Any, Set[str]]] = []
        # Parsed host IP rules: list of (ip_address, set(feed_names)), built
        # from bare IPs and /32 // /128 entries. Used only when checking a
        # CIDR indicator so a netblock overlapping a whitelisted host is caught.
        self.addr_rules: List[Tuple[Any, Set[str]]] = []
        # Wildcard domain rules: list of (apex_domain, set(feed_names)),
        # built from "*.apex" keys. Matching is label-edge suffix match.
        self.wildcard_rules: List[Tuple[str, Set[str]]] = []
        # Operator-owned never-block matcher (see NeverBlockMatcher), attached
        # by Database.get_whitelist_map so every path that already threads the
        # whitelist map through row_included enforces never-block too, without
        # any caller having to opt in. None for hand-built matchers (tests).
        self.never_block: Optional["NeverBlockMatcher"] = None
        # Vendor shared-frontend ownership guard (issue #18), also attached by
        # Database.get_whitelist_map so /feeds/*, /taxii2/*, and exports apply
        # the same baked floor + cached bundle as UniFi/CrowdSec pushes.
        self.ownership_guard: Optional[Any] = None

    def add_cidr_rules_from_keys(self) -> None:
        """(Re)build CIDR, host-IP, and wildcard-domain rules from the current keys.

        An entry is treated as a CIDR rule when its stored value parses as a
        network whose prefix is shorter than a single host (so a plain host or
        a /32 // /128 is left out of cidr_rules and recorded in addr_rules for
        netblock overlap checks), and as a wildcard rule when it starts with "*."."""
        rules: List[Tuple[Any, Set[str]]] = []
        addrs: List[Tuple[Any, Set[str]]] = []
        wildcards: List[Tuple[str, Set[str]]] = []
        for key, feeds in self.items():
            if key.startswith("*."):
                apex = key[2:]
                if apex:
                    wildcards.append((apex, set(feeds)))
                continue
            if "/" in key:
                try:
                    net = ipaddress.ip_network(key, strict=False)
                except ValueError:
                    continue
                if net.prefixlen >= net.max_prefixlen:
                    addrs.append((net.network_address, set(feeds)))
                    continue  # a /32 or /128 is a single host -> not a CIDR rule
                rules.append((net, set(feeds)))
                continue
            try:
                addrs.append((ipaddress.ip_address(key), set(feeds)))
            except ValueError:
                pass  # domain
        self.cidr_rules = rules
        self.addr_rules = addrs
        self.wildcard_rules = wildcards

    def scoped_feeds(self, value: str) -> Set[str]:
        """Feeds whitelisting ``value`` (an IP, a CIDR range, or a domain): the
        exact match plus any overlapping CIDR/host rule (IPs/ranges) or
        wildcard rule (domains).

        Returns the union of every matching rule's feed set; empty set if
        nothing matches."""
        exact = self.get(value)
        scoped: Set[str] = set(exact) if exact else set()
        if "/" in value:
            try:
                net = ipaddress.ip_network(value, strict=False)
            except ValueError:
                net = None
            if net is not None:
                net_exact = self.get(str(net.network_address))
                if net_exact:
                    scoped |= net_exact
                for addr, feeds in self.addr_rules:
                    if addr.version == net.version and addr in net:
                        scoped |= feeds
                for cnet, feeds in self.cidr_rules:
                    if cnet.version == net.version and cnet.overlaps(net):
                        scoped |= feeds
                return scoped
        if self.cidr_rules or self.wildcard_rules:
            try:
                addr = ipaddress.ip_address(value)
            except ValueError:
                addr = None
            if addr is not None:
                for net, feeds in self.cidr_rules:
                    if addr.version == net.version and addr in net:
                        scoped |= feeds
            else:
                # Not an IP -> match domain wildcards. "*.example.com" covers
                # example.com itself and any depth of subdomain (label-edge
                # match, so notexample.com never matches).
                for apex, feeds in self.wildcard_rules:
                    if value == apex or value.endswith('.' + apex):
                        scoped |= feeds
        return scoped


def effective_sources(
    ip: str, sources: List[str], whitelist_map: Dict[str, Set[str]],
    cidr: Optional[str] = None,
) -> Optional[List[str]]:
    """Apply whitelist scoping to an indicator's sources.

    Returns:
      - None  if the IP/CIDR is globally whitelisted (ALL_FEEDS) -> exclude entirely.
      - the surviving sources otherwise (possibly empty if every reporting feed
        has been whitelisted for this IP/CIDR, which callers treat as "no evidence").

    Uses CIDR-aware scoping when given a WhitelistMatcher; a plain dict falls
    back to exact-string matching (so legacy callers keep working). When `cidr`
    is supplied for a netblock indicator, range overlap is checked against both
    whitelisted CIDRs and whitelisted host IPs.
    """
    if hasattr(whitelist_map, "scoped_feeds"):
        scoped = whitelist_map.scoped_feeds(cidr or ip)
        if cidr and cidr != ip:
            ip_scoped = whitelist_map.scoped_feeds(ip)
            if ip_scoped:
                scoped = (set(scoped) if scoped else set()) | set(ip_scoped)
    else:
        scoped = set(whitelist_map.get(ip) or ())
        if cidr and cidr != ip:
            scoped |= set(whitelist_map.get(cidr) or ())
    if not scoped:
        return list(sources)
    # Guard: scoped_feeds() must never return None — if it did, the ALL_FEEDS
    # check below would raise TypeError.
    if scoped is None:
        return list(sources)
    if ALL_FEEDS in scoped:
        return None
    return [s for s in sources if s not in scoped]


class NeverBlockMatcher:
    """The operator's hard exclusion list — enforced at emission and
    overridable by NOTHING: not tier, not provenance force-HIGH, not any
    future ratification, and not rescore/re-ingest.

    Deliberately NOT the whitelist. A whitelist entry carries operational
    meaning we must not borrow: it is per-feed scoped, can expire, and a
    false-positive reason feeds back into feed reputation. A never-block entry
    is the opposite — operator intent, not feed state — so it lives in its own
    table and matcher, records no feedback, never expires, and leaves feed
    scores untouched. It holds the same value shapes as the whitelist (IP,
    CIDR, domain, ``*.wildcard``) and matches identically, but as a global
    veto: one match removes the value from every export, push and served list
    at every tier. Consulted by ``exporter.row_included`` — the single
    emission gate — so no surface can accidentally skip it.
    """

    __slots__ = ("exact", "cidr", "wildcards", "addrs")

    def __init__(self, values=()):
        self.exact: Set[str] = set()
        self.cidr: List[Any] = []
        self.wildcards: List[str] = []
        self.addrs: List[Any] = []          # exact IP entries, for range overlap
        for v in values:
            self.add(v)

    def add(self, value: str) -> None:
        if value.startswith("*."):
            apex = value[2:]
            if apex:
                self.wildcards.append(apex)
        elif "/" in value:
            try:
                self.cidr.append(ipaddress.ip_network(value, strict=False))
            except ValueError:
                self.exact.add(value)          # junk stays an exact string
        else:
            self.exact.add(value)
            try:
                self.addrs.append(ipaddress.ip_address(value))
            except ValueError:
                pass                            # a domain

    def matches(self, value: str) -> bool:
        """`value` is an IP, a domain, or a served RANGE (a feed's CIDR). A
        range is refused when it overlaps any entry at all: serving
        203.0.113.0/24 blocks the never-block 203.0.113.5 just as surely as
        serving the address itself would."""
        if value in self.exact:
            return True
        if "/" in value:
            try:
                net = ipaddress.ip_network(value, strict=False)
            except ValueError:
                return False
            return (any(a.version == net.version and a in net for a in self.addrs)
                    or any(c.version == net.version and c.overlaps(net) for c in self.cidr))
        try:
            addr = ipaddress.ip_address(value)
        except ValueError:
            for apex in self.wildcards:         # apex itself or any subdomain
                if value == apex or value.endswith("." + apex):
                    return True
            return False
        for net in self.cidr:
            if addr.version == net.version and addr in net:
                return True
        return False

    def __bool__(self) -> bool:
        return bool(self.exact or self.cidr or self.wildcards)


class FeedType(str, Enum):
    MALWARE = "malware"
    SPAM = "spam"
    PHISHING = "phishing"
    THREAT_INTEL = "threat_intel"
    CUSTOM = "custom"


class ConfidenceTier(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


# Served feeds are cumulative thresholds, not exclusive buckets: an operator
# polling medium.txt must get every high-confidence IP too (the docs have
# always promised "medium = corroborated OR BETTER"). Maps each output feed
# to the indicator tiers it contains.
CUMULATIVE_TIERS = {
    ConfidenceTier.HIGH: (ConfidenceTier.HIGH,),
    ConfidenceTier.MEDIUM: (ConfidenceTier.HIGH, ConfidenceTier.MEDIUM),
    ConfidenceTier.LOW: (ConfidenceTier.HIGH, ConfidenceTier.MEDIUM,
                         ConfidenceTier.LOW),
}


class FeedSource(BaseModel):
    name: str
    url: str
    feed_type: FeedType = FeedType.CUSTOM
    weight: float = 1.0  # equal starting reputation; FP feedback earns it down
    update_interval: int = 3600  # seconds
    requires_auth: bool = False
    local_file: bool = False
    # When requires_auth is True, the API key is read from this environment
    # variable and sent in this header. Keys are never stored in config/code.
    auth_env: Optional[str] = None
    auth_header: str = "Authorization"
    # Custom scraper name for feeds that need special fetch logic (e.g. Talos
    # Snort.org terms form). When set, fetch_feed uses the named scraper instead
    # of a plain HTTP GET.
    scraper: Optional[str] = None
    # Disabled feeds are kept but skipped during ingestion.
    enabled: bool = True
    # Kind of indicator this feed produces: 'ip' (default, includes CIDRs) or
    # 'domain'. Feeds DECLARE their kind; domain extraction only runs for
    # domain feeds. Never sniff domains out of IP feeds.
    indicator_kind: str = "ip"
    # Opt-in IPv6 extraction for plain-text IP feeds (default false so bare
    # /feeds/*.txt pollers on IPv4-only firewalls aren't surprised on upgrade).
    include_ipv6: bool = False

    @field_validator('indicator_kind')
    @classmethod
    def _kind_must_be_known(cls, v):
        # Rejecting at the model catches config typos (indicator_kind:
        # domains) on the seed/sync paths too, not just the API: a junk kind
        # stored on rows would be invisible to every kind-filtered feed URL
        # while still counted by the dashboard.
        if v not in ("ip", "domain"):
            raise ValueError("indicator_kind must be 'ip' or 'domain'")
        return v

    # Allow "type" in YAML to map to "feed_type"
    model_config = ConfigDict(populate_by_name=True)


class ThreatIndicator(BaseModel):
    ip: str
    sources: List[str]  # List of feed names that reported this IP
    first_seen: datetime
    last_seen: datetime
    confidence_score: float
    tier: ConfidenceTier
    metadata: Dict[str, Any] = {}
    # Overlap-discounted independent-witness count from the last rescore
    # (None until one has run). Includes netblock-derived votes, so it can
    # exceed len(sources) — this is what explains an IP's tier.
    effective_votes: Optional[float] = None
    # Kind of indicator: 'ip' (default, includes CIDRs) or 'domain'.
    kind: str = "ip"

    model_config = ConfigDict(from_attributes=True)


class WhitelistEntry(BaseModel):
    ip: str
    reason: str
    added_by: str
    added_at: datetime
    expires_at: Optional[datetime] = None
    # ALL_FEEDS ("*") = whitelisted from every feed; otherwise a specific feed.
    feed_name: str = ALL_FEEDS
    # One of WHITELIST_REASONS; only false_positive affects feed scoring.
    reason_code: str = REASON_OTHER


class NeverBlockEntry(BaseModel):
    """An operator-owned never-block entry (see NeverBlockMatcher). `value` is
    the stored key: an IP, a CIDR (with prefix), a domain, or a *.wildcard."""
    value: str
    kind: str = "ip"            # 'ip' or 'domain', for display only
    reason: str = ""
    added_by: str = "dashboard"
    added_at: datetime


class FeedStats(BaseModel):
    feed_name: str
    total_indicators: int
    last_update: datetime
    status: str  # success, error, skipped
    error_message: Optional[str] = None
    content_hash: Optional[str] = None
    last_content_change_at: Optional[str] = None
