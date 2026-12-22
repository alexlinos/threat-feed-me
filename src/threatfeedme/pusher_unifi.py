"""
UniFi (UDM / UDM Pro / UDM SE / Cloud Gateway) firewall-group pusher.

UniFi OS has no "poll an external blocklist URL" feature (a years-old open
feature request), so the FortiGate-style serve-a-URL model can't reach it.
This module inverts the flow: after each refresh, the configured tier's
IP/CIDR set is PUSHED into named UniFi firewall groups via the gateway's
local Network API. The operator references those groups ONCE in a drop rule
(Firewall & Security -> rule -> source/destination = the threatfeedme
groups); membership then updates itself every refresh.

Design constraints, learned from the community's scar tissue:
  - Firewall groups cap out around ~10k members on UniFi OS, so the set is
    CHUNKED across groups named {prefix}-{tier}-1..N (default 5k/group) and
    the default tier is high, never "Everything" (100k+ would wedge
    provisioning).
  - Stale chunk groups are EMPTIED, not deleted: UniFi refuses to delete a
    group referenced by a firewall rule, and an empty group matches nothing.
  - Credentials come from UNIFI_USER / UNIFI_PASSWORD env vars only (the
    data-volume .env works), never from config. Use a dedicated local-only
    admin restricted to the Network app.
  - UDM certs are self-signed, so verify_ssl defaults false (config can
    enable it for gateways with real certs).
  - IPv4 only: UniFi's "address-group" type is v4; the handful of v6
    indicators are skipped and counted in the log line.

Failures here must never break a refresh — the caller wraps the push and
logs; the block lists keep serving either way.

IP lists only. A domain arm (Domain-type network lists, 2.1 to 2.7.4) was
RETIRED in 2.7.5: a domain list in a firewall policy is enforced by the
addresses its names resolve to, so one listed name on shared hosting blocks
every other site on that address. Three outages (a code host, a CDN, a
static-site host) and three rounds of guards showed the premise was wrong,
not the guards: the set of shared hosts has no end, a pre-push address check
is a snapshot, and the gateway went on blocking addresses after the name had
left the list. What remains of it here is clean-up: every push neutralises
the lists that arm left on a gateway (withdraw).
"""
import hashlib
import json
import logging
import os
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlsplit
from typing import Dict, List, Mapping, Optional, cast

import requests
from requests.adapters import HTTPAdapter

_REAL_SESSION_CLS = requests.Session


class _PinnedCertAdapter(HTTPAdapter):
    """HTTPAdapter that pins every TLS handshake to an exact SHA-256 leaf
    certificate fingerprint via urllib3's assert_fingerprint, eliminating the
    probe-then-login TOCTOU window on self-signed gateways."""

    def __init__(self, fingerprint: str, **kwargs):
        self._fingerprint = fingerprint
        super().__init__(**kwargs)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        pool_kwargs["assert_fingerprint"] = self._fingerprint
        pool_kwargs["assert_hostname"] = False
        super().init_poolmanager(connections, maxsize, block=block, **pool_kwargs)

from threatfeedme.exporter import firewall_value, is_included
from threatfeedme.models import ConfidenceTier, CUMULATIVE_TIERS

logger = logging.getLogger(__name__)

ENV_USER = "UNIFI_USER"
ENV_PASSWORD = "UNIFI_PASSWORD"

# Runtime settings (saved from the dashboard's Integrations panel) override
# the config.yaml seed block field-by-field, same precedence model as the
# refresh interval. Last push outcome is recorded for the panel's status line.
SETTINGS_KEY = "unifi_integration"
LAST_PUSH_KEY = "unifi_last_push"

# Chunk size stays well under the ~10k member cap community reports; the
# total cap keeps a misconfigured tier=low from shoving 100k+ entries at a
# home gateway. Values stream in deterministic score order (score, effective
# votes, value), so a truncation keeps a stable strongest-first subset rather
# than one that rotates between pushes; the log and the push summary report how
# many were withheld and the score that missed (issue #20).
DEFAULT_MAX_PER_GROUP = 5000
DEFAULT_MAX_ENTRIES = 50000
_VALID_TIERS = ("high", "medium", "low")

# FIXED list count per tier, both arms. Every UniFi firmware allows exactly
# ONE list per policy (live-verified in the zone-based editor: the List
# selector is single-select), so the operator builds one policy per list —
# and a dynamically GROWING chunk count would mint a list no policy
# references, silently unblocked. Fixed counts mean the policy set is built
# once and stays complete: unused trailing lists sit empty until the corpus
# grows into them. Implied per-tier entry cap = count x max_per_group,
# strongest-kept truncation beyond it.
# The operator can change a tier's count (settings `list_counts`): High was
# fixed at one list, which left 9,100 of 14,100 High addresses unenforced on a
# live gateway. It only ever changes by the operator's hand, because each
# added list blocks nothing until they give it a policy.
TIER_LIST_COUNTS = {"high": 1, "medium": 4, "low": 10}
MAX_LIST_COUNT = 10


def list_counts(block: Optional[Dict]) -> Dict[str, int]:
    """Lists per tier: the shipped counts with the operator's laid over them.
    An unusable value (hand-edited config) keeps the shipped count."""
    counts = dict(TIER_LIST_COUNTS)
    saved = (block or {}).get("list_counts")
    for tier, value in (saved.items() if isinstance(saved, dict) else ()):
        if tier not in counts:
            continue
        if type(value) is int and 1 <= value <= MAX_LIST_COUNT:
            counts[tier] = value
        else:
            logger.warning("[unifi] list_counts.%s must be a whole number from 1 to %d; using %d",
                           tier, MAX_LIST_COUNT, counts[tier])
    return counts

# Which destination field a policy must reference to actually act on the
# pushed groups (issue #21). A policy can point at a look-alike object the
# pusher never writes, so a sync can report success while the policy enforces
# something else entirely. When the operator names the IP policy
# (ip_policy_id), every push reads it back and fails its status unless the
# referenced object is one we just wrote. The "domain" entry is what a
# domain-list policy reads (destination.web_group_id, matching_target=WEB);
# nothing pushes domains any more, the mapping documents the gateway.
POLICY_DEST_FIELDS = {"ip": "ip_group_id", "domain": "web_group_id"}

# The withheld tail retained per selection for the push summary / coverage API.
# Beyond this we still COUNT what was withheld (so the summary is honest), we
# just stop keeping the value list, so a pathological corpus can't make the
# coverage report itself eat memory. The endpoint re-counts on demand.
_WITHHELD_REPORT_CAP = 20000

# What a retired domain list is set to. The gateway refuses an EMPTY domain
# list (api.err.FirewallGroupDomainMembersRequired, seen live: the 2.7.3
# "off empties the lists" never worked on real hardware, only against a fake
# that accepted it), and a list a policy references cannot be deleted. One
# name under .invalid can never resolve (RFC 6761), so it matches nothing.
DOMAIN_GROUP_TYPE = "domain-group"
DOMAIN_PLACEHOLDER = "threatfeedme-empty.invalid"


@dataclass
class Selection:
    """One deterministic tier selection, before it is chunked into groups.

    ``values`` is the strongest ``cap`` members in total order (score, votes,
    value) — the exact set the pusher will write, so coverage and enforcement
    never disagree. ``withheld`` is the next slice of the tail (bounded by
    _WITHHELD_REPORT_CAP), ``total`` is every whitelisted value that matched
    the tier, so ``total - len(values)`` is the true number not enforced. The
    two cutoff scores are the boundary: ``kept_floor`` is the weakest score
    still enforced, ``score_cutoff`` the strongest score that missed.

    ``refused`` / ``refused_count`` are values the operator's never-block list
    vetoed before the cap ever applied — a separate, named exclusion (issue
    #19), not the same thing as whitelist or truncation and counted apart from
    both.
    """
    values: List[str]
    withheld: List[str]
    cap: int
    total: int
    score_cutoff: Optional[float] = None
    kept_floor: Optional[float] = None
    refused: List[str] = field(default_factory=list)
    refused_count: int = 0
    ownership_refused: List[str] = field(default_factory=list)
    ownership_refused_count: int = 0
    ownership_refused_by_vendor: Dict[str, int] = field(default_factory=dict)


class UniFiPusher:
    def __init__(self, host: str, site: str = "default", tier: str = "high",
                 group_prefix: str = "threatfeedme", verify_ssl: bool = False,
                 max_entries: int = DEFAULT_MAX_ENTRIES,
                 max_per_group: int = DEFAULT_MAX_PER_GROUP,
                 ip_policy_id: str = "",
                 timeout: int = 20, session=None, cert_sha256: str = None,
                 ownership_guard=None, tier_list_counts: Optional[Dict[str, int]] = None):
        self.list_counts = dict(tier_list_counts or TIER_LIST_COUNTS)
        self._last_groups: Optional[Dict] = None
        self.ownership_guard = ownership_guard
        host = (host or "").strip()
        # Strip any scheme, then drop anything after the first '/' — a path
        # on an http host would otherwise survive into the coerced URL and
        # yield wrong API endpoints (/mangle/proxy/network/api/s/...). UniFi
        # API calls are host-rooted, so a path is never legitimate here.
        if host.lower().startswith('http://'):
            host = host[7:]
        elif host.lower().startswith('https://'):
            host = host[8:]
        host = host.split('/', 1)[0].rstrip('/')
        if host:
            # UniFi OS serves its API on HTTPS only; port 80 merely redirects,
            # and requests converts the redirected login POST into a GET,
            # which the gateway answers 401 regardless of credentials —
            # observed in the field as an unexplainable auth failure.
            host = 'https://' + host
            logger.info("[unifi] host coerced to https (UniFi OS API is HTTPS-only)")
        else:
            host = ''
        self.host = host
        self.site = site or "default"
        # High is the default for a push target: a home gateway wants the
        # cleanest list, and high fits in one group. Operators opt UP to
        # medium consciously.
        self.tier = tier if tier in _VALID_TIERS else "high"
        if tier not in _VALID_TIERS:
            logger.warning("[unifi] unknown tier %r; using high", tier)
        # Policy id to verify after the push (issue #21): the zone-based
        # policy _id whose destination must reference the groups we wrote.
        # Empty = no read-back check.
        self.ip_policy_id = (ip_policy_id or "").strip()
        self.group_prefix = group_prefix or "threatfeedme"
        self.max_entries = max(1, int(max_entries))
        self.max_per_group = max(1, int(max_per_group))
        self.timeout = timeout
        if session is not None:
            self.session = session
        else:
            self.session = requests.Session()
            # Never route LAN gateway credentials through an env proxy (matches crowdsec.py).
            self.session.trust_env = False
        self.session.verify = verify_ssl
        # Trust-on-first-use (2.5.7): UDM certificates are self-signed, so
        # verify_ssl is off by default and the admin password went over a
        # TLS session nothing checked. The dashboard's Test connection pins
        # the gateway's certificate (SHA-256 of the DER leaf); every later
        # login refuses a different one until the operator re-tests. With
        # verify_ssl on, the CA check does this job and the pin is unused.
        self.pinned_cert = (cert_sha256 or "").strip().lower() or None
        self.seen_cert: Optional[str] = None
        self._mount_cert_pin(self.pinned_cert)
        if not verify_ssl and self.host:
            # Self-signed UDM cert: silence the per-request nag, we said so once.
            try:
                import urllib3
                urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            except Exception:
                pass
        self._csrf: Optional[str] = None

    def _mount_cert_pin(self, fingerprint: Optional[str]) -> None:
        """Bind real requests sessions to the pinned SHA-256 leaf cert on the
        exact TLS socket used for login and API calls."""
        if (fingerprint and not self.session.verify
                and isinstance(self.session, _REAL_SESSION_CLS)):
            self.session.mount("https://", _PinnedCertAdapter(fingerprint))

    @classmethod
    def from_block(cls, cfg: Dict) -> Optional["UniFiPusher"]:
        """Build from a settings block (enabled flag NOT consulted — the
        dashboard's Test button must work before the operator commits to
        enabling). None when no host is configured."""
        if not (cfg or {}).get('host'):
            return None
        return cls(
            host=cfg['host'],
            site=cfg.get('site', 'default'),
            tier=cfg.get('tier', 'high'),
            group_prefix=cfg.get('group_prefix', 'threatfeedme'),
            verify_ssl=bool(cfg.get('verify_ssl', False)),
            max_entries=cfg.get('max_entries', DEFAULT_MAX_ENTRIES),
            max_per_group=cfg.get('max_per_group', DEFAULT_MAX_PER_GROUP),
            ip_policy_id=cfg.get('ip_policy_id', ''),
            cert_sha256=cfg.get('cert_sha256'),
            tier_list_counts=list_counts(cfg),
        )

    @classmethod
    def from_config(cls, config: Dict, db=None) -> Optional["UniFiPusher"]:
        """Build from the effective settings; None if disabled or hostless."""
        cfg = effective_block(db, config)
        if not cfg.get('enabled'):
            return None
        pusher = cls.from_block(cfg)
        if pusher is not None:
            from threatfeedme.ownership_guard import OwnershipGuard
            pusher.ownership_guard = OwnershipGuard.from_config(config, db=db)
        return pusher

    # ---------------- UniFi OS API plumbing ----------------

    def credentials_configured(self) -> bool:
        return bool(os.environ.get(ENV_USER)) and bool(os.environ.get(ENV_PASSWORD))

    def test_connection(self) -> Dict:
        """Login and READ the firewall groups — no writes. The dashboard's
        Test button, so the operator can verify host/credentials before
        enabling the push."""
        self.check_certificate(learn=True)      # the pin's first look, or its check
        if self.seen_cert and not self.pinned_cert:
            self._mount_cert_pin(self.seen_cert)
        self.login()
        groups = self._api('GET', '/rest/firewallgroup')
        ours = [g.get('name') for g in groups
                if (g.get('name') or '').startswith(f"{self.group_prefix}-")]
        return {"ok": True, "groups_total": len(groups), "our_groups": sorted(ours),
                "cert_sha256": self.seen_cert}

    def check_certificate(self, learn: bool = False) -> Optional[str]:
        """The gateway's current certificate fingerprint, after comparing it
        with the pin. Only when verify_ssl is off (with it on, the CA check
        already authenticates the gateway), and only when there is a pin to
        compare against or the caller wants to learn one (Test connection):
        an unpinned login has nothing to check, and probing anyway opened a
        real socket from unit tests with a fake session. A probe connection
        of its own: requests gives no handle on the peer certificate, and an
        on-path attacker who can intercept the login can intercept the probe."""
        if self.session.verify or not (self.pinned_cert or learn):
            return None
        self.seen_cert = cert_fingerprint(self.host, self.timeout)
        if self.pinned_cert and self.seen_cert != self.pinned_cert:
            raise RuntimeError(
                "the gateway's TLS certificate changed since it was pinned "
                f"(now {self.seen_cert[:16]}…); if you replaced it, use Trust "
                "the new certificate in the UniFi panel to re-test and pin it")
        return self.seen_cert

    def login(self) -> None:
        user = os.environ.get(ENV_USER)
        password = os.environ.get(ENV_PASSWORD)
        if not user or not password:
            raise RuntimeError(
                f"UniFi push enabled but {ENV_USER} / {ENV_PASSWORD} are not set "
                "(add them to the data volume's .env or the environment)")
        self.check_certificate()        # before the password leaves the box
        extra = {"allow_redirects": False} if isinstance(self.session, _REAL_SESSION_CLS) else {}
        try:
            r = self.session.post(f"{self.host}/api/auth/login",
                                  json={"username": user, "password": password},
                                  timeout=self.timeout, **extra)
        except requests.exceptions.SSLError as e:
            if "fingerprints did not match" in str(e).lower():
                raise RuntimeError(
                    "the gateway's TLS certificate changed since it was pinned; "
                    "if you replaced it, use Trust the new certificate in the "
                    "UniFi panel to re-test and pin it"
                ) from e
            raise
        if getattr(r, "is_redirect", False) or 300 <= getattr(r, "status_code", 200) < 400:
            raise RuntimeError("UniFi login: gateway answered a redirect; refusing to follow")
        r.raise_for_status()
        # UniFi OS hands the CSRF token back as a response header; mutating
        # Network-app calls must echo it.
        self._csrf = r.headers.get('x-csrf-token') or r.headers.get('X-CSRF-Token')

    def _request(self, method: str, url: str, **kwargs):
        headers = {'X-CSRF-Token': self._csrf} if self._csrf else {}
        if isinstance(self.session, _REAL_SESSION_CLS):
            kwargs.setdefault("allow_redirects", False)
        try:
            r = self.session.request(method, url, headers=headers,
                                     timeout=self.timeout, **kwargs)
        except requests.exceptions.SSLError as e:
            if "fingerprints did not match" in str(e).lower():
                raise RuntimeError(
                    "the gateway's TLS certificate changed since it was pinned; "
                    "if you replaced it, use Trust the new certificate in the "
                    "UniFi panel to re-test and pin it"
                ) from e
            raise
        if getattr(r, "is_redirect", False) or 300 <= getattr(r, "status_code", 200) < 400:
            raise RuntimeError(f"UniFi {method}: gateway answered a redirect; refusing to follow")
        # The token rotates on some responses; always keep the freshest.
        rotated = r.headers.get('x-csrf-token')
        if rotated:
            self._csrf = rotated
        r.raise_for_status()
        return r

    def _api(self, method: str, path: str, **kwargs) -> List[Dict]:
        """Legacy Network API (/api/s/{site}/...): {'meta':…, 'data':[...]}."""
        r = self._request(method, f"{self.host}/proxy/network/api/s/{self.site}{path}", **kwargs)
        try:
            return (r.json() or {}).get('data', [])
        except ValueError:
            return []

    def _api_v2(self, method: str, path: str, **kwargs):
        """Native Network API v2 (/v2/api/site/{site}/...): the response is
        the object or list itself, no meta/data envelope (same mapping
        aiounifi's ApiRequestV2 does — the surface the controller's own UI
        and the documented Network API expose for zone-based policies)."""
        r = self._request(method, f"{self.host}/proxy/network/v2/api/site/{self.site}{path}", **kwargs)
        try:
            return r.json()
        except ValueError:
            return None

    def list_firewall_policies(self) -> List[Dict]:
        """Zone-based firewall policies, read-only. This is the ONLY way to
        see what the gateway actually consults: a policy targets
        destination.ip_group_id (IP arm) or destination.web_group_id (WEB
        arm), and neither is discoverable from the firewallgroup listing
        alone (issue #21)."""
        data = self._api_v2('GET', '/firewall-policies')
        if isinstance(data, list):
            return data
        if isinstance(data, dict):      # defensive: some builds keep the envelope
            inner = data.get('data')
            return inner if isinstance(inner, list) else []
        return []

    def verify_policy_reference(self, policy_id: str,
                                written: Optional[Mapping[str, object]] = None,
                                arm: str = "ip", filled=None) -> Dict:
        """Read a policy back and assert its destination references one of
        the groups just written (issue #21 acceptance: the policy's
        referenced object id must equal a written object id — a successful
        sync response is NOT evidence the control is live).

        `arm` is 'ip' (check destination.ip_group_id) or 'domain' (check
        destination.web_group_id). Never raises: an unreachable policy or a
        foreign reference comes back as ok=False with a human-readable
        error, so the caller can fail the push status without losing the
        sync summary."""
        field = POLICY_DEST_FIELDS.get(arm)
        typed = cast(Dict[str, Optional[str]], written or {})
        written_ids = {v for v in typed.values() if v}
        result = {"checked": True, "arm": arm, "policy_id": policy_id,
                  "field": field, "written_group_ids": sorted(written_ids),
                  "referenced_group_id": None, "policy_name": None,
                  "policy_enabled": None, "ok": False, "error": None, "warning": None}
        if not field:
            result["error"] = f"unknown policy-check arm {arm!r}"
            return result
        if not written_ids:
            result["error"] = ("policy check requested but this push wrote no group ids; "
                               "cannot assert the policy points at our object")
            return result
        try:
            policies = self.list_firewall_policies()
        except Exception as e:
            result["error"] = (f"policy check failed: could not read the gateway's firewall "
                               f"policies to verify {policy_id} ({e})")
            return result
        policy = next((p for p in policies if p.get('_id') == policy_id), None)
        if policy is None:
            result["error"] = (f"firewall policy {policy_id} not found on the gateway; the "
                               "pushed groups are not wired to anything — set the correct "
                               "policy id or check the policy was not deleted")
            return result
        result["policy_name"] = policy.get('name')
        result["policy_enabled"] = policy.get('enabled')
        if not policy.get('enabled'):
            # A correct reference in a DISABLED policy still enforces nothing:
            # loud, but not a push error — the operator may keep the control
            # parked on purpose.
            result["warning"] = (f"policy '{policy.get('name')}' ({policy_id}) is disabled; "
                                 "the pushed groups enforce nothing until it is enabled")
        destination = policy.get('destination') or {}
        referenced = destination.get(field)
        result["referenced_group_id"] = referenced
        ours = ", ".join(sorted(written_ids))
        if not referenced:
            result["error"] = (
                f"policy '{policy.get('name')}' ({policy_id}) does not set destination.{field}; "
                f"it cannot enforce the groups we pushed ({ours}). Reference one of them in the "
                "gateway UI")
            return result
        if referenced not in written_ids:
            result["error"] = (
                f"policy '{policy.get('name')}' ({policy_id}) references {field}={referenced}, "
                f"an object this pusher does not own (we write {ours}). The push is cosmetic: "
                "repoint the policy at one of our groups in the gateway UI")
            return result
        # A policy references ONE group, and Medium/Low shard into 4/10. Every
        # group that received entries needs an enabled policy of its own (the
        # named one counts even if disabled: that case is the warning above),
        # or the overflow groups are written and enforce nothing.
        enforced = {(p.get('destination') or {}).get(field) for p in policies
                    if p.get('enabled') or p.get('_id') == policy_id}
        unenforced = [n for n in (filled or []) if typed.get(n) not in enforced]
        if unenforced:
            result["unenforced_groups"] = unenforced
            result["error"] = (
                f"{len(unenforced)} of {len(filled)} filled groups have no enabled policy "
                f"referencing them ({', '.join(unenforced)}): their entries are pushed but "
                "nothing enforces them. Add a Block policy per group in the gateway UI, or "
                "choose a tier that fits one group")
            return result
        result["ok"] = True
        return result


    # ---------------- Collection & sync ----------------

    def _select(self, db, kind: str, tier_value: str,
                list_count: Optional[int]) -> Selection:
        """Whitelist- and v4-filter one tier's values and cap them in the
        deterministic total order that iter_indicators_by_tiers now streams.

        A single pass yields both what the pusher writes and, in the same
        order, what it withholds — so the coverage the operator inspects is
        the coverage the gateway enforces, never two views that can disagree
        (issue #20). The cap is whichever binding limit is smaller: the
        absolute ``max_entries`` and, when a fixed list count is given, the
        ceiling the operator actually built policies for (list_count x
        max_per_group). More than that would mint an extra list no policy
        references, so we truncate strongest-kept, per sync's fixed-count
        contract.
        """
        if tier_value not in _VALID_TIERS:
            return Selection(values=[], withheld=[], cap=0, total=0)
        tier_enum = ConfidenceTier(tier_value)
        wl_map = db.get_whitelist_map()
        wl_map.ownership_guard = None  # pusher runs its own guard below to count/report refusals
        cap = self.max_entries
        if list_count:
            cap = min(cap, list_count * self.max_per_group)
        kept: List[str] = []
        withheld: List[str] = []
        refused: List[str] = []
        refused_count = 0
        ownership_refused: List[str] = []
        ownership_refused_count = 0
        ownership_refused_by_vendor: Dict[str, int] = {}
        total = 0
        skipped_v6 = 0
        score_cutoff: Optional[float] = None
        kept_floor: Optional[float] = None
        nb = getattr(wl_map, "never_block", None)
        guard = self.ownership_guard
        if guard is None and kind == 'ip':
            from threatfeedme.ownership_guard import OwnershipGuard
            guard = OwnershipGuard.from_config({}, db=db)
        if guard is not None and kind == 'ip':
            guard.check_ready()

        def eligible():
            nonlocal refused_count, ownership_refused_count, skipped_v6
            for ind in db.iter_indicators_by_tiers(CUMULATIVE_TIERS[tier_enum], kind=kind):
                # Never-block first: a named operator veto (issue #19), counted
                # apart from whitelist drops and from truncation. is_included also
                # rejects it, but checking here is what lets the push report how
                # many were refused and keep the values auditable.
                if nb and nb.matches(firewall_value(ind)):
                    refused_count += 1
                    if len(refused) < _WITHHELD_REPORT_CAP:
                        refused.append(firewall_value(ind))
                    continue
                if not is_included(ind, wl_map, tier=tier_enum):
                    continue
                # Same path for both kinds: firewall_value handles any metadata-
                # based transform (CIDR for IPs today), so each arm pushes the
                # value a firewall must block, not the raw stored row.
                value = firewall_value(ind)
                if kind == 'ip' and ':' in value:      # UniFi address-groups are IPv4-only
                    skipped_v6 += 1
                    continue
                # Must-not-block IP ownership guard (issue #18): refuse shared
                # vendor frontends (DNS, Cloudflare, M365, Google frontends,
                # CloudFront, GitHub frontends, operator extra_ranges) and
                # report how many were withheld and why.
                if guard is not None and kind == 'ip':
                    vendor = guard.match(value)
                    if vendor is not None:
                        ownership_refused_count += 1
                        ownership_refused_by_vendor[vendor] = (
                            ownership_refused_by_vendor.get(vendor, 0) + 1
                        )
                        if len(ownership_refused) < _WITHHELD_REPORT_CAP:
                            ownership_refused.append(value)
                        continue
                yield value, ind.confidence_score

        for value, score in eligible():
            total += 1
            if len(kept) < cap:
                kept.append(value)
                kept_floor = score
            elif len(withheld) < _WITHHELD_REPORT_CAP:
                withheld.append(value)
                if score_cutoff is None:            # first miss = strongest score that missed
                    score_cutoff = score
            # Past the retained report we still counted the entry in total.
        if skipped_v6:
            logger.info("[unifi] skipped %d IPv6 indicators (address-group is v4-only)",
                        skipped_v6)
        if refused_count:
            logger.info("[unifi] refused %d never-block value(s) in the %s tier",
                        refused_count, tier_value)
        if ownership_refused_count:
            breakdown = ", ".join(
                f"{k}={v}" for k, v in sorted(ownership_refused_by_vendor.items())
            )
            logger.info(
                "[unifi] withheld %d address(es) in must-not-block ownership ranges (%s)",
                ownership_refused_count, breakdown,
            )
        if total > cap:
            # ASCII only: Windows consoles default to cp1252.
            logger.warning(
                "[unifi] %s tier has %d entries; enforcing the strongest %d "
                "(cap %d) and withholding %d - consider a higher tier, or raise "
                "the number of lists in the UniFi panel (one policy per list)",
                tier_value, total, cap, cap, total - cap)
        return Selection(values=kept, withheld=withheld, cap=cap, total=total,
                         score_cutoff=score_cutoff, kept_floor=kept_floor,
                         refused=refused, refused_count=refused_count,
                         ownership_refused=ownership_refused,
                         ownership_refused_count=ownership_refused_count,
                         ownership_refused_by_vendor=ownership_refused_by_vendor)

    def select(self, db, kind: str, tier_value: str) -> Selection:
        """A tier's selection with the fixed list-count cap applied — exactly
        what the push writes, and what the coverage API reports. An unknown
        tier selects nothing. Only kind 'ip' is ever pushed."""
        return self._select(db, kind, tier_value, self.list_counts.get(tier_value))

    def collect(self, db) -> List[str]:
        """The tier's IPv4/CIDR values, whitelist-applied, in deterministic
        score order (so a truncation keeps the strongest indicators). This is
        the absolute max_entries ceiling only; the push path uses select(),
        which also applies the fixed-list-count cap."""
        return self._select(db, 'ip', self.tier, None).values

    def sync(self, values: List[str], label: str = None,
             group_type: str = "address-group", list_count: int = None) -> Dict:
        """Reconcile the chunk groups named {prefix}-{label}-1..N (of one
        group_type) with `values`. Creates missing groups, updates changed
        ones, leaves identical ones alone, and EMPTIES stale groups (a group
        referenced by a rule/policy can't be deleted; an empty group matches
        nothing).

        Groups are labelled {prefix}-{tier} (address-group). Stale detection
        is scoped to the caller's OWN group_type, so the IP pass never touches
        a domain-group (those are withdraw's business) while still covering
        both shrinkage and tier switches.

        `list_count` fixes the number of lists (padding with empty ones):
        UniFi policies reference exactly one list each, so the count must
        never grow past what the operator built policies for. Values beyond
        list_count x max_per_group are dropped strongest-kept, loudly."""
        label = label or self.tier
        if list_count:
            cap = list_count * self.max_per_group
            if len(values) > cap:
                logger.warning(
                    "[unifi] %s exceeds its %d fixed list(s) x %d cap (%d entries); "
                    "pushing the strongest %d",
                    label, list_count, self.max_per_group, len(values), cap)
                values = values[:cap]
        chunks = [values[i:i + self.max_per_group]
                  for i in range(0, len(values), self.max_per_group)] or [[]]
        if list_count and len(chunks) < list_count:
            chunks += [[] for _ in range(list_count - len(chunks))]
        groups = {g.get('name'): g for g in self._api('GET', '/rest/firewallgroup')}
        self._last_groups = groups

        created = updated = unchanged = emptied = 0
        current = {f"{self.group_prefix}-{label}-{i}" for i in range(1, len(chunks) + 1)}
        # name -> gateway object id for every group THIS push owns (issue #21:
        # the policy read-back asserts against these ids, not group names).
        written: Dict[str, Optional[str]] = {}
        missing_ids: List[str] = []
        for idx, chunk in enumerate(chunks, 1):
            name = f"{self.group_prefix}-{label}-{idx}"
            existing = groups.get(name)
            if existing is None:
                resp = self._api('POST', '/rest/firewallgroup', json={
                    "name": name,
                    "group_type": group_type,
                    "group_members": chunk,
                })
                created += 1
                gid = None
                if resp and isinstance(resp, list) and isinstance(resp[0], dict):
                    gid = resp[0].get('_id')
                written[name] = gid
                if gid is None:
                    missing_ids.append(name)
            elif list(existing.get('group_members') or []) != chunk:
                body = dict(existing)
                body['group_members'] = chunk
                self._api('PUT', f"/rest/firewallgroup/{existing['_id']}", json=body)
                updated += 1
                written[name] = existing.get('_id')
            else:
                unchanged += 1
                written[name] = existing.get('_id')
        if missing_ids:
            # A POST that did not echo its created object: one cheap re-list
            # so the policy read-back still has real ids to assert against.
            for name, g in {g.get('name'): g
                            for g in self._api('GET', '/rest/firewallgroup')}.items():
                if name in missing_ids:
                    written[name] = g.get('_id')

        marker = f"{self.group_prefix}-"
        for name, g in groups.items():
            if g.get('group_type') != group_type:
                continue  # the other arm's groups are not ours to touch
            if not (name or "").startswith(marker) or name in current:
                continue
            if (g.get('group_members') or []) != _cleared(group_type):
                body = dict(g)
                body['group_members'] = _cleared(group_type)
                self._api('PUT', f"/rest/firewallgroup/{g['_id']}", json=body)
                emptied += 1

        return {"entries": len(values), "groups": len(chunks), "created": created,
                "updated": updated, "unchanged": unchanged, "emptied": emptied,
                "written": written,
                # groups that received entries: each must be enforced by some
                # policy (verify_policy_reference), padding groups need not be
                "filled": [f"{self.group_prefix}-{label}-{i}"
                           for i, chunk in enumerate(chunks, 1) if chunk]}


    def withdraw(self, group_type: str, label: str) -> int:
        """Neutralise every group named {prefix}-{label}* of `group_type` and
        return how many still held real entries. Used for the retired domain
        arm: its lists are still on gateways that ran it, still referenced by
        the operator's Block policy, and a list nobody maintains keeps being
        enforced. Neutralised, not deleted (a group a policy references
        cannot be deleted): an address-group is emptied, a domain-group is
        set to the one reserved name, because the gateway refuses an empty
        domain list. A group already in that state is left alone, so a push
        with nothing to clear makes no extra gateway call (it reuses the
        listing the IP sync just read)."""
        groups = self._last_groups
        if groups is None:
            groups = {g.get('name'): g for g in self._api('GET', '/rest/firewallgroup')}
        marker = f"{self.group_prefix}-{label}"
        target = _cleared(group_type)
        cleared = 0
        for name, g in groups.items():
            if g.get('group_type') != group_type or not (name or "").startswith(marker):
                continue
            if list(g.get('group_members') or []) != target:
                body = dict(g)
                body['group_members'] = target
                self._api('PUT', f"/rest/firewallgroup/{g['_id']}", json=body)
                cleared += 1
        return cleared


def _cleared(group_type: str) -> List[str]:
    """The members a group is set to when it must match nothing."""
    return [DOMAIN_PLACEHOLDER] if group_type == DOMAIN_GROUP_TYPE else []


def cert_fingerprint(host_url: str, timeout: float = 20) -> str:
    """SHA-256 (hex) of the DER leaf certificate the gateway presents.
    No verification: the point is to learn what it presents."""
    parts = urlsplit(host_url if "://" in host_url else f"https://{host_url}")
    hostname, port = parts.hostname, parts.port or 443
    if not hostname:
        raise RuntimeError("UniFi host is not set")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((hostname, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=hostname) as tls:
            der = tls.getpeercert(binary_form=True)
    if not der:
        raise RuntimeError("the gateway presented no certificate")
    return hashlib.sha256(der).hexdigest()


def effective_block(db, config: Dict) -> Dict:
    """The integration's effective settings: dashboard-saved values (a JSON
    settings row) override the config.yaml seed block field-by-field — the
    same precedence model as the refresh interval, so the product promise
    ("manage it from the dashboard, no config editing") holds here too."""
    block = dict(((config or {}).get('integrations', {}) or {}).get('unifi', {}) or {})
    if db is not None:
        try:
            raw = db.get_setting(SETTINGS_KEY)
            if raw:
                stored = json.loads(raw)
                if isinstance(stored, dict):
                    block.update(stored)
        except Exception:
            pass  # unreadable runtime settings degrade to the config seed
    return block


def record_push_outcome(db, summary: Optional[Dict] = None, error: str = None) -> None:
    """Persist the last push outcome for the dashboard's status line."""
    try:
        db.set_setting(LAST_PUSH_KEY, json.dumps({
            "at": datetime.now(timezone.utc).isoformat(),
            "summary": summary,
            "error": error,
        }))
    except Exception:
        pass  # status bookkeeping must never break a push/refresh


def push_ready(db, config: Dict) -> bool:
    """Cheap pre-flight: integration enabled, host set, and BOTH credential
    variables non-empty. High-frequency callers (the whitelist-triggered
    background export worker) gate on this so unconfigured deployments —
    the overwhelming majority — skip the push without a login attempt or a
    line of error noise."""
    block = effective_block(db, config)
    return (bool(block.get('enabled')) and bool(block.get('host'))
            and bool(os.environ.get(ENV_USER))
            and bool(os.environ.get(ENV_PASSWORD)))


def push_to_unifi(db, config: Dict) -> Optional[Dict]:
    """Push the configured tier into UniFi firewall groups. Returns the sync
    summary, or None when the integration is disabled. Raises on failure —
    the refresh pipeline wraps this so a push error never breaks a refresh.
    Outcomes (success AND failure) are recorded for the dashboard.

    Serialized (jobs.write_lock): the refresh, the whitelist export worker,
    the API and the CLI all push, and two concurrent syncs could interleave
    their group edits on the gateway."""
    from threatfeedme import jobs
    with jobs.write_lock:
        return _push_to_unifi(db, config)


def _add_coverage(summary: Dict, sel: "Selection") -> None:
    """Merge the truncation report into a sync summary so the panel and the
    coverage API can say what a full tier *would* have enforced (issue #20):
    how many were withheld, the cap that bound it, and the score boundary that
    split enforced from withheld. These are cheap scalars, safe to persist in
    the last-push record; the withheld values themselves come from the
    on-demand endpoint."""
    summary["withheld"] = max(0, sel.total - len(sel.values))
    summary["cap"] = sel.cap
    summary["tier_total"] = sel.total
    summary["withheld_score_cutoff"] = sel.score_cutoff
    summary["kept_score_floor"] = sel.kept_floor
    # The operator's never-block list refused these before the cap applied —
    # a named exclusion, counted apart from truncation (issue #19).
    if sel.refused_count:
        summary["never_block_refused"] = sel.refused_count
    # Must-not-block IP ownership guard (issue #18): report total and per-vendor
    # breakdown so withheld shared-infrastructure addresses are always visible.
    if sel.ownership_refused_count:
        summary["ownership_refused"] = sel.ownership_refused_count
        summary["ownership_refused_by_vendor"] = dict(sel.ownership_refused_by_vendor)


def _stored_error_text(e: Exception) -> str:
    """Categorize requests exceptions before persisting to unifi_last_push so
    internal host/port/socket details don't reach the dashboard (matches
    routers/integrations._failure_reason)."""
    if isinstance(e, requests.exceptions.SSLError):
        return "TLS handshake failed (certificate not trusted, or the gateway's certificate changed)"
    if isinstance(e, (requests.exceptions.ConnectionError, requests.exceptions.Timeout)):
        return "could not reach the gateway"
    if isinstance(e, requests.exceptions.HTTPError):
        code = getattr(getattr(e, "response", None), "status_code", None)
        return "login refused" if code in (401, 403) else "unexpected response from the gateway"
    if isinstance(e, RuntimeError):
        return str(e)
    return "push failed"


def _push_to_unifi(db, config: Dict) -> Optional[Dict]:
    pusher = UniFiPusher.from_config(config, db=db)
    if pusher is None:
        return None
    try:
        try:
            pusher.login()
            sel = pusher.select(db, 'ip', pusher.tier)
            summary = pusher.sync(sel.values, list_count=pusher.list_counts[pusher.tier])
        except Exception as e:
            record_push_outcome(db, error=_stored_error_text(e))
            raise
        _add_coverage(summary, sel)
        # Policy read-back (issue #21): a 200 from the group API is NOT evidence
        # the control is live. When the operator names the IP policy, its
        # destination must reference a group this push wrote, or the push status
        # fails explicitly — a cosmetic sync must never report success.
        if pusher.ip_policy_id:
            v = pusher.verify_policy_reference(pusher.ip_policy_id,
                                               summary.get("written") or {}, "ip",
                                               filled=summary.get("filled"))
            summary["policy_check"] = v
            if not v["ok"]:
                detail = f"UniFi IP policy check failed: {v['error']}"
                logger.error("[unifi] %s", detail)
                record_push_outcome(db, summary=summary, error=detail)
                raise RuntimeError(detail)
        logger.info(
            "[unifi] pushed %d entries into %d group(s) [%s-%s-*]: "
            "%d created, %d updated, %d unchanged, %d emptied (withheld %d)",
            summary["entries"], summary["groups"], pusher.group_prefix, pusher.tier,
            summary["created"], summary["updated"], summary["unchanged"],
            summary["emptied"], summary["withheld"])
        # The retired domain arm's lists (2.1 to 2.7.4) are still on gateways that
        # ran it. Neutralise them on every push; isolated, so a failure here never
        # hides the IP push that just succeeded. The summary carries a fixed
        # sentence, never the exception text: that names the gateway's address
        # and reaches the dashboard.
        try:
            cleared = pusher.withdraw(DOMAIN_GROUP_TYPE, "dom-")
            if cleared:
                summary["domains_withdrawn"] = cleared
                logger.warning(
                    "[unifi] the domain push is retired: replaced %d domain list(s) "
                    "left on the gateway with a placeholder that matches nothing",
                    cleared)
        except Exception as e:
            summary["domain_error"] = "could not clear the retired domain lists on the gateway"
            logger.error("[unifi] could not clear the retired domain lists: %s", e)
        record_push_outcome(db, summary=summary)
        return summary
    finally:
        if hasattr(pusher.session, "close"):
            pusher.session.close()
