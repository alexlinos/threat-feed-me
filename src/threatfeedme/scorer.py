"""
Confidence Scoring Engine - Calculate and assign confidence tiers
"""
import logging
import math
import ipaddress
import json
import os
import socket
from datetime import datetime, timezone
from functools import lru_cache
from typing import List, Dict, Optional

from threatfeedme.models import ThreatIndicator, ConfidenceTier, FeedType, effective_sources
from threatfeedme.database import Database, CURRENT_ATTRIBUTION_SQL

logger = logging.getLogger(__name__)


def predictor_live(config: Dict) -> bool:
    """The recurrence factor is live only when enabled AND a trained model
    file exists. The model is produced offline (train_predictor, tools
    container); until one exists every predictive_score is absent, so a
    non-zero weight would only renormalize the real factors down."""
    pcfg = (config or {}).get('predictor', {}) or {}
    if not pcfg.get('enabled', False):
        return False
    return os.path.exists(pcfg.get('model_path', 'data/predictor_model.txt'))


DEFAULT_VOTE_GRACE_DAYS = 3.0
_MAX_VOTE_GRACE_DAYS = 30.0


def current_votes_enabled(config: Dict) -> bool:
    """Whether votes follow current listings (plus grace) rather than all
    attribution history. One definition: the scorer, the rescore gate and
    the grace prune must agree on the default or the gate goes blind."""
    scoring = (config or {}).get('scoring') or {}
    return bool(scoring.get('votes_require_current_listing', True))


def vote_grace_days(config: Dict) -> float:
    """Days a feed's vote survives after it drops an indicator. Invalid or
    negative values fall back to the default rather than silently becoming a
    hard cut; capped because retention (14d) bounds the corpus anyway."""
    raw = ((config or {}).get('scoring') or {}).get('vote_grace_days', DEFAULT_VOTE_GRACE_DAYS)
    try:
        v = float(raw)
    except (TypeError, ValueError):
        return DEFAULT_VOTE_GRACE_DAYS
    if not math.isfinite(v) or v < 0:
        return DEFAULT_VOTE_GRACE_DAYS
    return min(v, _MAX_VOTE_GRACE_DAYS)


def _differs(update, previous, eps: float = 0.005, votes_eps: float = 1e-6) -> bool:
    """Whether a rescore result (score, tier, votes, ip) changes what is
    stored (score, tier, votes). Never-scored rows (votes None) always count.

    eps is set by what a score is USED for, not float precision: recency
    decays continuously (72h half-life, ~0.0005 per 15 min on fresh rows), so
    at 1e-6 ~72.7% of an 817k-row corpus was rewritten on every rescore.
    Measured on prod's 817k corpus, eps=0.005 cuts 15-min rewrites by ~95%
    (72.7% -> 3.6% mean) while keeping ?limit=N ordering within 0.00% on
    domains (N <= 10k) and <=0.39% on IPs. Tier or effective_votes changes
    (votes_eps=1e-6) always write, and drift cannot accumulate because each
    rescore compares against the stored value."""
    score, tier, votes, _ip = update
    old_score, old_tier, old_votes = previous
    if tier != old_tier or old_votes is None or old_score is None:
        return True
    return abs(score - old_score) > eps or abs(votes - old_votes) > votes_eps


# False-positive penalty tuning. A feed's reputation weight is multiplied by
# max(FP_MIN_FACTOR, 1 - FP_PENALTY_K * fp_rate), where fp_rate is the fraction
# of the feed's reported IPs that users flagged as false positives. At K=10, a
# 5% FP rate halves the feed's reputation and an 8%+ rate floors it.
FP_PENALTY_K = 10.0
FP_MIN_FACTOR = 0.2
# A feed at or below this penalty factor is surfaced as "degraded" in the UI.
FP_DEGRADED_FACTOR = 0.6

# Shared-hosting platforms. A domain under one of these resolves to IP
# space shared with everyone else's content on that platform, so blocking
# it at the gateway blackholes the platform, not the attacker. Curated
# feeds name these because malware hosts payloads there: URLhaus reports
# the payload HOST, not the attacker. Provenance force-HIGH must not
# apply to them. Override with scoring.high_confidence.shared_platform_domains.
DEFAULT_SHARED_PLATFORMS = (
    "github.com", "githubusercontent.com", "github.io", "githubassets.com",
    "gitlab.com", "bitbucket.org",
    "vercel.app", "vercel-storage.com", "netlify.app", "netlify.com",
    "pages.dev", "workers.dev", "trycloudflare.com", "cloudflarestorage.com",
    "r2.dev",
    "b-cdn.net", "jsdelivr.net", "discordapp.com", "discordapp.net",
    "dropbox.com", "dropboxusercontent.com", "mediafire.com", "pastebin.com",
    "surge.sh", "filestackcontent.com", "weebly.com", "w3spaces.com",
    "godaddysites.com", "sourceforge.net", "0x0.st", "transfer.sh",
    # Cloud object stores and consumer cloud drives. Prod HIGH held 22
    # pub-<hash>.r2.dev buckets, one per attacker bucket but all on
    # Cloudflare's shared edge; the same reasoning as github.com applies.
    "googleapis.com", "drive.google.com", "onedrive.live.com", "sharepoint.com",
    "box.com", "mega.nz", "wetransfer.com", "we.tl",
    # Paste / paste-bin / messaging CDNs used as free payload lockers.
    "paste.ee", "hastebin.com", "gitbook.io", "t.me", "telegram.me",
)


@lru_cache(maxsize=8)
def _platform_set(platforms) -> frozenset:
    """A platform list cleaned up for lookup, once per distinct list."""
    cleaned = (str(p).strip().lower().lstrip('.') for p in platforms)
    return frozenset(p for p in cleaned if p)


def shared_platform_for(value, platforms=DEFAULT_SHARED_PLATFORMS):
    """Return the shared-platform entry `value` sits on, else None.

    Matches the platform itself or a real subdomain of it, and never a
    lookalike suffix: evil-github.com and github.com.evil.tld are somebody
    else's domains. The tier guard and the ingestor both call this, so the
    tag written at ingest can never disagree with the tier decided later.
    """
    if not value:
        return None
    v = str(value).strip().lower().rstrip('.')
    if not v:
        return None
    if not isinstance(platforms, (tuple, frozenset)):
        platforms = frozenset(platforms or ())
    known = _platform_set(platforms)
    # Drop one leading label at a time: a rescore asks this of every domain,
    # and trying every platform in turn was its slowest single step.
    while v:
        if v in known:
            return v
        v = v.partition('.')[2]
    return None


def resolve_shared_platforms(config):
    """The effective shared-platform list, read the one way.

    A missing key means the curated DEFAULT_SHARED_PLATFORMS; an explicit
    empty list disables the guard. The scorer and the ingestor both call
    this rather than each parsing the key themselves, which is how the two
    views could otherwise drift apart.
    """
    hc = ((config or {}).get('scoring') or {}).get('high_confidence') or {}
    raw = hc.get('shared_platform_domains')
    if raw is None:
        return DEFAULT_SHARED_PLATFORMS
    return tuple(str(p).strip().lower().lstrip('.') for p in raw if str(p).strip())


def fp_penalty_factor(fp_count: int, reported_count: int,
                      k: float = FP_PENALTY_K, floor: float = FP_MIN_FACTOR) -> float:
    """Reputation multiplier for a feed given its false-positive rate."""
    if not reported_count or fp_count <= 0:
        return 1.0
    rate = fp_count / reported_count
    return max(floor, 1.0 - k * rate)


# Every source starts at the same reputation. Reputation is earned, not
# assumed: the false-positive penalty below lowers a feed's weight from user
# feedback, and an operator can pin a per-feed weight in config/the dashboard
# if they have a measured reason to.
DEFAULT_SOURCE_WEIGHT = 1.0

# Votes needed for each tier (strictly more than). Every IP listed by the same
# set of feeds has the same vote total, so totals come in clusters of up to
# ~10,000 IPs and a line next to one flips the whole cluster when an overlap
# moves a few points. These sit in gaps that were empty or nearly so on a
# default roster (2026-12-28), on variants of it and on two older installs
# (2026-11-16 and 2026-12-28): the clusters nearby are at 1.20-1.27, 1.42-1.56,
# 2.00-2.01 and 2.21-2.53. Recheck the gaps before moving either line.
DEFAULT_MEDIUM_THRESHOLD = 1.33
DEFAULT_HIGH_THRESHOLD = 2.1


def _threshold_float(raw, default):
    """Parse a configured threshold/floor defensively: None, invalid strings,
    and non-finite values (nan/inf) fall back to `default`."""
    if raw is None:
        return default
    try:
        v = float(raw)
    except (TypeError, ValueError):
        return default
    return v if math.isfinite(v) else default


# Feeds that republish other feeds' entries: each pair is one witness. Kept
# here as well as in config.yaml so an install with an older mounted config
# gets it too; `republishes: {}` turns it off. A test keeps the two identical.
DEFAULT_REPUBLISHES = {
    'emerging_threats_block': ['spamhaus_drop', 'dshield_block'],
    'emerging_threats_compromised': ['bruteforceblocker'],
    'phishing_army': ['openphish_community', 'phishunt', 'phishtank_online_valid', 'cert_pl'],
    'hagezi_threat_intel': ['hagezi_fake'],
    'urlhaus_keyed': ['urlhaus_keyed_small', 'urlhaus_hostfile'],
    'honeydb_bad_hosts': ['honeydb_mydata'],
}


def republish_map(config: Dict) -> Dict[str, List[str]]:
    """{republisher: [upstream, ...]} from scoring.tiering.republishes.

    Declared per republisher, not as a flat group: Emerging Threats bundles
    both Spamhaus DROP and DShield, which are independent of each other."""
    declared = ((config.get('scoring') or {}).get('tiering') or {}).get('republishes')
    if declared is None:
        declared = DEFAULT_REPUBLISHES
    out: Dict[str, List[str]] = {}
    if isinstance(declared, dict):
        for feed, upstreams in declared.items():
            if isinstance(upstreams, str):
                upstreams = [upstreams]
            ups = [up for up in upstreams or [] if up != feed]
            if ups:
                out[feed] = ups
    return out


def _is_configured_feed(feed, config_urls: Dict) -> bool:
    """A stored feed that is still the one config.yaml names: same URL, and
    not an upload. Authority is only ever granted to these."""
    return not feed.local_file and config_urls.get(feed.name) == feed.url


def tier_rules(config: Dict, feeds) -> Dict[str, Dict[str, Dict]]:
    """What puts an entry on each served list, in words, for the dashboard:
    {tier: {kind: {"rule", "detail"}}}. Empty with tiering.method legacy,
    where votes decide nothing. `feeds` are the stored feed rows."""
    scorer = ConfidenceScorer(None, config)      # thresholds only, reads no data
    if scorer.tier_method == 'legacy':
        return {}
    urls = {f.get('name'): f.get('url') for f in config.get('feeds') or []
            if isinstance(f, dict)}
    live = {f.name for f in feeds if f.enabled and _is_configured_feed(f, urls)}
    curators = sorted(scorer.authoritative_sources & live)
    own = sorted(scorer.authoritative_ip_sources & live)
    out: Dict[str, Dict[str, Dict]] = {'high': {}, 'medium': {}, 'all': {}}
    for kind in ('ip', 'domain'):
        med, high = scorer.thresholds_for(kind)
        out['high'][kind] = {'rule': f"More than {high:g} votes", 'detail': ''}
        out['medium'][kind] = {'rule': f"More than {med:g} votes", 'detail': ''}
        out['all'][kind] = {'rule': "Any one feed", 'detail': ''}
    witnesses = scorer.min_domain_witnesses
    if witnesses <= scorer.thresholds_for('domain')[1]:
        out['high']['domain']['rule'] = f"{witnesses:g} votes or more"
    if curators:
        out['high']['domain']['rule'] += ", or one trusted curator"
        out['high']['domain']['detail'] = "Trusted curators: " + ", ".join(curators)
    if own:
        out['medium']['ip']['rule'] += ", or one trusted feed"
        out['medium']['ip']['detail'] = "Trusted feeds: " + ", ".join(own)
    return out


class ConfidenceScorer:
    def __init__(self, db: Database, config: Dict):
        self.db = db
        self.config = config

        # Normalize the component weights so the final score always spans the
        # full 0.0-1.0 range even if the configured values do not sum to 1.0.
        scoring = config.get('scoring', {})
        raw_weights = {
            'source': scoring.get('source_weight', 0.45),
            'reputation': scoring.get('reputation_weight', 0.33),
            'recency': scoring.get('recency_weight', 0.22),
            # Recurrence-predictor factor (Task 8). Normalized WITH the other
            # components so it can never outweigh feed corroboration, and
            # forced to 0 unless the predictor is live: enabled AND a model
            # file exists. A stale predictive_score from a previously-enabled
            # run must not keep steering scores after the switch is thrown
            # off, and an install that has never trained a model must not pay
            # the renormalization (every score scaled down ~9%) for a factor
            # that contributes nothing — which is what the shipped
            # enabled:true did to every fresh install before v2.4.19. The value
            # is read from indicator metadata, never recomputed here: scoring
            # must not depend on lightgbm; it only checks the file is there.
            'predictor': (scoring.get('predictor_weight', 0.0)
                          if predictor_live(config) else 0.0),
        }
        total = sum(raw_weights.values()) or 1.0
        self.weights = {k: v / total for k, v in raw_weights.items()}

        # Tiering method. 'effective_votes' (default) discounts each source's
        # vote by its overlap with the other sources and compares the total
        # with fixed thresholds. 'legacy' restores the fixed
        # source-count/score gates.
        tiering = scoring.get('tiering') or {}
        self.tier_method = str(tiering.get('method', 'effective_votes'))
        # Fixed thresholds. Until 2.9 the lines were k-means breaks of the
        # vote distribution, so adding a feed moved them for every indicator:
        # on one day's data the same roster gave an IP High of 5,627 or 10,113
        # depending on the order the feeds were switched on. The older
        # medium_floor/high_floor keys still act as minimums, for a mounted
        # config that raised them.
        medium = _threshold_float(tiering.get('medium_threshold'), DEFAULT_MEDIUM_THRESHOLD)
        high = _threshold_float(tiering.get('high_threshold'), DEFAULT_HIGH_THRESHOLD)
        medium = max(medium, _threshold_float(tiering.get('medium_floor'), 0.0))
        high = max(high, _threshold_float(tiering.get('high_floor'), 0.0), medium)
        dht = _threshold_float(tiering.get('domain_high_threshold'), None)
        self.thresholds = {
            'ip': (medium, high),
            'domain': (medium, high if dht is None else max(dht, medium)),
        }
        self.republishes = republish_map(config)
        self.lineage = {frozenset((feed, up))
                        for feed, ups in self.republishes.items() for up in ups}
        self.min_domain_witnesses = float(
            (scoring.get('high_confidence') or {}).get('min_domain_sources', 3))
        # Overlap ratios and per-source sizes are loaded once per rescore
        # (and lazily for single-IP scoring); (a, b) keys are stored both ways.
        self._overlap = None
        self._source_sizes = {}
        self._votes_memo = {}
        # Votes come from what feeds list now plus a short grace after a drop
        # (database.CURRENT_ATTRIBUTION_SQL; the grace itself is enforced by
        # pipeline pruning source_left before every rescore). Overlap is
        # measured on the same listings, so two installs with the same feeds
        # score alike however long each has been running.
        self.current_votes = current_votes_enabled(config)

        # Reputation weights are driven by config/DB (via pipeline.scorer_config)
        # so adding a feed never requires editing this module; sources without
        # an explicit weight get the uniform default.
        self.source_weights = {}
        for feed in config.get('feeds', []):
            name = feed.get('name')
            weight = feed.get('weight')
            if name and weight is not None:
                self.source_weights[name] = weight

        # Feed type per source, used by the high-tier require_threat_intel
        # gate. Config seeds the map; the DB (authoritative for runtime-added
        # feeds) overrides it. The 'manual' pseudo-source and unknown sources
        # stay unmapped and never satisfy the gate.
        self.source_types = {}
        for feed in config.get('feeds', []):
            if feed.get('name') and feed.get('feed_type'):
                self.source_types[feed['name']] = str(feed['feed_type'])
        # Disabled feeds cast no vote. Disabling a feed only stops FETCHING
        # it; its attributions stay in indicator_sources, so before v2.4.19 a
        # disabled (often: disabled-because-noisy) feed kept corroborating its
        # IPs into Medium/High indefinitely. Its IPs now score as if it never
        # reported them — gone from the higher tiers at the next rescore — and
        # retention ages out whatever it alone listed.
        self.disabled_sources = set()
        # Domain authority (force-HIGH on one feed's word) is granted by
        # PROVENANCE, not by name. It used to key on the feed name alone, so a
        # custom upload named "urlhaus_hostfile", or the real one re-pointed at
        # another URL, inherited force-HIGH for every domain it listed (review
        # 2026-09-22). The operator's config is the trust anchor: a configured
        # authoritative feed counts only while its stored row still matches the
        # same-named feed in config.feeds — same URL, and not an upload.
        high_conf_cfg = (scoring.get('high_confidence') or {})
        auth_cfg = set(high_conf_cfg.get('authoritative_domain_feeds') or [])
        med_conf_cfg = (scoring.get('medium_confidence') or {})
        auth_ip_cfg = set(med_conf_cfg.get('authoritative_ip_feeds') or [])
        # pipeline.scorer_config passes the configured URLs explicitly (its
        # 'feeds' list is rebuilt from the DB, without URLs); direct callers
        # pass a config whose 'feeds' carry them.
        config_urls = config.get('config_feed_urls') or {
            f.get('name'): f.get('url')
            for f in config.get('feeds', []) or [] if isinstance(f, dict)}
        # No DB (unit tests): trust config; with a DB, fail closed until
        # provenance is verified against the stored feed rows below.
        self.authoritative_sources = set() if self.db is not None else set(auth_cfg)
        self.authoritative_ip_sources = set() if self.db is not None else set(auth_ip_cfg)
        # Shared-platform guard (see DEFAULT_SHARED_PLATFORMS). Config may
        # override the curated list; an explicit empty list disables it.
        shared = resolve_shared_platforms(config)
        self.shared_platforms = _platform_set(frozenset(shared or ()))
        if self.db is not None:
            try:
                verified = set()
                verified_ip = set()
                feeds = self.db.get_feed_sources()
                stored_by_name = {f.name: f for f in feeds}
                for feed in feeds:
                    self.source_types[feed.name] = feed.feed_type.value
                    if not feed.enabled:
                        self.disabled_sources.add(feed.name)
                    if feed.name in auth_cfg and _is_configured_feed(feed, config_urls):
                        verified.add(feed.name)
                    if feed.name in auth_ip_cfg and _is_configured_feed(feed, config_urls):
                        verified_ip.add(feed.name)
                for name in sorted(auth_cfg - verified):
                    logger.warning(
                        f"[score] {name} is listed as authoritative but its stored "
                        f"feed no longer matches the configured one (URL changed, "
                        f"an upload, or not configured); it gets no force-HIGH")
                for name in sorted(auth_ip_cfg - verified_ip):
                    if name in stored_by_name and stored_by_name[name].enabled:
                        logger.warning(
                            f"[score] {name} is listed in authoritative_ip_feeds but its stored "
                            f"feed no longer matches the configured one (URL changed, "
                            f"an upload, or not configured); it gets no fast-track MEDIUM")
                self.authoritative_sources = verified
                self.authoritative_ip_sources = verified_ip
            except Exception:
                logger.exception("[score] could not load the feed roster; "
                                 "feed types and enabled state unknown this rescore; "
                                 "authoritative force-HIGH disabled")

        # Apply the false-positive penalty: feeds users have flagged as noisy
        # get their reputation reduced, so their IPs score lower and fall out
        # of the higher-confidence firewall feeds. self.feed_penalty records the
        # factor per feed for display. Skipped when no DB (unit tests).
        self.feed_penalty = {}
        if self.db is not None:
            try:
                fp_counts = self.db.get_feed_fp_counts()
                report_counts = self.db.get_feed_report_counts()
                for name in set(self.source_weights) | set(fp_counts):
                    factor = fp_penalty_factor(fp_counts.get(name, 0),
                                               report_counts.get(name, 0))
                    self.feed_penalty[name] = factor
                    if factor < 1.0:
                        self.source_weights[name] = (
                            self.source_weights.get(name, DEFAULT_SOURCE_WEIGHT) * factor
                        )
            except Exception:
                # Never let feedback bookkeeping break scoring — but say so:
                # losing the penalties silently hands FP-degraded feeds their
                # full weight (and authority) back.
                logger.exception("[score] false-positive penalties unavailable; "
                                 "scoring WITHOUT feed reputation this rescore")
                self.feed_penalty = {}

    # ==================== PUBLIC API ====================

    def calculate_score(self, ip: str) -> tuple[float, ConfidenceTier]:
        """Calculate confidence score and tier for a single IP."""
        indicator = self.db.get_indicator(ip, current_sources=self.current_votes)
        if not indicator:
            return 0.0, ConfidenceTier.LOW

        netblocks = self._load_netblock_sources()
        score, votes, sources = self._evidence(
            indicator, netblocks, self.db.get_whitelist_map())
        if self.tier_method == 'legacy':
            tier = self._determine_tier(score, len(sources or []), sources)
        else:
            med_b, high_b = self.thresholds_for(indicator.kind)
            tier = self._tier_from_votes(votes, sources, med_b, high_b,
                                         kind=indicator.kind,
                                         value=indicator.ip)
        return score, tier

    def recalculate_all_scores(self) -> int:
        """Recalculate scores for all indicators.

        Data is loaded once. Only rows whose score, tier or votes actually
        changed are written, in short chunked transactions (_write_changes).
        """
        whitelist_map = self.db.get_whitelist_map()
        netblocks = self._load_netblock_sources()

        # Stream the table and keep only the per-indicator evidence tuple —
        # holding the full model list AND an evidence list roughly doubled
        # the largest allocation in the process, which starved 2 GB hosts
        # (small Synology/NAS deployments) during the hourly rescore.
        evidence = []
        previous = []   # (score, tier, votes) as stored, aligned with evidence
        count = 0
        now = datetime.now(timezone.utc)
        for (ip, kind, last_seen, metadata, old_score, old_tier, old_votes,
             listed) in self.db.iter_scoring_rows(current_sources=self.current_votes):
            count += 1
            score, votes, sources = self._score_row(
                ip, kind, last_seen, metadata, listed, netblocks, whitelist_map, now)
            evidence.append((ip, score, votes, sources, kind))
            previous.append((old_score, old_tier, old_votes))

        if self.tier_method == 'legacy':
            updates = [
                (score, self._determine_tier(score, len(sources or []), sources).value,
                 votes, ip)
                for ip, score, votes, sources, _kind in evidence
            ]
        else:
            lines = {k: self.thresholds_for(k) for k in ('ip', 'domain')}
            updates = [
                (score,
                 self._tier_from_votes(votes, sources, *lines['domain' if kind == 'domain' else 'ip'],
                                       kind, value=ip).value,
                 votes, ip)
                for ip, score, votes, sources, kind in evidence
            ]
            # The dashboard shows "Processing" for a kind until it has been
            # tiered once, and reads this key for it.
            for kind in {k if k == 'domain' else 'ip' for _i, _s, _v, srcs, k in evidence if srcs}:
                self._persist_breaks(*lines[kind], kind=kind)

        changed = [u for u, prev in zip(updates, previous) if _differs(u, prev)]
        self._write_changes(changed)
        logger.info(f"[score] rescored {count} indicators; {len(changed)} changed")
        return count

    # Rows per write transaction, and how long one waits on a busy writer.
    _WRITE_CHUNK = 5000
    _WRITE_BUSY_TIMEOUT_MS = 120000

    def _write_changes(self, changed) -> None:
        """Write rescore results in short transactions. This used to be ONE
        executemany over every row — 10-20 s at ~760k indicators — which held
        SQLite's single writer lock past the 5 s busy_timeout, so any other
        writer (an API edit, the offline predict pass) could fail with
        "database is locked" (review 2026-09-22). Most rows don't move between
        rescores, so writing only the changed ones also shrinks the work."""
        for i in range(0, len(changed), self._WRITE_CHUNK):
            with self.db._cursor() as cur:
                cur.execute(f"PRAGMA busy_timeout = {self._WRITE_BUSY_TIMEOUT_MS}")
                cur.executemany(
                    "UPDATE indicators SET confidence_score = ?, tier = ?, "
                    "effective_votes = ? WHERE ip = ?",
                    changed[i:i + self._WRITE_CHUNK],
                )

    # ==================== SCORING INTERNALS ====================

    def _evidence(
        self, indicator: ThreatIndicator, netblocks, whitelist_map: Dict
    ) -> tuple[float, float, Optional[List[str]]]:
        """Compute (score, effective_votes, surviving_sources) for an
        indicator given precomputed netblocks (from _load_netblock_sources)
        and the whitelist scoping map. Tier is decided by the caller."""
        return self._score_row(
            indicator.ip, indicator.kind, indicator.last_seen,
            indicator.metadata or {}, indicator.sources, netblocks, whitelist_map)

    def _score_row(self, ip: str, kind: str, last_seen, metadata: Dict,
                   listed: List[str], netblocks, whitelist_map: Dict,
                   now: Optional[datetime] = None
                   ) -> tuple[float, float, Optional[List[str]]]:
        """_evidence on plain values. The rescore calls this directly:
        building a model object per row cost it more than the scoring."""
        # Apply whitelist scoping: drop globally-whitelisted IPs/CIDRs entirely
        # and remove any per-feed-whitelisted sources.
        cidr = metadata.get('cidr')
        eff = effective_sources(ip, listed, whitelist_map, cidr=cidr)
        if eff is None:
            return 0.0, 0.0, None
        sources = [s for s in eff if s not in self.disabled_sources]
        # CIDR-aware when given a WhitelistMatcher; plain dict falls back to
        # exact match. Used below to skip re-adding a netblock source that has
        # been whitelisted for this IP/CIDR.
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

        # IP-over-CIDR overlap: an IP inside a netblock reported by another
        # feed gains that feed as a corroborating source, using the netblock's
        # real prefix rather than a guess. Sources whitelisted for this IP are
        # not re-added. Sorted so source order (and anything derived from it)
        # stays deterministic.
        ranges = () if kind == 'domain' else self._netblock_sources_for(ip, netblocks)
        for src in sorted(ranges):
            if (src not in sources and src not in scoped
                    and src not in self.disabled_sources):
                sources.append(src)

        # No surviving sources means no evidence -> lowest confidence.
        if not sources:
            return 0.0, 0.0, []

        votes = self._effective_votes(sources)

        # The source component of the score follows the same de-correlated
        # evidence measure the tiers use (legacy keeps the raw count).
        if self.tier_method == 'legacy':
            source_score = self._calculate_source_score(sources)
        else:
            source_score = min(votes * 0.25, 1.0)
        reputation_score = self._calculate_reputation_score(sources)
        recency_score = self._calculate_recency_score(last_seen, now)
        # Predictor factor: the stored probability from a prior predict pass
        # (metadata.predictive_score, written by Predictor.predict_and_store).
        # Missing/None/invalid contributes exactly 0, and with the weight
        # normalized in __init__ this can never outrank corroboration; tiers
        # come from effective votes, so this shifts score within a tier, not
        # the tier itself. That composition is what keeps an FP-degraded
        # feed's IPs from riding the predictor back up the ranking.
        raw_ps = metadata.get("predictive_score")
        predictor_score = 0.0
        if raw_ps is not None:
            try:
                v = float(raw_ps)
            except (TypeError, ValueError):
                v = 0.0
            # NaN passes min/max comparisons untouched (and json.loads
            # accepts bare NaN), so it must be trapped explicitly
            if math.isfinite(v):
                predictor_score = min(max(v, 0.0), 1.0)

        total_score = (
            source_score * self.weights['source']
            + reputation_score * self.weights['reputation']
            + recency_score * self.weights['recency']
            + predictor_score * self.weights['predictor']
        )

        return total_score, votes, sources

    # ---- Effective-votes tiering ----
    #
    # A raw source count treats every feed as an independent witness, but
    # public feeds aggregate each other and share reporter communities, so
    # adding feeds inflates counts without adding evidence. Instead each
    # source's vote is discounted by its overlap with the sources already
    # counted, and by nothing else. Two things say how dependent a pair is:
    #   - declared lineage (scoring.tiering.republishes): the pair is one
    #     witness, whatever the measured overlap says that day;
    #   - otherwise the measured share of the smaller feed that is also in the
    #     larger one, over what enabled feeds list now.

    def _load_overlap(self) -> Dict:
        """Pairwise overlap ratios |A∩B|/min(|A|,|B|), cached per scorer
        instance (one instance per rescore). Failure degrades to no
        discounting, i.e. votes == raw source count."""
        if self._overlap is not None:
            return self._overlap
        try:
            sizes, pairs = self.db.get_listing_overlap(
                current=self.current_votes, exclude=self.disabled_sources)
        except Exception:
            # Fail-safe but LOUD: with no overlap data every source counts as
            # an independent witness, so correlated feeds inflate votes and
            # tiers across the board. Silently doing that is the one outcome
            # a scoring engine must never hide.
            logger.exception("[score] feed overlap unavailable; votes fall back "
                             "to RAW source counts this rescore (tiers inflated)")
            self._overlap = {}
            return self._overlap
        self._source_sizes = sizes
        ov = {}
        for (a, b), n in pairs.items():
            ov[(a, b)] = ov[(b, a)] = min(1.0, n / min(sizes[a], sizes[b]))
        self._overlap = ov
        return ov

    def _weight(self, source: str) -> float:
        """A source's vote before discounting: its configured weight times its
        false-positive penalty, held to 0-1 so no feed outvotes a witness."""
        w = self.source_weights.get(source, DEFAULT_SOURCE_WEIGHT)
        return min(max(w, 0.0), 1.0) if math.isfinite(w) else 0.0

    # Subsets double with every source, so past this many the search drops one
    # source at a time (the one whose removal costs least) until the rest can
    # be searched in full. The most seen on one IP so far is 11.
    _EXACT_VOTES_MAX = 12

    def _effective_votes(self, sources: List[str]) -> float:
        """Weighted, overlap-discounted vote count.

        The value is the best any subset of the sources supports. Counting the
        full set alone let one more listing LOWER the total: a very large feed
        anchors the count and discounts everybody else, so two independent
        feeds dropped below 2 votes because AbuseIPDB agreed with them (7,099
        IPs on a default roster)."""
        self._load_overlap()
        return self._best_votes(frozenset(sources))[0]

    def _best_votes(self, sources: frozenset) -> tuple[float, frozenset]:
        """(votes, the subset that gives them). A tie keeps the larger set."""
        memo = self._votes_memo
        if sources not in memo:
            best = (self._greedy_votes(sources), sources)
            if 1 < len(sources) <= self._EXACT_VOTES_MAX:
                rests = [self._best_votes(sources - {s}) for s in sorted(sources)]
            elif len(sources) > self._EXACT_VOTES_MAX:
                rests = [self._best_votes(max((sources - {s} for s in sorted(sources)),
                                              key=self._greedy_votes))]
            else:
                rests = []
            for rest in rests:
                if rest[0] > best[0]:
                    best = rest
            memo[sources] = best
        return memo[sources]

    def _greedy_votes(self, sources) -> float:
        """Largest source first; each later one is discounted by its highest
        overlap with anything already counted. Ties broken by name.

        The order must not depend on weight. With the strongest source first,
        a 5% false-positive penalty moved AbuseIPDB to the back of the count,
        where it no longer discounted anyone, and votes went UP on 28,037
        entries of one install."""
        votes = 0.0
        for _s, vote, _dep, _c in self._count(sources):
            votes += vote
        return votes

    def _count(self, sources):
        """The count itself, one feed at a time: (feed, votes it adds, highest
        overlap with a feed already counted, that feed). The vote breakdown
        shows these same steps."""
        counted = []
        for s in sorted(sources, key=lambda s: (-self._source_sizes.get(s, 0), s)):
            dep, against = 0.0, None
            for c in counted:
                d = self._dependence(s, c)
                if d > dep:
                    dep, against = d, c
            yield s, self._weight(s) * (1.0 - dep), dep, against
            counted.append(s)

    def _dependence(self, a: str, b: str) -> float:
        if frozenset((a, b)) in self.lineage:
            return 1.0
        return self._overlap.get((a, b), 0.0)

    TIER_BREAKS_KEY = 'tier_breaks'
    TIER_BREAKS_KEY_DOMAINS = 'tier_breaks_domains'

    def thresholds_for(self, kind: str) -> tuple[float, float]:
        """(medium, high) for a kind; unknown kinds use the IP lines."""
        return self.thresholds['domain' if kind == 'domain' else 'ip']

    def _is_shared_platform(self, value) -> bool:
        """True for a domain on shared-hosting infrastructure."""
        return shared_platform_for(value, self.shared_platforms) is not None

    def _tier_from_votes(self, votes: float, sources: Optional[List[str]],
                         med_b: float, high_b: float,
                         kind: str = 'ip',
                         value: Optional[str] = None) -> ConfidenceTier:
        """Just the tier of _tier_and_reason."""
        return self._tier_and_reason(votes, sources, med_b, high_b, kind, value)[0]

    def _trusted(self, sources, authoritative) -> Optional[str]:
        """A listed feed whose word is enough, unless false positives have
        degraded it."""
        return next((s for s in sources if s in authoritative
                     and self.feed_penalty.get(s, 1.0) >= FP_DEGRADED_FACTOR), None)

    def _tier_and_reason(self, votes: float, sources: Optional[List[str]],
                         med_b: float, high_b: float, kind: str = 'ip',
                         value: Optional[str] = None) -> tuple[ConfidenceTier, str]:
        """Tier from effective votes: strictly above the boundary. The high
        tier keeps the require_threat_intel gate — an IP known only from
        custom/manual data tops out at medium no matter how many votes.

        Domain HIGH is provenance-first: a domain reported by a feed the
        operator designated authoritative (scoring.high_confidence.
        authoritative_domain_feeds) is HIGH on that feed's word alone.
        Curated domain blocklists aren't independent witnesses the way IP
        scanner feeds are — aggregators republish each other, so the
        overlap-discounted vote count collapses real consensus toward one
        witness and (measured on prod) NO domain clears the vote boundary.
        Who reported it is the honest confidence signal for domains; a
        tier-scoped whitelist entry remains the per-domain escape hatch.

        Authority is revocable by evidence: an authoritative feed whose
        false-positive penalty factor has fallen below FP_DEGRADED_FACTOR —
        the same threshold that shows the "degraded" badge on the dashboard —
        loses its force-HIGH privilege until the flags are cleared and the
        factor recovers. This keys on the FP penalty, not the configured
        weight, so an operator-pinned low base weight never silently strips
        authority. The penalty also lowers the feed's vote, but force-HIGH
        doesn't count votes, so it needs this check of its own.

        Secondary domain witness gate: >= min_domain_sources EFFECTIVE
        (overlap-discounted) witnesses also earns HIGH — genuinely
        independent corroboration counts even without an authoritative
        source. Both gates honor require_threat_intel.
        """
        if not sources:
            return ConfidenceTier.LOW, "no feed lists it now"
        high_cfg = self.config.get('scoring', {}).get('high_confidence', {})
        high_require_intel = bool(high_cfg.get('require_threat_intel', False))
        intel_ok = (not high_require_intel) or self._has_intel_source(sources)
        if kind == 'domain' and self._is_shared_platform(value):
            # Shared infrastructure stays at Low however many feeds agree:
            # curators name the payload HOST, and that host's addresses are
            # everybody's. Even a customer name (pub-<hash>.r2.dev,
            # x.github.io) resolves to the platform's shared edge, so a
            # gateway that blocks by resolved IP takes the platform down;
            # Medium is the tier firewalls are told to block. Low keeps them
            # in the Everything list for DNS-layer filtering.
            return ConfidenceTier.LOW, "shared hosting platform, never above Low"
        if kind == 'domain':
            curator = self._trusted(sources, self.authoritative_sources)
            if intel_ok and curator:
                return ConfidenceTier.HIGH, f"{curator} is a trusted curator"
            if votes >= self.min_domain_witnesses and intel_ok:
                return ConfidenceTier.HIGH, f"{self.min_domain_witnesses:g} votes or more"
        if votes > high_b and intel_ok:
            return ConfidenceTier.HIGH, f"more than {high_b:g} votes"
        if votes > med_b:
            return ConfidenceTier.MEDIUM, (
                f"more than {med_b:g} votes" if votes <= high_b else
                "enough votes for High, but only your own lists report it")
        if kind == 'ip':
            own = self._trusted(sources, self.authoritative_ip_sources)
            if intel_ok and own:
                return ConfidenceTier.MEDIUM, f"{own} is a trusted feed"
        return ConfidenceTier.LOW, f"not more than {med_b:g} votes"

    def explain_votes(self, ip: str, netblocks=None) -> Optional[Dict]:
        """How one entry's votes add up and what tier they give, or None when
        it isn't stored or tiering is legacy (no votes there).

        Reuses the rescore's own evidence, count and tier rule, so the parts
        always add up to the real total. `netblocks` is a cached
        _load_netblock_sources()."""
        listed = self.db.get_indicator(ip)
        if listed is None or self.tier_method == 'legacy':
            return None
        current = self.db.get_indicator(ip, current_sources=self.current_votes)
        if current is None:
            return None
        if netblocks is None:
            netblocks = self._load_netblock_sources()
        _score, votes, sources = self._evidence(
            current, netblocks, self.db.get_whitelist_map())
        rows = []
        if sources:
            kept = self._best_votes(frozenset(sources))[1]
            for s, vote, dep, against in self._count(kept):
                if against is None:
                    why = "counted in full"
                else:
                    why = self._lineage_text(s, against) or (
                        f"{dep:.0%} overlap with {against}" if dep >= 0.005
                        else f"under 1% overlap with {against}")
                weight = self._weight(s)
                if weight < 1.0:
                    why += f", weight {weight:.2f}"
                rows.append({"source": s, "votes": round(vote, 3), "why": why})
            # The count is the best any combination supports; a feed outside it
            # would only have lowered the total.
            for s in sorted(set(sources) - kept):
                why = next(filter(None, (self._lineage_text(s, k) for k in sorted(kept))),
                           "overlaps the feeds above too much")
                rows.append({"source": s, "votes": 0.0, "why": f"not counted: {why}"})
        for row in rows:
            if row["source"] not in current.sources:
                net = self._widest_netblock(ip, row["source"], netblocks)
                if net:
                    row["network"] = str(net)
        shown = {r["source"] for r in rows}
        for s in sorted(set(listed.sources) - shown):
            rows.append({"source": s, "votes": 0.0, "why": (
                "switched off" if s in self.disabled_sources
                else "no longer lists it" if s not in current.sources
                else "left out by your whitelist")})
        med_b, high_b = self.thresholds_for(current.kind)
        tier, reason = self._tier_and_reason(votes, sources, med_b, high_b,
                                             current.kind, current.ip)
        if sources is None:
            reason = "on your whitelist"
        return {"votes": round(votes, 3), "tier": tier.value, "reason": reason,
                "sources": rows}

    def _lineage_text(self, source: str, other: str) -> str:
        if other in self.republishes.get(source, ()):
            return f"republishes {other}"
        if source in self.republishes.get(other, ()):
            return f"republished by {other}"
        return ""

    @staticmethod
    def _widest_netblock(ip_str: str, source: str, netblocks):
        """The widest network `source` lists around ip_str, or None."""
        ip = ipaddress.ip_address(ip_str)
        buckets, wide = netblocks
        near = buckets.get(int(ip) >> 24, []) if ip.version == 4 else []
        return min((net for _first, _last, net, srcs in wide + near
                    if source in srcs and ip in net),
                   key=lambda n: n.prefixlen, default=None)

    def _persist_breaks(self, med_b: float, high_b: float, kind: str = 'ip') -> None:
        key = self.TIER_BREAKS_KEY_DOMAINS if kind == 'domain' \
            else self.TIER_BREAKS_KEY
        try:
            self.db.set_setting(key, json.dumps({'medium': med_b, 'high': high_b}))
        except Exception:
            # never let bookkeeping break a rescore
            logger.warning("[score] could not persist %s tier lines", kind, exc_info=True)

    def _load_netblock_sources(self):
        """Map every listed netblock to the feeds that list THAT network, once
        per run. A row holds one network for all its sources, so crediting
        everyone on it gave a feed that listed only the range's first address
        a vote for every address inside.

        Returns (buckets, wide): buckets keys IPv4 first octet -> list of
        (first, last, network, sources) so the per-indicator containment
        check only scans netblocks that could possibly contain the IP;
        networks broader than /8 and IPv6 land in the small catch-all list
        checked for every IP. first and last are the network's ends as
        integers: comparing those is much cheaper than `ip in network`.
        """
        # A netblock's corroboration follows the same current-listing rule as
        # a direct vote, or a dropped /24 would keep voting for every IP in it.
        current = f" AND {CURRENT_ATTRIBUTION_SQL}" if self.current_votes else ""
        with self.db._cursor() as cur:
            cur.execute(
                "SELECT c.cidr, c.source_name FROM source_cidrs c "
                "JOIN indicators i ON i.ip = c.ip AND i.kind = 'ip' "
                "JOIN indicator_sources s ON s.indicator_id = i.id "
                f"AND s.source_name = c.source_name WHERE 1 = 1{current}"
            )
            rows = cur.fetchall()

        nets: Dict = {}
        for row in rows:
            try:
                net = ipaddress.ip_network(row['cidr'], strict=False)
            except ValueError:
                continue
            nets.setdefault(net, set()).add(row['source_name'])

        buckets: Dict = {}
        wide = []
        for net, srcs in nets.items():
            entry = (int(net.network_address), int(net.broadcast_address), net, srcs)
            if net.version == 4 and net.prefixlen >= 8:
                buckets.setdefault(entry[0] >> 24, []).append(entry)
            else:
                wide.append(entry)
        return buckets, wide

    @staticmethod
    def _netblock_sources_for(ip_str: str, netblocks) -> set:
        """Union of the sources of every stored netblock containing ip_str."""
        buckets, wide = netblocks
        found = set()
        # inet_pton, not inet_aton: the latter reads "45.13" as an address.
        try:
            value, version = int.from_bytes(
                socket.inet_pton(socket.AF_INET, ip_str), 'big'), 4
        except (OSError, ValueError):
            try:
                ip = ipaddress.ip_address(ip_str)
            except ValueError:
                return found
            value, version = int(ip), ip.version
        if version == 4:
            for first, last, _net, srcs in buckets.get(value >> 24, ()):
                if first <= value <= last:
                    found |= srcs
        for first, last, net, srcs in wide:
            if net.version == version and first <= value <= last:
                found |= srcs
        return found

    def _calculate_source_score(self, sources: List[str]) -> float:
        """Score based on number of sources (diminishing returns, max at 4+)."""
        if not sources:
            return 0.0
        return min(len(sources) * 0.25, 1.0)

    def _calculate_reputation_score(self, sources: List[str]) -> float:
        """Weight of the most reputable reporting source. An average let one
        more listing by a noisy feed lower an indicator's score."""
        return max((self._weight(s) for s in sources), default=0.0)

    def _calculate_recency_score(self, last_seen, now: Optional[datetime] = None) -> float:
        """Exponential decay based on how recently the indicator was seen.
        The rescore passes one `now` for all rows."""
        try:
            if isinstance(last_seen, datetime):
                last_seen_dt = last_seen
            else:
                last_seen_dt = datetime.fromisoformat(last_seen)
        except (ValueError, TypeError):
            return 0.5  # Default if parsing fails

        # Compare in UTC; tolerate both naive and aware timestamps.
        if now is None:
            now = datetime.now(timezone.utc)
        if last_seen_dt.tzinfo is None:
            last_seen_dt = last_seen_dt.replace(tzinfo=timezone.utc)

        hours_ago = max(0.0, (now - last_seen_dt).total_seconds() / 3600)
        try:
            half_life = float(self.config.get('scoring', {}).get('decay_half_life_hours', 72))
        except (TypeError, ValueError):
            half_life = 72.0
        if not math.isfinite(half_life) or half_life <= 0:
            half_life = 72.0
        return math.pow(0.5, hours_ago / half_life)

    def _has_intel_source(self, sources: Optional[List[str]]) -> bool:
        """True if any reporting source is a curated external feed — any feed
        type except 'custom'. Custom uploads, local lists, the 'manual'
        pseudo-source, and unknown sources do not count, so an IP known only
        from user-supplied data cannot satisfy require_threat_intel."""
        if sources is None:
            return True  # callers without source detail skip the gate
        return any(
            self.source_types.get(s) not in (None, FeedType.CUSTOM.value)
            for s in sources
        )

    def _determine_tier(self, score: float, source_count: int,
                        sources: Optional[List[str]] = None) -> ConfidenceTier:
        """Determine confidence tier based on score, source count, and (for
        the high tier's require_threat_intel gate) which feeds reported it."""
        scoring = self.config.get('scoring', {})
        high_config = scoring.get('high_confidence', {})
        medium_config = scoring.get('medium_confidence', {})

        high_min_sources = high_config.get('min_sources', 3)
        high_min_score = high_config.get('min_score', 0.75)
        high_require_intel = bool(high_config.get('require_threat_intel', False))
        medium_min_sources = medium_config.get('min_sources', 2)
        medium_min_score = medium_config.get('min_score', 0.5)

        if (source_count >= high_min_sources and score >= high_min_score
                and (not high_require_intel or self._has_intel_source(sources))):
            return ConfidenceTier.HIGH
        if source_count >= medium_min_sources and score >= medium_min_score:
            return ConfidenceTier.MEDIUM
        return ConfidenceTier.LOW
