# Roadmap

Direction, not promises. Each item names the design constraints that are
already decided, so whoever builds it starts from them.

## 2.10.0+

**"Block at the edge. Feed your SIEM."**

### Rich SIEM Enrichment (`GET /api/lookup/{value}`)

- **Local threat & persistence fields:** Add flat, Graylog-ready scalars
  derived from data already stored locally: `categories` and intent booleans
  (`is_c2`, `is_malware`, `is_phishing`, `is_scanner`), `active` (listed now
  vs. aging out), `days_seen`, `match_type` (`exact` or `cidr`), `country`
  from the bundled offline DB-IP table, `submitted_url` for URL-shaped feeds,
  `quick_block_note`, and churn/recurrence counts.
- **Reverse Cloud / SaaS service identification:** Index the 14-vendor
  Application allow-list catalog and Ownership Guard ranges in memory so
  lookups can tag unlisted cloud and SaaS IPs (`service`, `infra_class`:
  `saas`, `cdn`, or `cloud_compute`) without external calls or breaking
  `listed: false` alert rules.
- **Offline network & domain context:** Compact local IP-to-ASN table (`asn`,
  `as_org`), context-only tags (`is_tor`, `is_vpn_proxy`, `is_datacenter`)
  that never enter block tiers, local domain signals (`tld`, `is_punycode`,
  `entropy`, `subdomain_depth`, `newly_seen_24h`), and a `POST /api/lookup/batch`
  endpoint for bulk enrichment.
- **Opt-in cached live enrichment (off by default):** Optional cached RDAP
  domain age, Shodan InternetDB, and rDNS (PTR) lookups for operators who
  explicitly turn them on.

**Decided constraints**

- Default lookup fields remain 100% local (<2 ms, zero external calls) to
  preserve the zero-phone-home default.
- Every field is a flat scalar so Graylog HTTP JSONPath adapters and SIEM
  pipelines can copy fields straight onto log events.
- Unlisted lookups never emit threat-tier fields that would trigger alerts
  designed for clean-address hits.

### Opt-in Push-Button In-Place Upgrade

- **Optional locked-down updater sidecar:** Offered as an opt-in service on
  the internal Compose network. Restricted strictly to the `threat-feed-me`
  container, the `alexlinos/threat-feed-me` image repository, and strict
  semver tags (`^\d+\.\d+\.\d+$`).
- **Safety flow:** Enabled only when Dashboard sign-in is on. Takes an
  automatic WAL-safe SQLite backup before pulling, gracefully stops and
  recreates the container with the existing mounts/env/ports, and waits for
  `/healthz`; automatically rolls back to the previous image ID if the health
  check fails.
- **Graceful fallback:** Without the sidecar, the update notice opens release
  notes and a copyable upgrade command (`docker compose pull && docker compose up -d`).

**Decided constraints**

- Never mount `/var/run/docker.sock` into the main `threat-feed-me` container.
- Never mutate Python packages in place inside `/app/data` (keeps images
  immutable, non-root, and SBOM/scan-accurate).

## 2.9.0

**Shipped in 2.9.0:**

- **Fixed-threshold confidence scoring & monotonic voting.** Fixed independent
  vote thresholds (`1.33` Medium, `2.1` IP High, `1.85` domain High), so adding
  or removing a feed never shifts unrelated entries. Flagging a feed no longer
  raises votes, and adding a feed no longer lowers votes on heavily listed IPs.
- **Quick Block.** Top-bar emergency paste of IPv4, IPv6, and CIDR ranges
  straight onto High, Medium, and Everything (sorting first ahead of
  `?limit=N`). Protected by safety, never-block, and whitelist guards at both
  write and output time, with optional 24-hour or 7-day expiry, immediate
  UniFi and CrowdSec push with retry, and search visibility on Indicators.
  Stored in its own table so feed scores, votes, and churn history stay
  untouched.
- **Performance.** About 2x faster full rescores with identical results, and
  parallel feed downloads via `parallel_downloads` (default 4, range 1 to 8,
  serialized per host).
- **Dashboard & docs polish.** Per-entry vote breakdown, tier threshold rules
  on Lists, folded optional feeds with preview, `Republished` and overlap
  badges, simplified firewall and integration instructions, tightened
  `DOCKERHUB.md`, and the OpenCTI perimeter comparison page (`docs/opencti.html`).

## 2.8.0

**Shipped in 2.8.0:**

- **Manual catalog check button.** *Check now* button next to *Auto-add new
  catalog feeds* under System (`POST /api/catalog/sync`) so an operator can
  pull a new `feed_catalog.yaml` version on demand instead of waiting up to
  24 hours for the scheduled poll.
- **Catalog v6 & v7 & attribution updates.** Promoted `tweetfeed_ips` (default
  ON, CC0 1.0) and added opt-in `trapline_ioc` and `netapi_nightwatch`
  (CC BY 4.0) with full source attributions in `README.md`; retired
  `joewein_dom_bl` and `bbcan177`, and stopped Radar/Feed Scout from alerting
  on disabled 410 tombstones.
- **Unified Feed Governance & Provenance Report.** On-the-fly report
  (`/report/feeds` printable HTML with `@media print` for Save-as-PDF, plus
  `/api/report/feeds?format=md|json` for Markdown and JSON) triggered from
  the dashboard. Built 100% locally from `feed_telemetry(core.db)`, Ownership
  Guard stats, and baked feed metadata (`src/threatfeedme/feed_metadata.py`):
  1. *Executive Posture:* TFM version, catalog version, enabled vs opt-in
     feeds, indicator counts by tier (`High` / `Medium` / `Everything`), and
     Ownership Guard protected prefixes / suppressed friendly-fire count.
  2. *Source & License Register:* publisher, humanized source type, license,
     commercial-use status, and copy-paste attribution text.
  3. *Signal Quality & Overlap:* per-feed entry count, unique contribution %,
     top overlapping feed, false-positive penalty factor, and fetch health /
     freshness.
  4. *Custom / Operator-Added Feeds:* separated from the shipped catalog for
     audit clarity.
- **Per-feed detail card / modal.** Clicking `info` in the Feeds table shows
  per-feed provenance, license, live overlap, and FP penalty without
  cluttering the table.
- **Queued per-feed refresh buttons.** Keeps other rows' `Refresh` buttons
  clickable while a feed is `Feeding`, flips clicked rows to `Queued`
  (client-side FIFO queue that runs the next feed when the active refresh
  completes, reloading once the queue drains), and adds `.mini-btn:disabled`
  styling.
- **Blast Radius Preview.** *Preview* action on disabled and awaiting-review
  feeds that fetches into memory (without mutating the corpus), simulates
  scoring + Ownership Guard + Never-Block + `authoritative_domain_feeds`
  promotion, and shows projected cumulative tier deltas
  (`High` / `Medium` / `Everything`) and overlap before toggling on.
- **Silent-Zombie Detector (content-hash freshness).** Tracks a `sha256`
  content hash and `last_content_change_at` per feed in SQLite and daily
  `radar.json`. Feeds returning `200 OK` with byte-identical content for
  14-30+ days are badged `stale` on the dashboard and flagged in Feed Scout.
- **Domain High-tier & rescore optimization.** Added
  `scoring.tiering.domain_high_threshold: 1.85` and promoted keyless primary
  curators (`openphish_community`, `phishunt`, `drb_ra_c2`) to
  `authoritative_domain_feeds`, and raised scorer `_differs` `eps` to `0.005`
  to cut recency-decay SQLite rewrites by ~95%.
- **Context-aware Application URL Builder.** Probes list entry shape via
  `X-List-Shape`, hides inapplicable controls and presets per list, adds a
  same-origin `Open` button beside `Copy`, and explains 0-entry filters.

**Still open (2.9.0+):**

- **Optional AI Abuse list.** Evaluate curated AI-infrastructure / LLMjacking
  feeds (such as Trapline's `feeds/ai-infra.txt` and peers) as a dedicated
  opt-in list.

**Decided constraints**

- Keep descriptive feed metadata (publisher, source type, license,
  attribution) in a dedicated baked module (`src/threatfeedme/feed_metadata.py`)
  rather than adding extra keys to `feed_catalog.yaml`, so existing `2.7.x`
  installs polling `feed_catalog.yaml` remain 100% backwards-compatible.
- 100% local and instant at render time (no external network calls, no heavy
  PDF library dependencies).

## 2.8.1 & 2.9.0+: Rapid Web-Exploit & Perimeter Coverage

Driven by real-world web-exploit waves where disposable hosting IPs hit exposed
servers for seconds or hours before multi-source consensus catches up.

**2.8.1 candidates (low-risk, fast wins):**

- **Inbound vs. outbound list guidance in the UI.** Clarify in the Guide and
  Lists views that `medium.txt` is the balanced default for general outbound
  egress, while `all.txt` (or `medium.txt` paired with `crowdsec_local`) is
  recommended for inbound rules protecting exposed public servers where
  catching single-source day-0 exploiters matters more than multi-feed
  consensus.
- **Authoritative / fast-track IP feeds (`authoritative_ip_feeds`).** Mirror
  `authoritative_domain_feeds` with a configurable fast-track list (starting
  with operator-owned sensors like `crowdsec_local` and `honeydb_mydata`, plus
  opt-in high-precision exploit feeds) that promotes directly to `Medium`
  without waiting for a second independent witness. Still gated by Ownership
  Guard and Never-Block.
- **Faster web-exploit & honeypot IP feeds (catalog update).** Rebalance the
  IP roster beyond SSH/SMTP brute-force and 12h-24h feeds by evaluating and
  adding hourly first-party web/honeypot sources (such as Carpathian Threat
  Intelligence, CC BY 4.0, and reviewing `netapi_nightwatch` for default-on
  readiness).

**2.9.0+ candidates:**

- **CVE & active-exploitation sensor integrations.** Add dedicated scrapers
  for rapid web-exploit and CVE-tagged feeds (such as GreyNoise community/CVE
  feeds and CrowdSec CVE blocklists) so active exploitation campaigns surface
  within minutes.
- **Opt-in Datacenter / VPS / Anonymous Proxy blocklists.** Provide optional
  hosting, VPS, and anonymous-proxy lists for human-only or mobile-app
  endpoints where geo-blocking fails against domestic VPS exploiters. Follows
  the Application Lists "policy, not intel" constraint: served on its own
  endpoints and never mixed into the threat-scoring corpus or vote engine.
- **Closed-loop multi-tenant detection sharing.** In Multi-Tenant / MSP Mode,
  allow local sensor detections (`crowdsec_local`, `honeydb_mydata`) on one
  tenant's perimeter to optionally feed rapid blocks across the shared fleet.

## Application lists (shipped in 2.7; what is left)

**What shipped.** Allow-lists for SaaS and cloud ranges, one of MineMeld's
most visible jobs, served at their own URLs (`/lists/<name>.txt`, plus CSV
and JSON). A built-in catalog covers Microsoft 365 (all four clouds, by
category), AWS, Azure, Google, Google Cloud, GitHub, Cloudflare, Fastly,
Zoom, Atlassian, Okta, Stripe, Oracle Cloud and DigitalOcean; the project
slices the vendor files centrally and installs fetch only the lists they
switch on. Any URL of your own works too, as a plain list or as JSON with
a filter expression.

**Still open.**

- More vendors with official downloadable IP/domain lists. Adobe and Slack
  were evaluated and skipped: Adobe has no downloadable file linked from its
  endpoints page, and Slack publishes no static IP file (its outbound and
  webhook traffic runs on dynamic AWS ranges; Slack recommends hostname rules
  and HMAC webhook verification instead).
- Per-region lists were decided against (thousands of lists for little
  use); revisit only on demand.
- Uploading a list file (today a list needs a URL).

The constraints below were decided before the build and still hold.

**Decided constraints**

- **Policy, not intel.** Application lists never enter the indicator corpus,
  the vote engine, overlap telemetry, the churn log or the predictor.
  Corroboration means nothing for a vendor's own ranges, and
  false-positive feedback inverts. This is the same rule the parked LOLRMM
  design recorded in `CLAUDE.md`.
- **Separate from the threat lists everywhere.** Own storage, own URLs, own
  dashboard view ("Applications"). A threat list URL never contains an
  application-list entry, and the reverse.
- **Their own safety rules.** The known-good filter must not run on them (the
  entries *are* known-good infrastructure, so the filter would strip them),
  but an allow-list is dangerous in the other direction: a vendor file that
  suddenly contains `0.0.0.0/0` would open everything. So they get a prefix
  floor (no v4 prefix wider than a configurable /8, v6 /20), a
  bogon/private check, and a change guard. A refresh that changes more than
  a threshold share of a list is held, and the dashboard asks before
  serving it.
- **Change history.** Each refresh records a diff (+added / −removed) kept
  for 30 days, shown per list, because "why did Teams break yesterday?" is
  the first question anyone asks of an allow-list.
- **Engine.** A generic JSON source with a small filter expression (a
  JSONPath subset) for lists you add yourself. Catalog lists are sliced
  once, centrally, by the project's factory, so installs fetch finished
  lists and a vendor format change is fixed without a release.
- **Serving.** Same as `/feeds`: exempt from the host check, ETag and
  `?limit=N`, last-polled-by per URL, TAXII not required.
- **Out of scope.** Default-deny RMM lists (parked; see `CLAUDE.md`).

## 2.6: decisions waiting on the maintainer

Researched 2026-09-25 and parked here so they ship together with 2.6. Nothing
below is in the product yet; each item is the maintainer's call.

**New feeds (ratify one at a time).** Probed keyless and live, unique share
measured against the roster, adoption and terms checked.

- Proposed default ON: `spamhaus_drop_v6` (91 IPv6 CIDRs, same terms as
  DROP; needs a small JSON-lines parser), `drb_ra_c2_ips` (C2 IPs, 99%
  unique, CC BY-NC-SA like `drb_ra_c2`), `etnetera_aggressive` (569 IPs,
  63% unique, MIT, in the Suricata rule index), `echap_stalkerware`
  (969 domains, CC BY 4.0, AdGuard's built-in filter).
- Proposed opt-in OFF: `opendbl_darknet` (22.9k IPs, 35% unique, own
  sensor, but no licence: ask the operator first), `ipnoise` (SekuriPy,
  "free for any use", only collecting since 2026-09-05: ON after two
  steady weeks), APNIC honeynet telnet and RDP (terms unpublished; telnet
  is 80% inside Dataplane telnet, pick one), `dataplane_telnetlogin`,
  `jamesbrine_honeypots` (non-commercial), `phishdestroy_live` (watch
  false positives), `threatview_ips`, `sfs_toxic_cidrs`, `sblam`.
- Rejected, with reasons in the research notes: Rutgers DROP and InterServer
  (almost all already in the roster), Stratosphere AIP (stopped updating
  2026-08-06), DroneBL (no keyless bulk access), Project Honey Pot and
  CleanTalk (terms), BotScout (Cloudflare addresses in a 35-IP list),
  myip.ms and Tor lists (policy, not threats), Feodo and AlienVault
  reputation (stale), aggregators (bitwire, IPFire DBL, NERD, FireHOL
  levels). FireHOL comparison: we cover 100% of the threat sources in its
  levels 1 to 3; the rest is bogon space and rejected sources.

Source URLs, all probed keyless on 2026-09-25 (re-probe before adding):

| Feed | URL | Format note |
|---|---|---|
| spamhaus_drop_v6 | https://www.spamhaus.org/drop/drop_v6.json | JSON lines, last line is metadata |
| drb_ra_c2_ips | https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/IPC2s-30day.csv | CSV `ip,ioc` |
| etnetera_aggressive | https://security.etnetera.cz/feeds/etn_aggressive.txt | plain, `#` header |
| echap_stalkerware | https://github.com/AssoEchap/stalkerware-indicators/raw/refs/heads/master/generated/quad9_blocklist.txt | plain domains |
| opendbl_darknet | https://opendbl.net/lists/opendbl-darknet.list | plain, `#` header |
| ipnoise | https://ipnoise.sekuripy.hr/1d.txt | plain (7d/14d/30d files also exist) |
| apnic_telnet / _rdp | https://feeds.honeynet.asia/bruteforce/latest-telnetbruteforce-unique.csv (and `latest-rdp-bruteforce-unique.csv`) | CSV, IP first field |
| dataplane_telnetlogin | https://dataplane.org/telnetlogin.txt | pipe-delimited, IP in field 3 (same parser as sshpwauth) |
| jamesbrine_honeypots | https://jamesbrine.com.au/csv | CSV `ip,activity,date`; drop junk rows like `0` |
| phishdestroy_live | https://raw.githubusercontent.com/phishdestroy/destroylist/main/dns/active_domains.txt | plain domains |
| threatview_ips | https://threatview.io/Downloads/IP-High-Confidence-Feed.txt | plain; contains junk like `0.0.0.2` |
| sfs_toxic_cidrs | https://www.stopforumspam.com/downloads/toxic_ip_cidr.txt | CIDRs; attribution required |
| sblam | https://sblam.com/blacklist.txt | plain; web-form spam only |

**Non-commercial feeds.** `dataplane_sshpwauth`, `phishing_army` and
`drb_ra_c2` already ship ON under non-commercial or no-redistribution
terms, and CrowdSec publishing and TAXII re-serve their data to other
systems. Options: (1) leave as is, (2) ship them opt-in, (3) keep them for
the operator's own firewalls but exclude them from CrowdSec publish and
TAXII. Recommended: 3.

**Interface.** Mockups on the maintainer's design canvas (row "2.6
proposal: expanded lists"): the Lists view as a tier matrix plus lists by
threat type (`/feeds/<type>/<tier>.txt`), a list builder
(`/feeds/custom/<name>.txt`), the Apps view and a per-app detail page for
the application lists above, and a Feeds view with a terms column, trial
state and a vetted opt-in catalog. Threat-type lists and the builder are
proposals, not yet agreed scope.

## Multi-Tenant / MSP Mode (3.0 candidate)

Designed for MSPs / MSSPs or multi-site operators serving many client
firewalls from one container without duplicating ingestion, scoring, or
SQLite databases.

- **Thin emission-overlay model.** One shared global feed corpus and scoring
  engine fetches upstream feeds once; each tenant is a lightweight overlay
  (`slug + poll_token + commercial_only + line_cap + never_block[] + custom_block[] + enabled_app_lists[] + poll_telemetry`)
  applied at emission time (`/t/<tenant>/feeds/<tier>.txt`).
- **Per-tenant Never-Block & custom block overlays.** Client-specific
  exceptions and emergency blocks never leak across tenants or distort global
  feed scoring.
- **Rotatable, isolated poll tokens.** Per-tenant read-only path/bearer tokens
  so revoking an offboarded client never interrupts other tenants.
- **`commercial_only` redistribution license filter.** Uses the `2.8.0`
  `feed_metadata.py` license registry to automatically exclude
  non-commercial / no-redistribution feeds (`dataplane_sshpwauth`,
  `phishing_army`, `drb_ra_c2`) from client-facing URLs.
- **Per-tenant firewall profiles & push targets.** Per-tenant line caps
  (`limit`), enabled Application Allow-Lists, and optional per-tenant UniFi /
  CrowdSec credentials.
- **Tenant poll health matrix & watchdog.** Shows every tenant's last poll
  timestamp, source IP, tier served, and line count, with webhook alerts if
  a client firewall goes silent.
- **Per-tenant QBR / Governance Report.** Extends the `2.8.0` Feed Governance
  Report scoped to a single tenant's licensed feeds, Ownership Guard blocks,
  custom overrides, and poll uptime.

**Decided constraints**

- No per-tenant schedulers or separate databases; keep the single-container,
  single-SQLite-DB footprint.

## Other candidates

- **Generic JSON feeds with a filter expression.** The application-list
  engine, also offered for threat feeds, so a new JSON feed needs no code.
- **Audit log** of dashboard changes (feeds, whitelist, settings, host
  check), with the `added_by` label that whitelist entries already carry.
- **Optional token on list URLs**, off by default, for lists reachable from
  the internet. It touches the rule that firewalls can always poll, so it
  needs a security review first.
- **Aging for manual entries.** MineMeld's local lists expired entries on
  their own; manual indicators here never do.
- **False-positive penalties that fade.** A flag lowers the feed's weight for
  as long as its whitelist entry stays, with no timer, so a feed that fixed
  its mistake months ago still pays for it. Decaying the penalty with the
  flag's age would let a feed earn its weight back.

## Not planned

Syslog-driven lists, PAN-OS Dynamic Address Group push, TAXII 1.x, writable
TAXII, and user-built processing graphs. Each was a MineMeld feature. None
fits a one-container tool whose job is scoring and serving lists.
