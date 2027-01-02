# Working agreement

## GitHub is the source of truth

`https://github.com/alexlinos/threat-feed-me`: branch `main`.

Local checkouts are disposable views of it. If a local copy and the remote
disagree, the remote wins.

- **`git pull` before you start.** Another agent or session may have pushed
  since this checkout was last touched.
- **Push as soon as you commit.** Never leave a commit sitting locally; an
  unpushed commit is invisible to everyone else and is how two agents end up
  building on different bases.
- **One clone per machine.** Parallel folders (`...-2`, `-new`, `-copy`) have
  caused real divergence here: two checkouts a day apart, different agents
  building on different bases. If a checkout is broken, fix it or re-clone it
  in place rather than working beside it.
- Before a large change, re-check `git log origin/main -1`, cheap, and it
  catches a stale base immediately.

## Nothing identifying ever reaches GitHub

Hard rule, applies to every file, commit message, branch name, issue, PR
and comment pushed to any remote. This repo is public; the deployment it
runs against is private infrastructure.

Never include, in anything pushed:
- **Machine names / hostnames** of any box (prod, dev, lab) — use `prod`,
  `the box`, `a workstation`.
- **Real IP addresses** — LAN IPs, gateway/resolver addresses, subnet
  ranges, the dashboard's address. Fixtures use RFC1918/2606 documentation
  ranges (`10.x`, `192.0.2.x`, `*.example.net`); threat-indicator fixtures
  use obviously synthetic patterns.
- **Usernames, account names, email addresses** beyond the repo owner's
  own public GitHub identity.
- **Any workplace identifier** — employer names, abbreviations, internal
  domains, `.local` names derived from them.
- **Secrets of any kind** (also covered by the secrets rule below — this
  one is about *identity*, not credentials).

The test suite runs offline against fixtures; a fixture never needs a real
name to be a valid name.

Scan before pushing (a hit means stop and scrub, including the diff
message):

```bash
git grep -n -i -E "<hostname>|<hostname-part>|<user>|<employer-terms>" -- . ; \
git grep -o -E "\b([0-9]{1,3}\.){3}[0-9]{1,3}\b" -- . \
  | grep -v -E ":(10\.|192\.168\.|127\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)" \
  | grep -v -E "tests/|\.py:"   # fixture IPs live in tests; docs keep doc ranges
```

Screenshots and screen recordings in `docs/` count: they can show a
hostname, IP or username in the browser chrome or dashboard. Inspect
before committing; regenerate with a neutral hostname if they leak.

## Security rules for every change

These are standing rules, not suggestions. An adversarial review attacks the
diff against them before any release; `SECURITY.md` records what has been
verified. OWASP Top 10 is the outline, ASVS is the checklist.

- **Every input is hostile**: request parameters, uploaded files, fetched
  feed content, dashboard config. Parse with `ipaddress` / `idna`, cap sizes,
  reject rather than coerce. Never trust a feed to be well formed.
- **SQL is parameterized.** Never interpolate request-derived values, not even
  column names. Internal constants only.
- **User-supplied paths are `realpath`-resolved and containment-checked**
  against the upload directory. A filename or symlink must not escape it.
- **Remote fetches go through the SSRF guard** (`safety.allow_private_feed_urls`,
  default false). No new fetch path bypasses it.
- **Served lists pass the output safety filter** (bogons, RFC1918, known-good
  infrastructure). Never add an export that skips it; a poisoned upstream
  must not be able to make a firewall block its own network.
- **Mutating endpoints require the `X-Requested-With` header** (CSRF). New
  endpoints inherit the check; do not special-case one.
- **Escape on output.** Jinja autoescape stays on; client-side rows HTML-escape
  feed-derived values. No `innerHTML` with feed data.
- **Secrets never round-trip to the browser** and never land in logs, test
  fixtures or commits.
- **The publish workflow runs Grype** before anything is pushed, and stops on a
  fixable Critical or High in a Python app dependency. Base-image findings only
  show in the run summary, so read it. A new finding is fixed or
  documented as won't-fix in `SECURITY.md` in the same release.
- **A change to what the app stores or sends updates `PRIVACY.md` in the same
  commit.**

## Releasing

CI publishes the Docker image on a `v*.*.*` tag and **refuses to publish if
the tag and `pyproject.toml` disagree**; that guard has silently blocked two
releases already.

1. Bump `version` in `pyproject.toml` **and** `__version__` in
   `src/threatfeedme/__init__.py`; CI checks the tag against both (the
   footer displays `__version__`), and a unit test keeps the pair in sync.
2. Commit, push.
3. `git tag vX.Y.Z && git push origin vX.Y.Z`
4. Confirm the run at `gh run list --workflow "Publish Docker image"`. A tag
   alone is not a release; check that the build actually succeeded.

## Verifying

- `python -m pytest tests -q` must pass before pushing.
- For UI or behavioural changes, actually run it and look:
  `python -m uvicorn --app-dir src threatfeedme.app:app --port 8080`.
  Several bugs here (a dead `esc()`, a hung geo panel, an unreadable heatmap)
  passed every test and were only visible in a browser.

## Conventions

- **No AI attribution in commits.** No `Co-Authored-By: Claude`, no naming
  models in commit messages or docs. Multiple models work on this repo; the
  history stays clean of all of them.
- **Versions in the README and site** (maintainer, 2026-11-08): one "New in
  X.Y" line for the current minor release (README headline, site kicker and
  one tagged card), updated each minor release. No per-feature "(v2.5)" tags
  and no version in evergreen text ("the real interface", not "the real v2.5
  interface"): they go stale every release. Upgrade and rollback notes keep
  exact versions because they are about specific versions.
- Commit messages explain *why*, not just what: the reasoning is the part
  that isn't recoverable from the diff.
- `data/` is gitignored and disposable (fetched feed state, SQLite DB). Never
  commit it; never assume another checkout has the same contents.
- Comments carry design rationale, especially in `feed_ingestor.py`,
  `scorer.py`, and `telemetry.py`. Read before changing behaviour there.

## Open items (from the A2A serve review; fixes landed in 510d148)

Rounds 1-4 of the serve-immediately review were applied and committed in
`510d148`, the log that used to live here described them as uncommitted,
which stopped being true the moment they were committed. What remains open:

- `CONFIG_PATH` is inert as an operator knob on the CLI path: `args.config`
  always holds a truthy default, so the env fallback is never consulted.
  No deploy path sets it. Low priority.
- Redundant second `Database` on `--serve`: `main()` builds one and runs
  seed+sync, then `_serve` -> `core.init()` does it again. Idempotent waste,
  not corruption; cleanest fix is coupled with the CONFIG_PATH item.
- Config-shape edge cases: `dashboard: {host: }` yields `host=None` to
  uvicorn; `dashboard: {port: }` makes `int(None)` raise; a null `database:`
  key breaks path lookup. The shipped config.yaml is well-formed.

## HoneyDB feeds (v1.10.0, live-verified on prod)

Both feeds shipped, disabled by default: `honeydb_bad_hosts` (community,
rolling 24h window) and `honeydb_mydata` (only sensors the configured
HoneyDB account operates — relevant for deployments that contribute
sensors to honeydb.io). Implementation notes for whoever touches this next:

- `honeydb` scraper in feed_ingestor.py builds BOTH auth headers
  (`X-HoneyDb-ApiId` + `X-HoneyDb-ApiKey`) from `HONEYDB_API_ID` +
  `HONEYDB_API_KEY`; the generic single-var auth path can't express two
  headers. A valid-but-EMPTY JSON window returns NOT_MODIFIED (normal for
  /mydata, no attacks in 24h must not trip the zero-indicator guard).
- Multi-credential Set key: `auth_env` may be a comma-separated list. The
  dashboard button prompts per var; POST /api/feeds/{name}/api-key takes
  `{"keys": {VAR: value}}` (single-var feeds keep the plain `api_key`
  field). Only vars declared in auth_env are writable. Key ✓ badge requires
  ALL vars present.
- Live-verified 2026-08-11 on prod: bad_hosts pulls ~14.5k indicators at
  54% unique (highest-novelty feed in the roster); mydata pulls the
  account's own sensor sightings (0% unique by design — own sensors feed
  the community list too, and overlap discounting prices that
  correlation). The `remote_host` JSON key guess was correct.

## Domain intel: v2.0 design (approved direction, build not started)

Direction chosen: domains (not full URLs: path-level intel is email-proxy
territory; DNS-layer blocking is what firewalls consume). The votes engine
transfers unchanged; this is a data-model + serving expansion. Sources
live-verified 2026-08-13.

### Decisions (D1-D8)

- **D1 data model**: additive `kind` column on indicators ('ip' default,
  'domain'), value stays in the existing `ip` column (documented as "the
  indicator value"; avoids a table rebuild and every UNIQUE/index keeps
  working). Netblock-overlap votes and the geo heatmap gate on kind='ip'.
- **D2 serving**: new URLs `/feeds/domains/{high,medium,low,all}.{txt,csv,json}`.
  The existing IP URLs must NEVER emit a domain (regression test: a
  FortiGate address feed fed a hostname errors the whole import). Tiers
  cumulative, same as IPs.
- **D3 scoring**: same effective-votes engine; overlap pairs already work
  per indicator row so mixed feeds are fine; run natural breaks PER KIND
  (domain vote distribution will differ wildly from IPs; shared breaks
  would let one population set the other's tier lines). Two stored
  break pairs (settings keys tier_breaks / tier_breaks_domains).
- **D4 safety (the hard one)**: domain known-good floor. Shipped minimal
  core allowlist (major OS/update/CDN/mail infra), config
  `safety.known_good_domains` for operator additions (their own domains!),
  reject invalid/reserved (.test .example .invalid .localhost, bare TLDs),
  IDNA-normalize punycode before dedupe. Start small and curated, not a
  Tranco top-N dependency.
- **D5 sources at launch** (all probed live, keyless):
  - `urlhaus_hostfile` https://urlhaus.abuse.ch/downloads/hostfile/
    (malware distribution domains, hosts-file format, updated multiple
    times daily; NOT key-walled unlike other abuse.ch exports)
  - `openphish_community` https://openphish.com/feed.txt (phishing URLs;
    extract registrable domain)
  - `hagezi_threat_intel` https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domain/threat-intelligence.txt
    (malware/cryptojacking/scam/spam/phishing/C2 domains, the community-
    standard Threat Intelligence list; keyless, actively maintained)
  - `joewein_dom_bl` https://www.joewein.net/dl/bl/dom-bl.txt (spam/419;
    default OFF — spam-centric, low volume, no embedded freshness header)
- **D6 whitelist**: exact-domain entries + wildcard (`*.example.com`);
  matcher extension mirrors the CIDR pattern. Tier scopes work as-is.
- **D7 release**: v2.0.0, single release after the whole path is tested;
  build order: schema -> feed.indicator_kind plumbing -> parser (domain +
  hosts-file formats) -> per-kind breaks -> serving/exports -> safety ->
  whitelist -> dashboard -> feeds -> docs/site.
- **D8 parsing**: feeds DECLARE their kind (new plumbing field
  `indicator_kind` on FeedSource, default 'ip'); domain extraction only
  runs for domain feeds. Never sniff domains out of IP feeds (comments and
  URLs in feed headers would pollute the corpus).

### UI decisions ratified 2026-08-14 (mockups reviewed by the maintainer)

- **D2 revised, feed URLs**: the card section becomes a FEED MATRIX: rows =
  tiers (High/Medium/Everything), columns = kind (IP feeds / Domain feeds),
  each cell = URL + inline count + Copy. The stat-tile row is RETIRED
  (counts moved inline; page gets shorter despite the second kind). Below
  720px each matrix row collapses to a tier group with the two kinds
  stacked as labeled lines; URLs ellipsize from the LEFT so the tail stays
  readable; counts compact (42.4k).
- **D9, feeds management**: ONE table, kind-grouped with slim group header
  rows (green IP / purple domain, each with feed + indicator counts).
  (Changed 2026-12-28, maintainer: switched-off feeds fold at the end of each
  group, "N more feeds you can turn on" apart from "Retired". People need to
  be shown new things, so Lists, Guide and Feeds all point at the first one;
  don't bury it. Live feeds and feeds awaiting review never fold.)
  Telemetry (Entries/Unique/First/New/twin) computed WITHIN KIND — cross-
  kind overlap is structurally zero, so mixed-roster uniqueness would be
  meaningless flattery. Long scroll, NO collapse (monitoring surface: a
  collapsed group is where a feed rots unseen); within each group,
  error/stale/degraded rows float above healthy ones ("problems float").
  Add-feed + upload forms gain an IP/Domain kind select. Overlap map
  renders as two blocks (IP map + domain map) in the same disclosure.
  "IPs" column header becomes "Entries". Lookup box accepts domains.
- **D10, TLD panel**: new collapsed <details> at the bottom (geo-panel
  pattern: lazy fetch on expand, cached): "problematic TLDs" for the
  domain corpus. Form: RANKED HORIZONTAL BARS (top ~15 + honest "other"
  row), NOT a pie — TLD abuse is heavily skewed and pies fail on long
  tails; matches the geo panel's map+ranked-list precedent. v1 ranks by
  raw blocked-domain count; tier-weighted ranking is a possible follow-up.
  Optional small top-5 donut beside the bars only if visual variety is
  wanted; bars carry the data. Endpoint: /api/domains/tlds.

### Ratified (maintainer, 2026-08-15) ← replaces "Still to ratify"

1. Domain feeds default-enabled: urlhaus_hostfile + openphish_community +
   hagezi_threat_intel ON (keyless = the product promise); joewein_dom_bl
   OFF (spam-centric, low volume, no embedded freshness header).
2. Single v2.0.0 release after the whole path is tested, per D7.
3. TLD panel: plain ranked bars (recommended, no top-5 donut; bars carry the
   data, matches geo-panel precedent).

Roster stays open for curation: the maintainer ratifies new sources one at
a time; keep blocklist-source research additive rather than fixing a
walled list.

### Ratified (maintainer, 2026-08-15) — domain roster expansion

Community-grounded (Firebog ticked tier, live-probed keyless):

1. `phishing_army` ON — the extended blocklist (~156k, 6h updates, CC BY-NC
   4.0, non-commercial). Aggregates PhishTank + urlscan.io + Phishunt + OpenPhish +
   CERT.PL, with upstream FP-scrubbing against curated whitelists.
2. `hagezi_fake` OFF — ratified ON, then live-measured 100% contained in
   TIF mini (0% unique, twin-flagged; TIF aggregates hagezi's own Fake
   list). Same-publisher agreement isn't independent evidence, so it ships
   disabled; kept as an opt-in for TIF-less setups.
3. `cert_pl` OFF — highest provenance (national CERT, hourly) but an
   UPSTREAM of phishing_army: enabling both twin-flags it as ~100%
   contained. Opt-in for operators preferring the primary source.
4. `threatview_domains` OFF — ~500k aggregator-of-aggregators; opt-in.

Probed and rejected: red.flag.domains (French-only relevance), DigitalSide
(host down), botvrij (dead file), urlhaus-filter (repackaged urlhaus),
Spam404/quidsup/DandelionSprout (small hobbyist lists largely inside
hagezi TIF + phishing_army; CyberHost was rejected here too, then
reversed by measurement, see below). FortiGate operators: external-resource
caps (~131k entries on mid-range) mean the DNS filter should point at
domains/medium or high, not Everything — noted in the dashboard how-to.

### Ratified (maintainer, 2026-10-30) — `cyberhost` ON (PR #15)

The 2026-08-15 rejection ("largely inside hagezi TIF + phishing_army") did
not survive a live measurement on a copy of the prod corpus: overlap
against the enabled domain roster is 0.027-0.057 at registrable level
(phishtank vs phishing_army, for scale, is 0.876). It is the first
genuinely independent domain witness the roster has had, and enabling it
took domain HIGH from 1 entry to 1,240 by corroboration alone; IP tiers
were byte-identical. Not listed in `authoritative_domain_feeds`: its
single-source entries (~90k) sit at Low and nothing is blocked on its
word alone. Don't promote it without the drb_ra_c2-style evidence bar.

- https://lists.cyberhost.uk/malware_domains_only.txt, ~94k domains per
  pull (~51k new registrable domains; 52% of entries are host-level),
  hourly with ETag (publisher asks for a 1-6 h re-pull). Hand-curated,
  single maintainer, about half the entries carry a citation URL.
- CC BY-SA 4.0: attribution lives under "Feed attribution" in README.md.
  Polled at runtime only; never vendor a copy into the repo, image or
  fixtures.
- `catalog_version` 2: catalog installs receive it as pending review
  unless the operator turned auto-add on.
- Everything/Low domain lists grow by ~90k, which pushes harder against
  the FortiGate ~131k cap above and the UniFi 50k `max_entries` cap
  (truncates strongest-first with a warning).
- Open follow-up (scoring layer, not a feed change): no public-suffix
  logic, so `login.foo.com` and `foo.com` are separate rows (only `www.`
  is folded). Scored at registrable level the feed would promote ~10.9k
  instead of 1,240; collapsing rows also moves whitelist matching and the
  FortiGate export semantics, which is why it was kept out of PR #15.

### UniFi push integration (v2.1.0, LIVE-VERIFIED on a real UDM SE 2026-08-15)

UniFi gateways (UDM/UDM Pro/UDM SE) cannot poll a blocklist URL (open
feature request for years), so `pusher_unifi.py` PUSHES via the gateway's
local Network API after every refresh (hooked in pipeline.run_refresh AND
the whitelist-triggered background export worker behind push_ready, all
guarded so a push failure never breaks anything; one-shot: `--push-unifi`).
Two arms, both live-verified against real UniFi OS:

- IP arm: firewall groups `{prefix}-{tier}-1..N` (address-group), chunked
  at 5k (UniFi caps ~10k/group). Verified: 3,082 high-tier IPs, one group.
- Domain arm (optional, off by default): Domain-type network lists
  `{prefix}-dom-{tier}-1..N` (group_type domain-group) through the SAME
  /rest/firewallgroup API — works on base firmware, NO CyberSecure needed.
  Verified: 41 high-tier domains created first try. (A content-filtering
  v2-API version existed for a few hours; replaced — CyberSecure-gated and
  undocumented.)

Shared mechanics: login via /api/auth/login with UNIFI_USER/UNIFI_PASSWORD
env (write-only via the dashboard panel, feed-API-key mechanics; CSRF token
echoed + rotated), stale groups EMPTIED not deleted (in-use groups refuse
deletion) with stale detection scoped per group_type (the arms share the
name prefix and must not clean each other), default tier high (fits one
group/one policy — the panel warns on dropdown change that other tiers
shard into multiple lists needing multiple policy references), hard
max_entries cap with strongest-kept truncation, IPv4 only on the IP arm.
The operator creates the Block policies in UniFi referencing the lists;
the pusher never touches policies. Managed from the dashboard's collapsed
"UniFi integration" panel (Test connection = read-only login+list).

### v2.0.0 build state (2026-08-15, shipped)

The whole D1-D10 path is implemented, tested (269 green), live-verified
against the real roster (114k IPs + 167k domains), and released as v2.0.0.
Things that CHANGED vs. the design above, for whoever reads it later:

- **Hagezi URL + variant (PENDING ALEX RE-RATIFICATION)**: the ratified URL
  (domain/threat-intelligence.txt) 404s; the list lives at
  wildcard/tif*-onlydomains.txt. Live sizes 2026-08-15: full 2.0M entries,
  medium 386k, mini 167k. Shipped default = **mini** on deployment-envelope
  grounds (full/medium would dwarf the IP corpus and strain the 2 GB
  rescore path). Operators can repoint the URL from the dashboard.
- Serving commit c484cd6 had only added queries, not routes — the actual
  /feeds/domains/* routes, kind-split on-disk exports
  (*_confidence_domains.*), and /api/domains/tlds landed later (23925f7).
- **indicator_kind was dead at the feeds persistence layer** (never
  read/written by _row_to_feed/seed/add_feed/sync): every DB-loaded feed
  came back kind='ip'. Fixed in e3d497d; kind is PLUMBING for
  sync_default_feeds, which self-heals DBs that seeded domain feeds as ip.
- A 4-agent adversarial pass (b02bf50) found and fixed 20 issues; the big
  ones: stdlib IDNA2003 eszett-folding blocked the WRONG domain (now
  IDNA2008/UTS46 via the idna package, a pinned direct dep);
  multi-hostname hosts lines parsed as empty; ambiguous shapes (01.2.3.4,
  1.2.3.4.5) could flip a row's kind between serving surfaces (all-numeric
  TLDs now rejected, bulk upsert never flips kind); one global wildcard
  whitelist entry made /api/indicators materialize the full table per
  keystroke; scorer roster fingerprints were shared across kinds (IP churn
  silently moved domain tier lines — now per-kind with 25% tolerance).
- Deliberately NOT fixed: *.co.uk-style public-suffix wildcards and
  0.0.0.0/0 are accepted in the whitelist (no-PSL is ratified D4; the
  whitelist is the operator's own gun). Rescore peak memory ~200 MB at
  280k rows: acceptable, revisit if the corpus grows.

## v2.2.0: ops pulse row + 429 retry

- Stat cards returned as the "ops pulse" row: feeds-healthy (amber + names
  the first problem feed), last-refresh age (amber when overdue 2x
  interval), new-in-24h split by kind, overrides (zero state reads "pure
  feed consensus"), UniFi push status (renders ONLY when push is
  configured). Deliberately carries no corpus sizes: the matrix owns those,
  which is why the original tiles were retired.
- 429 is now retried honoring Retry-After (capped at 120s;
  _RETRY_AFTER_CAP). GitHub raw rate-limits per source IP and refresh
  bursts across several raw.githubusercontent feeds tripped it hourly on
  prod (hagezi). Other 4xx still fail immediately.
- Dashboard how-to now covers WHERE the FortiGate domain connector gets
  used (DNS Filter profile, Threat Feeds category group) and the External
  IP Block Lists bonus: Alex had to ask, nobody else should.

## v2.3.x (RFC domain labels, honest refresh state; 299 tests)

- **v2.3.0** tightened the domain-label regex to RFC 952/1123 (no
  underscore-tolerant octets sneaking into UniFi DNS lists), aligned the
  UniFi domain arm so it emits the same `firewall_value` the IP arm uses
  (a FortiGate/UDM hostname that isn't a valid label surfaces as a
  degraded/error row instead of silently importing), and strips path
  components from coerced hosts so a URL fed to a host feeder loses its
  `/path`.
- **v2.3.1** made the dashboard's Last-refresh card honest: it reports the
  real refresh outcome (rejected / errored / succeeded) instead of the
  optimistically green state that the old layout could show while a feed
  had just failed. Per-feed refresh errors now surface in the feed rows
  (a rejected refresh says so), and feeds that the operator reordered are
  flagged rather than silently re-sorted.
- Backup pruning (54a524d) now keys on the timestamped filename, not
  `os.path.getmtime()` — closes the review-checklist item where an NTP
  clock correction could produce a lexicographically-later but actually
  older backup that survived the prune.

## Predictor-scoring layer (v2.4 design; infrastructure live, model parked)

Direction: predict which indicators are about to leave (churn) and which
will come back, so a scoring layer can discount transient noise. The probe
showed there is no aged-out population to train on yet (oldest ~5 days,
gt_30d = 0), so the model is deliberately parked behind `predictor.enabled:
false`. Build the infrastructure first; the model is the last thing, not
the first — no churn labels exist until the log has run some weeks, and
shipping the predictor before then is just an overfit guess.

The gate is the two enabling pieces, both shipped:

- **`retention_days: 14`** bounds indicator eviction. `purge_stale_indicators`
  drops entries older than the window, and whitelisted IPs (exact and
  feed-scoped whitelist entries) are never purged — whitelist is operator
  intent, not feed state. NOTE: CIDR/wildcard whitelist entries are not
  expanded at purge, so an indicator merely *covered* by a whitelisted CIDR
  can still be purged; serve-time filtering still excludes it — this governs
  row retention only. The refresh path passes `db.get_whitelist_map()` so a
  whitelisted IP never ages out.
- **`sightings` churn log** is the leave/return ground truth — **TRANSITION
  format since v2.4.9**. The original per-tick full-presence snapshots wrote
  ~50M rows/day (~10 GB/day of DB + backups to match) and nearly filled the
  prod disk in two days; they also diffed `get_source_ips` (indicator_sources
  = add-only attribution that never shrinks), so leaves were unobservable
  anyway. Now: `FeedIngestor.ingested_values` captures each clean fetch's
  ACTUAL post-filter values; `run_refresh` passes them to
  `db.update_source_sightings(source, values, tick)`, which diffs against
  `source_state` (per-source membership, bounded by the live corpus) and
  writes ONLY arrivals (present=1) / leaves (present=0). Unchanged refetches
  and not-modified/errored fetches write nothing (no fake mass-leaves).
  First observation seeds state with NO events (a baseline is a censoring
  boundary, not churn). `detect_leaves` reads transitions directly. The
  v2.4.9 schema migration DROPs old-format rows (a row-wise DELETE would
  balloon the WAL on an already-full disk), VACUUMs once to shrink the file
  (else freed pages keep inflating every backup), and stamps
  settings.sightings_format — one-time, self-healing for every deployment
  that pulled 2.4.2-2.4.8.

Training signal (leave then return within window) only exists once the log
has accumulated measurable churn — weeks out. The prediction remains
vehicle-specific: per-kind natural breaks (tier_breaks / tier_breaks_domains)
carry over from the domain work; a LightGBM recurrence model runs dark until
the backtest on real accumulated churn passes. Open infra debt: the
sightings ring-window prune (vs. unbounded growth) and indicator eviction
both roll on retention; the backup-prune by timestamped filename (54a524d)
already avoids the mtime NTP edge.

### Backtest passed + serving wired (2026-09-16)

The Task 9 backtest ran on the real 27-day log for the first time and PASSED:
AUROC 0.862 vs 0.776 source-count baseline vs 0.500 random, time-disjoint
split with a Sep-01 embargo (289k leave→return positive labels; ~40% return
rate — 10x past the readiness bar). Recall@10pct edge is thin (0.194 vs 0.182)
and the trainer's documented anachronism mildly inflates, so the model is a
within-tier ranking nudge to enable-small-and-watch, not to lean on.

Operationalized the SERVING side (previously only the consumption half existed —
`scorer.py` read `predictive_score`, nothing wrote it, and `predict_and_store`
was called nowhere):

- **`predict_pass.py`** — offline pass, mirrors `train_predictor.py`. Scores
  every `kind='ip'` indicator via `Predictor.score_many` (one feature build +
  one batch predict) and writes `metadata.predictive_score` in chunked
  `json_patch` transactions. Decoupled from `predictor.enabled` on purpose:
  it populates the field whenever a model file exists (so you can score-then-
  verify BEFORE flipping the switch); `enabled` gates only whether the scorer
  consumes it. Runs against the LIVE DB — WAL + chunked commits + `busy_timeout`
  keep it from blocking refresh.
- **Train/serve skew fix**: `Predictor.builder` now excludes the same
  `churn_log_exclude` feeds `train_predictor.build_dataset` drops. Without it,
  serving fed the model transitions the labels never saw, silently invalidating
  the certified backtest.
- **Offline-only, image stays dark**: numpy/lightgbm are in `requirements-dev`,
  never `requirements.txt`. `Dockerfile.predictor` layers them (+ libgomp1) onto
  the app image as a TOOLS image; `scripts/predictor.sh {train|predict|both}`
  runs it in a throwaway container against the data volume (mem-capped), for
  cron. The serving image never grows the ML deps or their CVE surface.
- **CI note**: the predictor/backtest tests never ran in CI before — the v2.4.13
  tag predates the predictor commits and CI only fires on version tags. Adding
  numpy/lightgbm to `requirements-dev` is what lets them run from the next
  release on. `test_predict_pass` gates its ML path on `importorskip`.
- **ENABLED (v2.4.15, 2026-09-17)**: `predictor.enabled: true`,
  `predictor_weight: 0.10` (~9% of the normalized score). After a week of clean
  daily predict passes (438k→457k IPs scored, distribution stable at
  0.17/0.70/0.99), the factor now shifts within-tier ranking. Tiers are still
  pure vote math (effective_votes), so this reorders inside a tier and never
  moves an IP between High/Medium/Low. At the time a config-only scoring change
  did NOT move the rescore gate, so the roll was followed by a forced recalc
  (POST /api/recalculate-scores). Fixed in v2.4.19 — the gate now hashes the
  scoring config, so no forced recalc is needed after a scoring-config edit.
- **Lock-hardening (v2.4.16, 2026-09-21)**: the daily predict pass crashed once
  on `sqlite3.OperationalError: database is locked` — at ~552k IPs a live
  rescore holds the single WAL writer lock longer than Database's 5s
  busy_timeout, so a `_write_chunks` chunk timed out. Fixed: the write path now
  sets a 120s per-connection busy_timeout and retries a chunk on lock (chunks
  are atomic, so a retry re-applies idempotently). If this recurs, the corpus
  has grown enough that the rescore itself needs attention, not the timeout.
- **honeydb_bad_hosts added to churn_log_exclude (v2.4.17, 2026-09-22)**: profiling
  the corpus growth found honeydb is a 24h-window wholesale-rotator (11.8k members
  but 222k distinct IPs touched in 7d = 18.8x rotation) contributing 24% of all
  predictor leave→return positives — rotation artifacts, not recidivism (same
  pathology as cins_army). A same-snapshot comparison backtest confirmed excluding
  it SHARPENS the model: lift over the source_count baseline grew +0.108 → +0.149,
  recall-lift doubled, and training went 58→236 rounds (real signal to learn once
  the noise is gone). The growth itself was benign — a real arrival surge (09-14→18,
  ~40k new IPs/day vs ~10k baseline) already receding; eviction is healthy (0 IPs
  past the 14d window); box cap raised 2g→3g for headroom.
- **Static (uploaded) feeds excluded from the predictor (v2.4.18, 2026-09-22)**:
  a `local_file=True` feed is re-read from an operator upload, not fetched from a
  changing source, so it has no organic churn — its only "transitions" are
  re-uploads (operator edits, not recidivism). `Database.local_file_feed_names()`
  is unioned into the exclusion set at BOTH read paths — `train_predictor.build_dataset`
  and `Predictor.builder` — so uploads drop from labels and features identically
  (same set, or train/serve skew reopens). This is by feed *shape* (local_file),
  NOT the `custom` threat-*category*: an operator-added REMOTE feed is categorized
  custom but does churn and stays predictable. Preventive — the only custom feed on
  prod (`custom_honeypot`) is disabled, so the live model is unchanged; a no-op
  backtest wasn't run. Logging path (run_refresh) is left keyed on churn_log_exclude
  names only — static uploads barely churn, so no log-bloat reason to touch it.

### Ratified (maintainer, 2026-08-20) — go direct to primaries, not aggregates

Direction: copy the SOURCES of aggregate lists (romainmarcoux malicious-domains/
malicious-ip reviewed as the trigger), never the aggregates themselves —
primary provenance feeds the votes engine real independence and can qualify
as authoritative. Live-probed and shipped in v2.4.7:

1. `drb_ra_c2` ON — drb-ra C2IntelFeeds, Cobalt Strike/C2 domains
   (30day-filter-abused variant: excludes legit fronted/CDN domains). ~100
   entries but a threat class nothing else in the roster covers. CSV via
   `drb_ra_domains` scraper. Future authoritative candidate after live obs.
2. `phishunt` ON — keyless live phishing URLs (~700). Upstream of
   phishing_army; same freshness rationale as openphish.
3. `phishtank_online_valid` OFF — **keyless after all** (older "key-walled"
   notes are stale; online-valid.csv downloads publicly, follow redirects).
   ~70k verified+online phishing URLs via `phishtank_urls` scraper. OFF per
   the cert_pl precedent (upstream of phishing_army, twin-flags).
4. `bsdly_traplist` ON — Peter Hansteen's greytrap (~600 IPs, hourly),
   genuinely independent trap-caught senders.

Probed and rejected this pass: digitalside (still down), red.flag.domains
(re-affirmed: French TLDs), ut1-fr (tarball format + French focus),
malwarebytes (no discoverable public URL), duggytuxy (no stable raw URLs,
FR/BE focus), projecthoneypot (membership-walled), stamparm/ipsum +
romainmarcoux full-* (aggregators — the very thing this ratification avoids).
Zero-code option for later: subscribe the OTX account to romainmarcoux's
AlienVault pulses (banking/dropbox/googledocs/microsoft/paypal phishtank,
phishing-scam) — they'd flow through the existing otx_pulses scraper.

## v2.4.19: fixes from the 2026-09-22 full review

A three-reviewer pass (security / architecture / usability), every
high-impact claim re-verified against code before acting. Shipped:

- **Safety filter supernet bypass** (`safety.py`): `is_private` on a network
  needs BOTH ends private, so `10.0.0.0/7` etc. passed. Now: overlap against
  explicit IANA special-purpose v4+v6 registries, a prefix floor (default /10 —
  the widest legit prod entries are /12; /16 would have dropped Spamhaus DROP
  blocks), and `purge_unsafe_indicators` re-applies the filter to the store on
  every refresh. Prod had 0 stored offenders.
- **Credential exfiltration** (`credentials.py`, new): `auth_env` was taken
  verbatim, so a feed could name `UNIFI_PASSWORD`/`DASHBOARD_PASSWORD` and send
  it anywhere, or name `HTTPS_PROXY` and poison every request. KeyPolicy: keys
  are shipped vars or `TFM_FEED_*` only; shipped keys bound to their shipped
  host; no key crosses a redirect origin; OTX `next` must stay on-origin; `.env`
  can't set proxy/TLS/interpreter/dashboard vars. Ingestor fails closed without
  a roster. UniFi: host change clears the saved login; site id validated.
- **Retention was a no-op for ETag feeds**: a 304 touched every IP a feed EVER
  listed (add-only attribution). Now touches `source_state` (true current
  membership), attribution fallback only for never-seeded feeds. Expect a
  one-time purge wave ~14 days after rollout. This corrects the 2026-09-22
  growth profile's "eviction is healthy" — that reading was the bug's symptom.
- **Disabled feeds kept voting**; the scorer now ignores them.
- **Rescore gate** = `pipeline.scoring_input_key`: corpus counts + max(rowid)
  per table + a hash of scoring config, predictor state/model mtime, the feed
  catalog (weight/enabled/type), the whitelist, and a predict-pass stamp. The
  "config-only scoring change needs a forced recalc" gotcha is gone.
- **Predictor inert without a model file** (`scorer.predictor_live`). The
  v2.4.15 enable had turned it on for every install; fresh installs paid a ~9%
  renormalization for nothing. `predictor.sh` now rebuilds the tools image
  whenever the app image changes (label `tfm.app_image_id`).
- **Published-image auth**: setting both `DASHBOARD_USER`/`DASHBOARD_PASSWORD`
  enables auth (config is baked in, so pull-image users had no way before);
  constant-time byte compare of both fields. Compose has an optional,
  commented-out config mount (a missing file would become a directory).
- Shrink guard (collapsed fetch held out of the churn log, accepted after 3),
  loud logging where scoring used to fail open silently, atomic export writes,
  CIDR-correct on-disk CSV, capped reads on every fetch path, `_lan_ip` via the
  default route (the host-coupled test now passes), push/PR CI workflow, and a
  test that the two dependency pin lists agree.

**Test-isolation traps hit this release** (don't repeat): reading
`core.config` in a test lazily INITIALIZES core from the repo's real
config.yaml + `./data` DB and leaks into every later test (it once wrote test
data into a developer's local `data/` and did live feed fetches) — patch a
seam (`auth._dashboard_config`) instead. The csrf fixture must restore
`DASHBOARD_*` at teardown. Tests using `dashboard.db` must sit ABOVE the
module-reloading csrf tests in `test_dashboard_feeds.py`.

**Still open from the review (tracked for v2.5.0)**: Host-header allowlist
(`TrustedHostMiddleware`) against DNS rebinding; SSRF resolve-then-connect
gap (pin the checked address); request-body size cap before auth; grant
domain authority by seeded feed + URL, not name; `.env` temp-file mode 0600
at creation; runtime user owning only `data/` + `output/`; cached, ETag'd
feed bodies (a `/feeds/low.txt` poll peaks ~1.6 GB); a single writer lock
plus a chunked, changed-rows-only rescore; the predictor training-population
leakage (evicted IPs read `source_count=0` — re-backtest before quoting AUROC
externally); `?limit=N` on served feeds. Usability items (High-vs-Medium
recommendation conflict, FP-default whitelist reason, add-feed overwrite,
pulse-row false green / double-counted "new in 24h") also queued.

## v2.5.0 "Flytrap" (branch release/2.5.0; "the release that gets us noticed")

Work happens on `release/2.5.0` until tested; main stays the released
version (maintainer's call, 2026-09-23). Positioning: **the open-source
MineMeld replacement** (README + site lead with it; MineMeld hosted EOL
2021-08-01, archived 2023-03). What landed, with the decisions behind it:

- **Vote grace, 3 days (maintainer-ratified after measurement)**: a feed's vote
  lasts while it lists an indicator and `scoring.vote_grace_days` after
  (`source_left`, pruned before every rescore; `source_seeded` marks
  baselines). Prod snapshot: hard cut IP HIGH 36.8k -> 5.0k (rejected: most
  feeds are short windows, cross-day corroboration is real); 3d -> ~10.7k at
  rollout, 10.7-17k steady. The HIGH drop at rollout is the fix working.
- **Predictor leak fixed**: point-in-time features (`live_source_count`, first
  seen as of T, density excluding self), corpus-at-T population, IPs only.
  Honest AUROC **0.82** (was quoted 0.86-0.88; baseline 0.737 -> 0.598). Old
  models are refused by feature name: run `scripts/predictor.sh both` right
  after rolling 2.5.0.
- **CrowdSec both ways** (`crowdsec.py`): publish = generation-swapped ban
  decisions (post new, then expire old by scenario; never a gap), 24h
  duration, re-published at half-duration even on the skip-rescore path;
  pull = `crowdsec_local/community/lists` split by origin, own decisions
  excluded server- AND client-side. LAPI treated like the UniFi gateway
  (SSRF-exempt for that host only, creds bound + cleared on host change).
  Live-verified against CrowdSec 1.8.1 (`tests/test_crowdsec_live.py`,
  opt-in via TFM_CS_*). Never publish into a honeypot's CrowdSec.
- **TAXII 2.1** (`taxii.py`, read-only, 6 collections = the 6 feed URLs, same
  row_included rules, exempt from the host check like /feeds). Verified with
  the OASIS taxii2-client + stix2-validator (341k objects, 0 invalid).
  Discovery must use `_feed_base(..., swap_loopback=False)`.
- Also: Host-header allowlist (off until switched on; see below), connect-time SSRF
  pinning, body caps, least-privilege image, lean cached feed serving with
  ETag + `?limit=N`, single heavy-writer lock + changed-rows-only rescore,
  "last polled by" per URL (`polls.py`, no IPs stored), System panel,
  first-run card, masked key dialog, recommend Medium, 409 on duplicate feed
  names.

**Interface redesign (maintainer-ratified 2026-09-23, from 10 mockups)**:
direction 08 "Slate Pro" (icon rail + top bar, block lists as cards) with
direction 10 "Guided" as the first-run view. Mark **A** (side-on chomper on a
stem, red prey in front) everywhere; mark **D** (the chomper eating the red
dots of `203.0.113.7`, RFC 5737 space, never a real IP) for heroes, banner,
site and social card. Geometry lives in `templates/_mark.html`; the jaws are
separate groups so CSS chomps them during a refresh. Decisions that aren't
obvious from the code:
- One page, five hash-routed views (guide/lists/feeds/integrations/system);
  an inline script sets `html[data-view]` before paint so the wrong view
  never flashes, and `reloadPage()` carries the view across in
  sessionStorage (a same-URL+hash navigation is a fragment jump, not a
  reload). The guide is the default until any IP list has been polled.
- No web fonts, CDNs or external images: the dashboard runs air-gapped.
- **Host check is OFF on upgrade and by default** (maintainer): enforcing
  needs the explicit switch (`allowed_hosts_enforce` = "1") or
  `TFM_ALLOWED_HOSTS`. Saving names is separate from enforcing: the guide's
  "Name this server" saves a DNS name (enforce untouched) and
  `/api/host-check/resolve` reports whether it resolves to the address in
  use. A missing flag is off, not "legacy locked" (no release ever saved a
  list before the flag). With auth and the host check both off the app logs
  a DNS-rebinding warning on every start; NO dashboard banner for it
  (maintainer, 2026-09-24).

**TAXII 2.1 as a feed (2.5, `stix_ingest.py` + the `taxii21` scraper)**:
operator adds a collection URL with format `taxii21` (a closed map in
routers/feeds.py; clients never name scrapers). Indicators only (bare SCOs are
context, blocking them takes down victims); only unconditional patterns (AND
binds tighter than OR: a chain with two value comparisons, e.g. IP AND port,
is skipped, never widened; `*_ref.type` annotations are dropped first so
MISP's dst_ref shape works); revoked / expired / `benign` drop out. Every
refresh reads the WHOLE collection (added_after would only see arrivals, so
nothing would ever leave); a read cut short by the page cap FAILS instead of
recording mass leaves. One kind per feed. Verified by a TFM->TAXII->TFM round
trip (tests) and live over HTTP: 24,118 IPs / 81,798 domains, exact match.

**MineMeld claims (research 2026-09-23; Reddit was unreachable, sources are
LIVEcommunity, the archived GitHub repos/issues, blogs)**: we cover its core
job (open feeds -> confidence-tiered EDLs), whitelists, TAXII 2.1 in/out and
non-PAN firewalls. We do NOT cover its most visible job, the O365 and
AWS/Azure/GCP allow-lists (2.6, `ROADMAP.md`), nor DAG push, syslog miners,
TAXII 1.x or per-entry aging of manual lists. Say "replaces MineMeld's
threat-feed pipeline", not a blanket "replaces MineMeld"; the coverage table
in `docs/minemeld.html` is the source of truth for claims. Palo Alto's own
successors are Cortex XSOAR TIM and the EDL Hosting Service: name them
fairly. MineMeld/PAN-OS names are used nominatively, with the
not-affiliated line on the site, README and video end card.

**Database slimming (2.5, measured on a prod backup copy)**: the churn log
moved to `<db>-churn.db`, ATTACHed as `churn` on every connection (queries say
`churn.sightings`). One WITHOUT ROWID b-tree keyed (source, ip, tick), tick as
epoch seconds; no tick index (the prune scans, ~1 s at 6.7M rows). Upgrade
MIGRATES the log (dropping it would leave the predictor unable to retrain for
weeks), drops the duplicate `idx_indicators_ip`, strips the never-read
per-fetch metadata keys, VACUUMs once: 1,858 MB -> 421 MB main + 267 MB churn
in 124 s; backtest on the migrated copy AUROC 0.814 (unchanged). Health-check
start period is 300 s so a watchdog can't kill that first start. The entrypoint's
schema step is `main.py --init-db`: logging configured (the old `python -c`
swallowed INFO), a message BEFORE the long copy, and a static 503 + Retry-After
holding page on the dashboard host/port until the DB is ready. Skipped: a
predictive_score column (metadata is ~25 bytes now; no measured gain).

**External review of the branch (2026-09-24)**, each claim re-checked against
the code. Fixed: a manual re-add or in-place tier change left the feed cache's
`serve_fingerprint` unmoved (now `set_indicator_score` bumps `serve_stamp` in
the same transaction); `HTTP(S)_PROXY`/`ALL_PROXY` bypassed the connect-time
SSRF pin because the pin checked the proxy's address (guarded fetches now pass
`_NO_PROXIES`; installs with `allow_private_feed_urls` keep their proxy);
a 32 KB parametrize id broke Windows. Rejected, don't reopen without new
evidence: "KeyPolicy re-binds a shipped key when the DB URL changes" (the
policy binds to the host declared in config.yaml, and a test covers the
retarget case) and the Host-parsing edge cases (IP-literal and absent Host are
allowed on purpose so an operator can never lock themselves out; `h:80:8080`
is not a valid Host). The rebinding default stays a startup log warning, no
banner. The integrations, DB and serve-path sections of that review had not
arrived when this was written; verify each claim before acting on it.
Grype on the branch head: 162 matches, identical to the first 2.5 build, none
in app dependencies, the only fixable ones in the 3.11 interpreter
(documented in SECURITY.md). Rescan the final image before tagging.

**Released 2026-09-24** (maintainer's go): `release/2.5.0` merged into main
(970a14a), tagged `v2.5.0`, published to Docker Hub as 2.5.0 + latest (amd64 +
arm64); Grype on the final image matched the branch baseline. New 2.5.x work
goes on main. The prod roll is a separate, explicit step: back up,
`git pull` (the compose health-check start period matters for the migration),
`docker compose pull && up -d`, then `scripts/predictor.sh both` at once.

**Test-isolation trap, third time**: core initializes lazily from
./config.yaml + ./data, and `monkeypatch.setattr(core, "db", ...)` READS the old
value (a lazy init). conftest now defaults CONFIG_PATH to a temp config AND
fails the run if anything under data/ changes. In tests, patch
`module.__dict__` via `monkeypatch.setitem`, on the live module (suites purge
and re-import threatfeedme). Never import `threatfeedme.app` bare in a test.

## v2.5.1 (2026-09-24, from the maintainer's post-roll bug hunt)

- **Dashboard sign-in on the System page**: username + salted scrypt hash
  in settings (`auth.AUTH_SETTING`); env DASHBOARD_USER/PASSWORD still win.
  The FIRST password is accepted only on a request that arrived by IP,
  localhost or a saved hostname (a DNS-rebinding page can pass the CSRF
  check with auth off, but not that). Why: the 2.5.0 prod roll recreated the
  container from a shell without the env vars and auth came up silently off.
  Lockout: `main.py --reset-dashboard-auth`. A verified login is cached under
  a per-process key so polling doesn't rerun scrypt.
- **Stall fix**: during a refresh the dashboard serves its last telemetry and
  list counts; the refresh warms both caches before reporting done. Prod
  measurement: rescore contention was ~0.3 s, the post-fetch rebuild 4.3 s,
  so the child-process-per-refresh idea was measured and REJECTED; don't
  revive it without new numbers.
- Per-feed timers (`pipeline.feed_schedule` is the one due-time source for
  scheduler and UI); FortiOS's default UA `curl/7.58.0` labels as FortiGate;
  retrain gate: a model replaces the live one only at hold-out AUC >= 0.70
  (atomic write). Kept at maintainer's call: 15/30-min openphish/dshield
  cadence, weekly retrain.

## v2.5.2 (2026-09-26): bugfix, and where 2.6 starts

- **Sign-in guard bypass closed** (bd3caa6): with no password set, POST
  /api/host-check accepted any names from any request, so a DNS-rebinding
  page could save its own domain, then pass the first-password guard from
  that "saved" name. Until a sign-in exists, the hostname list only changes
  from an IP, localhost or an already-saved name. A "Trust this name" button
  was considered and dropped: it is the same bypass.
- **Main is bugfix-only until the maintainer opens 2.6** (2026-09-25). Every
  open 2.6 decision is in ROADMAP.md, "2.6: decisions waiting on the
  maintainer": the vetted feed shortlist with URLs (ratify one at a time,
  re-probe first), the non-commercial-feed options (recommended: exclude
  those feeds from CrowdSec publish and TAXII), and the UI mockups on the
  maintainer's design canvas. The application lists section above it is
  the agreed 2.6 core; threat-type lists and the list builder are proposals.
- Prod runs 2.7.2 (rolled 2026-11-09, from 2.6.6; no application lists
  switched on yet). cyberhost was Added there by the operator (the 2.6.0
  catalog poll had parked it as pending) and abuse_ch_threatfox, a
  pre-fingerprint seed row sync can't touch, was switched off from the
  dashboard: 25 of 25 enabled feeds healthy. Its dashboard has no sign-in by the maintainer's choice: access
  is segmented at the firewall. Not an open item. The 2.5.0 canary was
  removed 2026-09-26.

## v2.5.3 (2026-09-26): refresh-click lockup

- **Report**: "hit Refresh, the interface locks up, then the browser can't
  connect". The server was never down (a live deployment: no restarts, no
  OOM, 536 MB peak at 605k indicators). The page was: one failed
  /api/refresh/status poll threw out of `pollRefresh` and ended polling for
  good. Typical trigger: a tab left open across an upgrade clicks into the
  `--init-db` 503 holding page or a closed port (container recreate, the
  ~1 s hand-off to `--serve`). Polls now retry with backoff and say so.
  **Only tabs loaded from 2.5.3 on are protected**: an older open tab still
  runs the old code, so reload the dashboard after upgrading.
- **Nothing blocks the event loop**: `upload_feed` parsed/stored inline (a
  5 MB list froze /healthz 1.5 s) and `HostCheckMiddleware` read SQLite on
  the loop; both now run in the threadpool, pinned by tests that assert the
  work is off the loop thread.
- **Refresh/web split considered and rejected again, with numbers**: during a
  forced full rescore the longest write-lock hold was 0.48 s and /healthz
  stayed at 0.05 s, and a split would not have prevented this (an upgrade
  restarts both). Revive only on a memory-capped deployment being OOM-killed
  mid-refresh, or measured dashboard latency during refreshes degrading.
  Still open: Delete feed / Recalculate / UniFi+CrowdSec push clicked
  mid-refresh wait on `jobs.write_lock` for the rest of the rescore.

## v2.5.4 (2026-09-27): hostile QA pass

Four parallel testers (refresh chaos, hostile feed input, auth bypass,
phone layouts) against isolated DB copies; no auth/CSRF bypass found.
Fixed in fb445ca, details in its message. Things to know before touching
these areas again:

- **Refresh UI has one state** (`refreshActive` / `pollActive` in app.js):
  row Refresh buttons are disabled during any run, a page loaded mid-run
  adopts it (`adoptRunningRefresh`), and the post-run reload is skipped
  while a form is dirty or a dialog open (`pageHasUnsavedWork`; an unset
  `<select>` defaults to index 0, not "no option selected"). **2.5.5**:
  only a run the page asked for reloads (`runOwned`); an adopted
  scheduler run offers Reload instead (openphish's 15-min cadence made
  every open dashboard jump to the top), and autofilled
  `username`/`current-password` fields don't count as unsaved work.
- **422s never echo the rejected value** (app.py handler): the default
  put refused API keys back in the response and crashed on `inf`.
- **Feed weight is finite and 0-1** on both add paths; `inf` used to reach
  the scorer and 500 every JSON surface carrying the row.
- **API docs routes are off** (`docs_url/redoc_url/openapi_url=None`).
- **Deliberately not done**: login rate limiting (scrypt throttles already;
  a per-IP lockout behind a reverse proxy locks everyone out), homograph
  URLs shown as Unicode, logo can stay red for a deleted failing feed.
- **QA safety lesson**: a local dev DB copied from a real deployment kept
  its UniFi push ENABLED with real gateway credentials in `data/.env`, and
  a dev server's scheduled refresh pushed a stale High list to the real
  gateway (the deployment's next push overwrote it). Before running any
  server on a copied DB: disable `unifi_integration` / `crowdsec_integration`
  in its settings and keep its `.env` out.

## v2.5.6 (2026-09-30): OTX from a slow network, and a truthful logo

- **OTX failed from a deployment for over a day**: its CDN connected in
  0.1 s but OTX took 18-25 s to send a pulses page's first byte from that
  network (under 2 s elsewhere), so a page now and then crossed the 30 s
  read timeout and failed the whole paged fetch. OTX pages now get
  `_OTX_TIMEOUT = (10, 90)` (connect stays short); its shipped interval is
  6 h.
- **Sync rule changed**: an interval the operator never changed follows a
  new shipped default (row interval == the interval in its seed
  fingerprint). Changed intervals, enabled and weight stay the operator's.
  Decided before the plumbing update, which rewrites the fingerprint.
  **After 2.5.10 (issue #7)**: `enabled` follows the same rule, so a shipped
  deprecation (urlhaus_hostfile, 410 upstream) reaches installs that never
  touched the switch. Weight is still never synced.
- **Logo**: `/api/refresh/status` carries `failing` (enabled feeds whose
  latest fetch failed, from any run); the logo reads it. It used to read
  only the last run, which fetches just the due feeds, so a 15-minute
  OpenPhish run cleared a warning OTX was still earning. This also closes
  2.5.4's "logo can stay red for a deleted failing feed".
- **Scratch-dir lesson**: macOS clears /private/tmp items after a few days.
  It removed a scratch demo's config and DB, and a server started with
  CONFIG_PATH at the missing file fell back to the repo's `./data` DB.
  Recreate a throwaway config before starting a server, and confirm the
  DB file it opened (its mtime moves) is the scratch one.

## v2.5.7 (2026-10-24): full re-review, forty-odd fixes, four features

A six-way review (security, pipeline, ops/docs, frontend, live landing
site, plus a Sophos requirements check) ~10k lines after the last one.
No auth/CSRF/injection/SSRF hole; all 2.4.19 open items closed except the
write_lock waits. Fixed on `release/2.5.7` (coders ran on worktree
branches, merged without conflict; every branch re-reviewed before merge):

- **Pipeline**: a held-back (collapsed) fetch no longer keeps its ETag (a
  304 then touched the OLD membership forever: the feed voted for its
  pre-collapse list and nothing aged out); an accepted collapse followed by
  a refill re-baselines without events (`_regrew_after_collapse`,
  `_RECOVERY_FRACTION` 0.5 — deliberately above the 5% collapse threshold
  so a genuinely smaller list growing isn't mistaken for recovery); a URL
  change and `remove_feed` clear the membership baseline and the shrink-
  guard keys (`SHRINK_STREAK_KEY`/`SHRINK_ACCEPTED_KEY`); feed delete holds
  `jobs.write_lock` across remove+rescore and deletes the upload file;
  `purge_stale_indicators` uses a temp table (a whitelist past 32,766
  entries failed every refresh); a malformed `backup:` block no longer
  kills the scheduler thread; the migration VACUUM is retry-safe via a
  `vacuum_pending` stamp (only for migrations run from 2.5.7 on).
  Residual: a collapse's own leave rows stay in the churn log after a
  refill, so `detect_leaves` lists those IPs as left until their next event.
- **Security**: scrypt checks capped at 4 concurrent (`_SCRYPT_SLOTS`, 503
  beyond, never a lockout); Test-connection errors are fixed categories
  (`_failure_reason`), the raw text was a LAN port oracle; forwarded scheme
  must be http/https; feed url/auth_env/auth_header bounded, header name an
  RFC 7230 token; fetch logs drop query strings; the Talos scraper joined
  the capped-read/no-proxy discipline; the publish workflow takes its
  dispatch input via env and runs tests on 3.11.
- **Features (maintainer's four calls)**: `TFM_TLS_CERT`+`TFM_TLS_KEY` →
  uvicorn TLS (both or neither; no ACME/self-signed generation; health
  probe follows the scheme and `DASHBOARD_PORT`, identical in Dockerfile
  and compose); `?hosts=1` on every list URL (Sophos rejects CIDR lines;
  own cached body + ETag); UniFi trust-on-first-use certificate pin
  (`cert_fingerprint`, `cert_sha256` in the settings block, cleared with
  the host; `POST /api/integrations/unifi/trust-certificate` + panel
  button); `constraints.txt` transitive lock (`pip -c`; starlette pinned
  directly — a clean resolve gave 1.10.0 where the dev venv had 1.7.0;
  regenerate from a clean venv, see the file header).
- **Ops/docs**: `stop_grace_period: 10m`; predictor.sh mounts the app's
  config; `.dockerignore` drops docs/scripts/CLAUDE/ROADMAP; a missing
  config file is an error (no `{}` fallback); README restore steps delete
  `-wal`/`-shm` first and say backups skip `uploads/` and `.env`; rollback
  is documented as safe to **2.4.9+** only (2.4.2-2.4.8 snapshots would be
  re-merged as transitions); SECURITY's proxy guidance (pass the original
  Host or the host check protects nothing); robots.txt; site deploy
  command carries `--restart`.
- **Frontend**: `apiFetch` returns a synthetic `{ok:false,status:0}` on
  network error so every action reports "server isn't answering"; Back to
  the bare URL shows the default view (`tfmDefaultView`); unsaved-work
  check covers `[data-unsaved-scope]` rows with `markSaved` baselines;
  modal focus trap; pulse card and logo consistent after adopted runs.

**The first v2.5.7 tag never published**: CI's test step timed out in
seven UniFi tests. The certificate probe ran on every `login()`, and the
tests' fake session with verify off let `cert_fingerprint` open a REAL
socket to the fake host; on the dev machine that host was the actual
gateway (instant answer, tests green), on the runner it hung 20 s each.
Fixed (probe only with a pin, or `learn=True` from Test connection), the
unpublished tag was deleted and re-created on the fix. Lesson: a unit
test must never be able to reach the network; anything that opens a
socket needs an injectable seam, and "passes locally" is not evidence
when the local network can answer.

**Process notes**: Haiku coders on worktrees with narrow briefs + a full
review of each branch worked; two left features undocumented because the
code wasn't in their checkout (correct: fill in after merge). Test trap:
`auth._stored_cache` keeps another module's saved sign-in for a few
seconds; a fixture that needs auth OFF must `auth._invalidate()` and
reset the module globals (see tests/test_hardening_2_5_7.py). Sophos facts
(SFOS 21.5 help): the feed URL is just "URL" (HTTPS not stated as
required), "Validate server certificate" is an optional checkbox with CA
upload, no CIDR/ranges/IPv6, small XGS poll 24 h+. **2.6 stays separate**:
the application lists + the five enhancement issues start on their own
branch after 2.5.7 ships.

## v2.6.0 (2026-10-30): feed catalog, keyed URLhaus, release check

PR #14 (issues #7-#10), reviewed and fixed before merge (3b3a6de). Decisions
and traps that aren't obvious from the code:

- **Remote feed catalog** (`catalog_sync.py`, `feed_catalog.yaml` on main):
  polled daily, merged with the baked-sync rules. **auto_add defaults OFF**
  (maintainer, 2026-10-30): new entries arrive pending and the top bar shows
  "N new feeds available" beside the release notice (ONE place for things
  waiting on the operator; no toast, no footer badge). The catalog never
  syncs `enabled` or weight on existing rows; it can repoint plumbing of a
  seeded feed the operator never edited (that is how fixes ship). Entries may
  only name key vars config.yaml declares (`_keys_shipped_only`): TFM_FEED_*
  keys may go to any host, so a catalog naming one could exfiltrate it.
- **Editing the catalog**: change entries AND bump `catalog_version` (an
  unchanged version is a silent no-op), and mirror into config.yaml's
  `feeds:` (a test requires the two identical).
- **Startup order**: the baked sync resets seeded plumbing to config.yaml on
  every start, so `reapply_stored` re-applies the last catalog document
  (settings `catalog_applied_doc`) right after it; without that a catalog URL
  fix reverted on every restart.
- **Release check reads the TAGS API**, not /releases/latest: releases ship
  as tags and GitHub Release objects are rare (latest was v2.5.4 while v2.5.10
  was out). Link = `/releases/tag/v<ver>`. Jinja trap: `system.update` is the
  dict's update() method; use `system['update']`.
- **urlhaus_keyed** replaces urlhaus_hostfile (needs URLHAUS_AUTH_KEY, off by
  default, now the authoritative domain source when on). urlhaus_hostfile
  stays in config.yaml DISABLED: sync only switches off feeds still listed,
  so dropping the entry would leave it 410-ing on old installs forever.
- PRIVACY.md now lists both daily GitHub GETs (tags API, raw catalog); both
  switch off with `updates.enabled` / `catalog.enabled`.

## v2.6.1-2.6.6 (2026-10-31 to 2026-11-02)

- 2.6.1 CyberHost ships ON (ratified; CC BY-SA, attributed in README);
  catalog_version 2. 2.6.2 URLhaus keyed export: its header is a COMMENTED
  line. 2.6.3 shared-platform guard (#16, after urlhaus_keyed put github.com
  in the pushed tier and a UniFi gateway blackholed GitHub). 2.6.4
  deterministic UniFi truncation (#20) and the never-block list (#19).
  2.6.5 UniFi policy read-back (#21).
- **2.6.6 review fixes**: never-block now refuses any served RANGE that
  overlaps an entry (rows store the network address + metadata.cidr, so
  callers pass `cidr=` to row_included; the address alone let a /24 through).
  UniFi read-back requires an enabled policy on EVERY filled group (Medium
  shards into 4, Low 10; one policy references one group). Shared-platform
  names stay at LOW however many feeds agree, customer subdomains included
  (they resolve to the platform's shared edge, and Medium is the tier
  firewalls block). Submitted URLs (#17, PR #24) keep scheme+host+path only
  and never reach the public CSV (phishing queries carry victim addresses
  and tokens).
- Two weekend commits (f148b59, 1be8152) carry AI co-author trailers against
  the no-attribution rule; left in history (rewriting main + v2.6.2 needs a
  force-push). Check trailers before pushing.

## v2.7.1 (2026-11-07): application lists were not SSRF-guarded

A review of v2.7.0 (PR #27, application lists) found two holes, both fixed:

- **The connect-time SSRF guard does nothing unless armed.** `_ssrf_guard`
  is thread-local and only `FeedIngestor.fetch_feed` arms it; 2.7.0's
  `applications.fetch` assumed a "process-wide" guard and armed nothing, so
  a list URL could read cloud metadata or a LAN host, and the refresh
  response echoed rejected values back. Any new fetch path outside
  FeedIngestor calls `feed_ingestor.guarded_get(url, allow_private=...)`
  (arms the guard, drops env proxies, streams) and reads the body with
  `_read_capped_bytes(resp, label, max_bytes)`; `allow_private` is
  `safety.allow_private_feed_urls`. SSRF refusals are `UnsafeURLError` and
  oversized bodies `ResponseTooLargeError` (both RuntimeError subclasses),
  so a caller that treats RuntimeError as a bug can record them as status.
  Tests: `test_real_fetch_*` drive the real urllib3 connect with the socket
  stubbed, the pattern for proving a guard without touching the network.
- **The allow-list gate repeated the 2.4.19 supernet bypass**: `is_private`
  on a network needs both ends private, so `172.0.0.0/8` passed. `_net_ok`
  now overlaps `safety._SPECIAL_V4/_V6`, like the threat-side filter.
- Not fixed in 2.7.1 (from the same review): approving a held refresh can
  overwrite a newer served version; `domains.reserved_reason` is not applied
  to app-list domains. (The slow-drip scheduler stall is fixed on 2.7: see
  below.)
- PR #29 (catalog) predates this and needs rebasing onto it: its manifest
  fetch and every catalog list go through the same paths. (Done: carried
  onto `feat/2.7-catalog`, see below.)

## v2.7.2 (2026-11-08): list URL options, URL builder, catalog

Built on the `2.7` branch and shipped as one release, so installs see one
update notice, not one per change (maintainer, 2026-11-07); keep using a
batch branch for future work, main stays the released version. After the
release, the infra-list-watch workflow must run once to publish
`catalog.json` (until then installs say the catalog isn't published yet);
that first run also rewrites the Azure snapshot in the tag-name format, so
expect one all-entries-changed Azure alert.

- **Applications serve strictly what the vendor publishes** (maintainer).
  URL options only select entries; nothing converts a domain into
  addresses or rewrites a wildcard (`wildcards=strip` existed briefly and
  was removed). Vendors move addresses behind names (Microsoft has,
  repeatedly); a derived list goes stale silently. A test pins that every
  option combination is a subset of the stored entries.
- **URL options**: `/feeds` gained `?family=4|6` (unknown params still
  ignored there: a 400 would break firewalls already polling). `/lists`
  takes `kind`, `family`, `hosts`, `wildcards=keep|drop`, `limit`, and an
  unknown option is a 400. `X-Entry-Count` (size before limit) on every
  `.txt` and every `/lists` format. The dashboard's URL builder probes with
  `X-TFM-Probe`, which the routes never record as a poll.
- **List query API (issue #39, shipped in 2.7.3)**: `/lists/index.json`
  (enabled lists with version, checksum, per-kind counts, changed_at) and a
  structured `/lists/<name>.json` (version, checksum, entries, plus
  ipv4/ipv6/domains/urls), for operator-side firewall-object sync scripts
  (#40; allow-list sync never goes into core, the existing block-list
  pushes stay). Unauthenticated like the rest of `/lists/` (maintainer-side
  decision recorded on #39; private lists would be a token feature).
  `checksum` = SHA-256 of the option-less `.txt` body. `entry_version` only
  moves on a real content change: `refresh_list` skips the swap (and the
  0/0 history row) when a refetch is identical. "index" is a reserved list
  name. Field names are a public contract once scripts use them.
- **Catalog page design** is modelled on a reference "source templates"
  page the maintainer chose: vendors listed on the left; per vendor a
  description, a link to the vendor's own docs on what to allow, tabs where
  the vendor publishes categories, a table of lists with entry counts and
  on/off switches. Do not name or link the reference anywhere in the repo.
- **The application-list pass runs on its own thread**
  (`scheduler.start_application_lists_pass`): it used to run inline on the
  scheduler tick before the threat-feed due check, so one vendor dribbling
  bytes under the read timeout could stall every threat-feed refresh, and
  the catalog makes 200+ lists plausible. A tick that finds the previous
  pass still running skips it.
- **No per-region lists** (maintainer): AWS per service across all regions;
  Azure global service tags only (regional would be ~2,900 lists, AWS
  per-region 347). Microsoft 365 keeps its category tabs (not regions).
- Catalog client: `guarded_get` + capped read, failures remembered 5 min,
  `app_catalog.enabled: false` off switch, list URLs must sit beside the
  manifest, follows `safety.allow_private_feed_urls`. Factory deletes the
  files of retired lists (never when a run produced nothing).
- **Catalog factory fixes (2026-11-09)**: the watch step's exit code was
  never recorded (`bash -e` + pipefail ended the step first), so no alert
  issue could open and a failed fetch ran green; the code now comes from
  `PIPESTATUS` and a last step turns the run red on anything but 0 or 1. A
  source that parses to nothing counts as a failed fetch (snapshot kept),
  so a vendor shape change cannot publish emptied lists. Adobe was removed:
  the factory never found a file linked from its page, so it never
  published; re-add it
  only from a file Adobe links on an Adobe host, never from page text.
  Adding a vendor needs no release: edit the two factory scripts on main
  and run the workflow (it runs the scripts from main).
- **Previewing the catalog locally**: build it from snapshots with
  `scripts/build_catalog.py --base-url http://127.0.0.1:<port>/`, serve the
  output with `python -m http.server`, set the scratch DB's
  `app_catalog_url` to the local `catalog/catalog.json`, and allow private
  feed URLs in the scratch config only (the guard refuses 127.0.0.1).

## v2.7.3 (2026-11-16): UniFi push blocked a CDN's shared addresses

Also in 2.7.3: the list query API (#39, above under v2.7.2) and the URL
builder label fix. After a roll, an install with the UniFi push on needs no
action: the first push withdraws the held-back domains.


Report: "the UniFi push manages to block Cloudflare". Cause, measured on the
pushing install: the IP list held no CDN address, but 543 of the 870 pushed
High domains resolved into Cloudflare's proxy ranges (953 distinct shared
addresses). A UniFi domain list in a firewall policy is enforced by the
addresses its names resolve to, so each proxied phishing domain blocked a
shared address and everything else on it. Same mechanism as the 2.6.3 GitHub
outage; the shared-platform guard is name-based and cannot see a domain on
its own name behind a proxy. What changed, and what to keep in mind:

- **Shared CDN edge is part of the IP safety floor** (`safety.SHARED_EDGE`,
  Cloudflare's published v4+v6 ranges, under `protect_known_good`). Checked
  by overlap; the retroactive purge removed 893 such rows (all Low) from the
  measured corpus. `safety.known_good` now takes CIDR ranges as well as
  addresses (a range used to be dropped silently). Other CDNs are not
  shipped: add a vendor only from its own published range file.
- **A domain goes to UniFi only if every address it resolves to would be
  allowed on an IP list** (`resolved_guard.py`, called from
  `UniFiPusher._select`). Held back, each counted apart in the push summary:
  protected addresses (shared edge, known-good, never-block, private or
  reserved, which also stops a listed domain's owner aiming the gateway at
  a LAN address), names that do not resolve, and names not checked inside
  the 90 s lookup budget (fail closed; the cache fills across pushes). On
  the measured tier: 242 pushed, 544 held back, 84 not resolving. The
  selection runs before `jobs.write_lock` so DNS never holds the writer
  lock. The coverage endpoint passes `resolve=False` (a GET starts no
  lookups).
- **Domains: off empties the lists** (`UniFiPusher.withdraw`). Off used to
  skip the domain arm, leaving the last list on the gateway, enforced.
- **Not solved, by nature**: the gateway resolves again later and may get a
  different answer; other shared hosting (parking, website builders) is not
  recognised. If collateral continues, retire the domain arm and point
  UniFi users at a DNS filter on the domain feed URLs; do not grow the
  range list into a CDN inventory.
- **Diagnosing on a live network**: never resolve the pushed domains through
  the LAN resolver; a gateway that snoops DNS for listed names may add
  every answer to its block set. Use a public DoH resolver from the
  workstation (the dry run did) or the lookup cache.
- **Test trap**: suites that purge and re-import the package leave test
  modules holding an older `resolved_guard`; conftest stubs `_lookup` on
  every copy it has seen. A test that needs specific answers patches
  `pu.resolved_guard.__dict__`, the copy its own pusher uses.

### v2.7.4 (2026-11-18): the check behind a DNS filter (found on the 2.7.3 roll)

Two installs that push to one gateway were rolled to 2.7.3 the day it
shipped. Neither sent a CDN-hosted name again, but the lists collapsed (31
of 870 on one, 284 of 1,684 on the other) and the panel blamed "protected
addresses". Measured: both resolve through the gateway, whose own DNS
filter answers threat domains with its block-page address (one address per
family, in the documentation ranges). 11 of 12 Medium-only names, never on
a pushed list, got the same answer, so it does not come from the pushed
list; a public resolver returned real addresses for all of them, mostly not
on a CDN. The dry run behind the 2.7.3 numbers used a public resolver,
which is why it did not show this.

- **A placeholder-only answer is its own verdict** (`resolved_guard.FILTERED`:
  unspecified, loopback, documentation ranges). Still held back, since the
  real addresses are unknown, but counted as `filtered_withheld` and worded
  apart in the panel. A LAN address stays PROTECTED: that one is an attack.
- **Opt-in public resolver** (`domain_check_resolver`: "" | cloudflare |
  google; UniFi panel "Check addresses"). A closed list, never a URL; DNS
  JSON over HTTPS through `guarded_get` and a capped read. Each resolver has
  its own cache (`(source, name)` keys), or a filter's placeholder would
  outlive the switch by hours.
- **A lookup that raises is UNCHECKED, not UNRESOLVED**, and is not cached.
  2.7.3 cached it as a dead name for six hours; with a remote resolver that
  would turn an outage into "nothing resolves". After 24 failures in a row
  the resolver is taken as down for that push (`check_error` in the summary,
  a fixed sentence).
- **Seams**: `_lookup` (system) and `_query` (public); conftest stubs both
  on every module copy. The real functions are `system_lookup` and
  `doh_query`.
- Not known: which gateway feature returns the placeholder, and how the
  gateway enforces a domain list in a firewall policy (the resolved-address
  reading rests on the original outage and a third-party report, not on the
  gateway's internals).
- **Live-server trap**: a server started from the main checkout serves
  templates and static files from the working tree. Switch the checkout
  back to the released commit after working on a branch, or the running
  server pairs old Python with new JavaScript.
- **First real push through a public resolver** (2026-11-18, an install on
  2.7.4 set to Cloudflare): 573 of 1,676 High domains pushed, up from 284
  through its own DNS, no failed lookups, 37 s. A refresh that changes
  nothing skips the push, so addresses are rechecked only when a push
  happens.
- **How other firewalls treat a domain** (each vendor's own documentation,
  read 2026-11-18; the pages are linked from the v2.7.4 release notes). An
  FQDN or domain object in a firewall rule is enforced by resolved address
  on FortiGate, PAN-OS, pfSense, OPNsense, Sophos, MikroTik and Cisco.
  Name-based: FortiGate's Domain Name threat feed (DNS Filter), PAN-OS
  Domain EDLs, Sophos third-party feed domains (the least certain row: it
  rests on a table covering all Sophos threat-feed modules). A FortiGate IP
  feed used in a DNS Filter profile drops the lookup of any name that
  resolves to a listed address, so a shared address on an IP list costs
  more there than in a policy; the dashboard how-to suggests that use.
  Ubiquiti documents neither how a firewall policy matches a domain list
  nor the block address its content filter answers with. README "Where each
  list belongs" carries the table: keep brand claims tied to a vendor page.
- **Release notes**: v2.7.4 has a GitHub Release (it covers 2.7.3). GitHub
  renders a single newline in a release body as a line break, so write one
  line per paragraph or unwrap before `gh release create`.

## v2.7.5: the UniFi domain push is RETIRED (maintainer, 2026-11-18)

Everything above about a UniFi domain arm (2.1.0, 2.6.3, 2.7.3, 2.7.4) is
history. Do not rebuild it, and do not add another guard to it.

- **Why.** The day 2.7.4's public resolver went live on one install, the
  list grew from 284 to 573 names and one of them was a custom domain on a
  static-site host. The gateway blocked that host's four shared addresses
  (a direct connection timed out; the neighbouring address in the same
  block answered), so every site on the host was unreachable. 20 more
  listed names sat on another host's shared address. Third outage of the
  same kind. The maintainer's read, which is right: we were chasing a
  design flaw. A domain list in a firewall policy is enforced by address;
  the set of shared hosts has no end; a pre-push check is a snapshot.
- **The gateway does not let go.** After the list no longer held the name,
  and with no group on the gateway holding the name or the addresses, the
  addresses stayed blocked for the 10+ minutes measured. Releasing them
  takes a change on the gateway (delete the policy, or restart). This is
  why "withdrawn on the next push" was never a real safety property.
- **The gateway refuses an empty domain list**
  (`api.err.FirewallGroupDomainMembersRequired`). 2.7.3's "off empties the
  lists" never worked on hardware: the test fake accepted the request. The
  fake now refuses it. A retired list is set to ONE reserved name,
  `pusher_unifi.DOMAIN_PLACEHOLDER` (`.invalid`, never resolves).
- **What the code does now.** `pusher_unifi` pushes IP lists only; every
  push calls `withdraw("domain-group", "dom-")`, which neutralises leftover
  lists and costs no gateway call when there is nothing to do.
  `resolved_guard.py`, the public-resolver setting, `SafetyFilter.address_reason`
  and the domain selects in the panel are gone, and with them every DNS
  lookup of an indicator (PRIVACY.md lost two paragraphs). A stored
  `domain_tier` is ignored; it only drives the panel's "was retired"
  notice until the operator dismisses it (`dismiss_domain_notice`).
  `/api/integrations/unifi/withheld?kind=domain` answers `retired`.
- **Kept from 2.7.3**: Cloudflare's ranges in the IP safety floor
  (`safety.SHARED_EDGE`), `safety.known_good` taking CIDRs, the list query
  API. Those were right.
- **If UniFi domains are ever wanted again**, the only sound route is a
  name-based one: the gateway's content-filtering block list (the API was
  CyberSecure-gated and undocumented when last tried, 2.1.0), never a
  firewall object. The gateway's own DNS filter already answered most of
  the tier with its block page on the network measured.
- **Lesson for fakes**: a fake that accepts what the real device refuses
  hides the bug the test exists to catch. When a live device rejects a
  request, teach the fake the same refusal in the same change.

## v2.7.6 and 2.7.7 (2026-11-20): a hardening release, then its read-through

2.7.6 (PR #49) was a wide hardening pass: the remote catalog through the
connect-time SSRF guard, the UniFi certificate pin on the socket that
carries the login (`_PinnedCertAdapter`, verified on a real TLS handshake
over loopback, not against a gateway), no env proxies or redirects on UniFi
sessions, CrowdSec credentials cleared on a scheme or TLS downgrade, scrypt
slots on the password change, HTML security headers, and whitelist overlap
for ranges. It was read end to end the same day and 2.7.7 is what that
read-through changed. What to keep in mind:

- **Whitelisting a host removes every listed range that contains it**
  (2.7.6, intended, the never-block rule applied to the whitelist). One
  address inside a listed /16 takes the /16 off the served lists and the
  pushes.
- **The parser cuts a line at `#` or `;` only when the text before it
  already holds an address** (`_extract_ips_from_text`). 2.7.6 cut every
  line, which lost a real entry on a live feed (a network name containing
  `# 39` ahead of the address) and emptied semicolon-separated uploads with
  the address past the first column. Measure a parser change on the live
  roster against the previous release: the 14 keyless IP feeds parse
  identically to 2.7.5 now.
- **IPv6 from plain-text feeds is opt-in** (`include_ipv6` per feed,
  `feeds_settings.ingest_ipv6` for the install). 2.7.6 switched it on for
  every feed; a corpus that had no IPv6 would have gained it and every
  firewall polling a list URL without `?family=4` would have received
  IPv6 lines after an upgrade. The maintainer was told and let opt-in
  stand; TAXII and CrowdSec feeds read IPv6 either way. No way yet to
  change the flag on an existing feed other than adding it again.
- **A suspicious vendor change holds that vendor only.** 2.7.6 skipped
  the whole catalog build and commit on an alert with nothing able to
  accept it, so the first alert would have frozen every vendor.
  `infra_watch.py` now leaves an alerting source at its last good snapshot;
  accepting is a manual run: `gh workflow run infra-list-watch.yml -f
  accept_alert=true` (it accepts whatever every alerting vendor serves at
  that moment, so read the alert issue first). Unchanged snapshots are not
  rewritten, so a quiet day makes no commit.
- **Every published AWS list was IPv6-only from 2.7.2 until 2.7.7.** AWS
  puts IPv4 under `prefixes`; `normalize_aws` read `ipv4_prefixes`, a key
  that does not exist, and the test fixture carried the same wrong key, so
  everything passed. A family that parses to nothing is now a failed
  fetch. The fix makes the AWS source grow by about 150% (10,767 IPv4
  prefixes), which tripped the alert; it was accepted with a manual run
  on 2026-11-20, the day the fix reached main, and the published lists
  carry IPv4 since then for every version. Installs with an AWS list
  switched on get a refresh held for approval (the change threshold),
  which is right.
  Lesson, again: write a vendor fixture from a saved copy of the vendor's
  file, top-level keys included, never from the code that reads it.
- **Retrain after rolling** (`scripts/predictor.sh both`): 2.7.6 changed
  feature values (streak resets, IPv6 country) without changing feature
  names, so the old model is accepted and its scores drift until the
  weekly retrain.
- 2.7.6 refused non-ASCII integration credentials; 2.7.7 takes them again
  (control characters are still refused). Whether Grype ran before the
  v2.7.6 tag is not recorded. Scanned for 2.7.7: the 2.7.7 build and the
  published 2.7.6 and 2.7.5 images are identical match for match (241,
  none in app dependencies; SECURITY.md has the line). The review host
  has no `jq`: summarise Grype's JSON with python3.

### Shared-address guard on pushes (issue #18, `ownership_guard.py`)

- **What it does.** At push time (UniFi and CrowdSec) an address or range
  that overlaps a vendor's own shared front ends is left out: DNS resolvers
  and Cloudflare are built in; Google's own services (its ranges minus the
  ones it rents as Cloud), Microsoft 365, CloudFront and GitHub's
  web/API/pages ranges come from `catalog/ownership_guard.json`, which the
  catalog factory builds from the vendors' own files. Rentable compute
  stays blockable on purpose. No lookup happens during a push.
- **Measured** (bundle built from the published snapshots plus the fixed
  AWS source, against a corpus copy of 223k IPs): 5 vendors, 13.1 million
  addresses, 0.31% of IPv4; it withheld nothing from High or Medium and 92
  addresses from Low. It is insurance: the issue found no outage, only that
  nothing enforced the outcome.
- **A bundle may cover at most 2% of IPv4** (`MAX_V4_COVERAGE`, repeated
  in `build_catalog.py`; a test keeps them equal). The per-prefix floor
  does not stop a few hundred valid ranges from covering everything, and a
  guard that matches everything empties every pushed list with no error.
  Over the cap the app keeps its last good bundle and the factory keeps the
  published file.
- **The bundle is published by the catalog workflow** (first on
  2026-11-20; a fresh fork has none until its own workflow runs). Until an
  install has fetched it, only the built-in ranges are in force, which the
  IP safety floor already refuses. The Integrations status lines say which
  state an install is in (`ownership_guard.status`, no error text), and
  show what a push left out, by vendor.
- **Anything that previews a push builds the guard from config**
  (`OwnershipGuard.from_config(core.config, db=...)`). A pusher left to its
  default guard ignores `safety.ownership_guard`.
- **Open, the maintainer's call:** the guard covers pushes only. Firewalls
  polling the list URLs get the unguarded list, while Cloudflare's ranges
  (2.7.3) are refused on every output. Either the vendor ranges join the
  output filter, or the difference is documented as intended.

## v2.8.4 (2026-12-22): fixes from the review of 2.7.8 to 2.8.3

- **Microsoft 365 service area rename.** Microsoft renamed "Skype" to
  "MicrosoftTeams" on 2026-12-18 with identical entries. The area is part of
  the published list name, so accepting that alert would have deleted 22
  `...-skype-...` lists. `infra_watch.M365_AREA_ALIASES` keeps the original
  name, which also clears the alert. Before any `accept_alert` run, check
  that no list NAME changes, not just the entries; a rename gets an alias.
- **One database path rule** (`core.resolve_db_path`, used by the dashboard
  and the CLI): `TFM_DB_PATH`, a `database.path` the operator changed,
  `TFM_DATA_DIR`, default. The image bakes `TFM_DATA_DIR`, and from 2.7.9 to
  2.8.3 it outranked config.yaml: a container with its own path came up on
  an empty database. Those installs return to the configured file; the start
  log names the other one. An ENV baked in the image must never outrank
  operator config.
- **A row's network comes from `source_cidrs`** (per feed, `_resolve_cidrs`):
  the widest network an enabled feed lists, the bare address when none does.
  Known limit: votes are per row, so a feed listing only a /24 or the bare
  address still counts as a witness for the wider network.
- **Dashboard counts subtract guarded addresses** through indexed prefix
  lookups (`Database.guarded_ips`). Anything new added to `row_included`
  must also be reflected in `_served_counts`, or the page and the URLs
  disagree again.
- **Header health has one rule** (`telemetry.split_feed_health`), used by the
  page and by `/api/refresh/status`. Uploaded lists are exempt from the
  "content unchanged" check.

## v2.8.5 (2026-12-27): enrichment lookup, UniFi list counts

- **`GET /api/lookup/{value}`** (`lookup.py`) answers "would the served lists
  block this?" for a log platform. It goes through `exporter.row_included`,
  so anything added to that rule applies here too. The reply's shape is a
  contract: Graylog pipeline rules copy every returned field onto the
  message, so values are scalars and never null, and an unlisted value
  returns ONLY `query` and `listed`. Adding a field to the unlisted answer
  could fire alerts on clean traffic. Unlisted is a 200, because Graylog
  logs a warning for every other status.
- Looked-up values stay out of the access log
  (`middleware.loggable_access`): each one is an address from the operator's
  own traffic.
- **UniFi lists per tier are a setting** (`list_counts`, 1 to 10; shipped
  counts unchanged). The number never grows by itself: a list enforces
  nothing until the operator gives it its own policy on the gateway.
- Checked against a copy of a real corpus, not against a live Graylog.

## v2.8.6 (2026-12-27): URLhaus export outgrew the feed cap

- `recent.csv` went from 32 MB (October) to 75 MB and every fetch failed on
  the 50 MB cap; entries stayed at their last good state. It is now read
  line by line and only the first URL of each host is kept
  (`_read_urlhaus_urls`), so the ordinary cap applies to what is kept. The
  whole-body cap for other feeds is unchanged.
- The server also closes connections after about 70 seconds and no longer
  compresses the file. `_iter_capped_lines` continues a dropped download with
  Range + If-Range (12 resumes, 600 s, 300 MB; 8 and 300 s until 2.8.7); a file that changed in between
  is read again from its start. A short body is an error, never membership.
- Measured on a live network with the real export: 287,510 lines, two drops,
  140 s, 1,484 domains, 47 MB peak memory.
- **`urlhaus_keyed_small` (maintainer, 2026-12-27)**: `hostfile.txt`, same
  key, 17 KB: active or last 48 h, popular domains left out. 589 domains,
  134 shared with the full feed's last stored membership, so it is an
  alternative for slow links and not a replacement. Off by default, same
  authority as the full feed, no scraper (installs from 2.6 on can take it
  from the catalog). A file or feed we point people at gets explicit
  support: a built-in feed, a README section and a note in the feed's row
  (`feed_metadata.FEED_CHOICES`), never "paste this URL".

## v2.8.7 (2026-12-27): Talos off by default (maintainer)

- The fetch works; the file behind snort.org's form has Last-Modified
  2026-05-13, and the churn log has no change for it. No fresher free copy
  exists that we could find: talosintelligence.com answers 403 (the archive
  has 404 before that), FireHOL's copy is from 2020, GitHub copies from 2024.
  On one live corpus 1,343 of its 1,528 addresses were listed by nobody else.
- `enabled: false` reaches rows that still hold the shipped switch. A row
  seeded before fingerprints existed (NULL `seed_fingerprint`) is never
  synced, so those installs switch it off by hand.
- Health's "content unchanged" date only goes back to when the column was
  added. For the real age of a list, read the source's Last-Modified.

## v2.9.0 (2027-01-01): fixed scoring lines, Quick Block

Merged from `scoring-redesign` and released; the two sections below are its
design record. After the release, and not obvious from the code:

- The 2.9.0 image was published twice: from the tag, then by a manual run of
  the workflow from `main` the same day, to add the ghcr.io mirror. App code is
  identical, but the image's revision is not the tagged commit. A manual run
  overwrites the version tag AND `latest` with whatever is on `main`, so don't
  use one once app code has moved on; bump the version instead.
- The image labels and the check that it starts as Unraid's 99:100 and
  TrueNAS's 568:568 were added after that publish. They first take effect, and
  the check first runs, on the next one.
- The README and site lead with "Block at the edge. Feed your SIEM.";
  this replaces the MineMeld headline from 2.5. The MineMeld page stays.
- The Unraid template (`deploy/unraid/`) leaves out the feed API keys on
  purpose: Unraid passes blank variables as empty strings, which would hide
  keys saved from the dashboard.
- Quick Block's push has no recorded test on a real UniFi gateway or CrowdSec.

## Scoring redesign (shipped in 2.9.0)

Fixed vote thresholds instead of k-means breaks, declared republishers,
weights and false-positive penalties in the vote, and votes that one more
listing can never lower. Measured on a default roster (2026-12-28):

- With k-means, the same feeds and data gave an IP High of 5,627 or 10,113
  depending on the order feeds were switched on. With fixed lines every order
  gives identical tiers. Default 8,088, plus Vetter 9,200, plus Trapline 10,069.
- Vote totals come in clusters of up to ~10,000 IPs (everything listed by the
  same feeds has the same total). A line next to a cluster flips all of it on
  a few points of overlap drift: 2.0 sits on one. 1.33 and 2.1 sit in gaps
  seen on three installs; recheck them before moving a line.
- Tried and rejected: Jaccard overlap (High 15,000 to 19,000 and weaker
  evidence, since a small feed inside a huge one is hardly discounted), and
  flat lineage groups (Spamhaus and DShield are independent although Emerging
  Threats bundles both, so lineage is declared per republisher).
- Entries no feed has listed for longer than the vote grace stay in
  Everything until retention: dropping every zero-vote row would have removed
  49,472 IPs from one install's Everything list. Only entries whose sole
  source is switched off are dropped.
- Third install (28 feeds, 2026-12-28): a 3-point overlap drift flips 25 IPs
  at 1.33 and 833 at 2.1. High 17,421 to about 19,240 and Medium 64,520 to
  about 52,607, before range matches.
- **Never order the vote count by weight.** Tried and reverted: a 5% penalty on
  AbuseIPDB put it last, it stopped discounting the others, and votes rose on
  28,037 entries (735 up a tier). Largest feed first, always.
- The blast radius preview now matches a real switch-on exactly for High and
  Medium (Vetter +1,111/+2,108, Trapline +927/+1,218).
- **Shown on the dashboard** (`tier_rules`, `explain_votes`): the rule on each
  list card, and a per-entry vote breakdown in the whitelist dialog. Both read
  the scorer itself: `_count` and `_tier_and_reason` are the only copies of
  the count and the tier rule, and a test compares the breakdown with a real
  rescore. Change the rule there and the words change with it. Votes are not
  the only way into a tier (trusted curators, `authoritative_ip_feeds`), so
  never show a bare threshold. On 629k entries the first breakdown after a
  rescore took 3 s (overlap plus netblocks, then cached), the next 30 ms.

### Quick Block (shipped in 2.9.0)

- One button that forces pasted IPs onto all three IP lists. The maintainer
  cut a larger design down to this; keep it small.
- Entries live in their own table and are merged in where rows are READ
  (`Database.iter_served_rows` and its siblings), never stored as indicators:
  no votes, no rescore, no churn, and removal is one DELETE. Anything new that
  reads served rows gets them for free; anything that counts or scores the
  feeds must pass `quick=False` or use the `_iter_feed_*` originals.
- They sort first, so an entry cap or `?limit=N` never drops them.
- The default expiry is 24 hours. Pasting an address again extends it and never
  shortens it.
- Safety runs at output too (`quick_block_rows`, then `row_included`): a
  never-block or whitelist entry added later takes an entry off, and Manage
  shows it as held back.
- Pushes run on a worker because `jobs.write_lock` can be held for a whole
  refresh. `quick_block_push_pending` survives a restart and the scheduler
  retries it. Tested against fakes, not a live gateway.
- Dashboard counts add these lines after the count cache, so blocking an
  address does not make the next page load wait for a full recount.

## v2.8.8 (2026-12-27): dead lists, old installs, scoring fixes, new opt-in feeds

- **Dead lists that only answer 304** had no `last_content_change_at`, so the
  frozen-list check could never flag them (`bbcan177`, unchanged since 2021,
  showed healthy). The first date is now the newest `reported_at` for the
  feed, not "now"; a later change of the hash still stamps "now".
- **Rows seeded before fingerprints** (`added_by='seed'`, NULL fingerprint,
  shipped plumbing) are adopted at start: the shipped fingerprint is recorded
  and nothing else moves, so only LATER shipped changes reach them. A row on
  its own URL is still left alone. `add_feed` now also rewrites `added_by`,
  so an override can't be mistaken for one of these.
- **Vetter** (issue #59) is opt-in. Its terms forbid republishing: don't turn
  it on by default without re-reading them. Its free list is cut at 10,000,
  hence `churn_log_exclude`.
- **`threatcluster_domains` / `threatcluster_ips`** are opt-in and read the
  same mixed file (the server ignores a `type` parameter). Not authoritative.
- **Judge a candidate feed against the feeds that ship enabled** (maintainer,
  2026-12-28), not against one live install: the IP half was nearly left out
  because OTX covered it there, and OTX ships off.
- **Three scoring fixes that keep the moving tier lines** (the full redesign
  shipped in 2.9.0):
  - Switched-off feeds are out of the overlap, out of the roster fingerprint
    (switching one is a roster change, so the lines are redrawn) and out of
    the served lists: `row_included` drops an entry when only switched-off
    feeds list it. `_served_counts` subtracts the same rows
    (`disabled_only_rows`), and `serve_fingerprint` includes the set.
  - Overlap is measured on current listings plus the vote grace
    (`get_listing_overlap`), not on attribution history. Measured on a
    2026-11-16 install's data: 331 IPs moved up to High (5,497 to 5,828),
    997 up to Medium, none moved down, domains unchanged. A new install sees
    no change. The dashboard's overlap map still shows history.
  - Lists that can be cut short sort by tier before score
    (`_STRONGEST_FIRST_SQL`).
  - Not solved here: the lines still move when the roster changes. Adding
    Vetter and Trapline to a default install moved High's line from 2.20 to 2.30.
- **Accepting a vendor alert** (Azure and GitHub, 2026-12-28): run
  infra_watch + build_catalog on a copy of `infra-snapshots` first and
  compare the built lists by name and by address space. A 12-21% change in
  entries was ranges being merged; no list lost more than 0.4% of its addresses.

## Domain HIGH is provenance-first (v2.4.6, ratified 2026-08-20)

Live data settled it: domain blocklists aggregate each other, so the
overlap-discounted vote count collapses their consensus toward one witness —
measured on prod, the max domain sat at 1.97 effective votes (3 raw sources)
and NO domain could clear the 2.0 boundary; domain HIGH was structurally
empty. v2.4.4's raw-count witness gate was the wrong fix (it counted
correlated feeds as independent and bypassed require_threat_intel; reworked
in 2.4.5). The ratified model (2.4.6): **who reported a domain is the
signal** — feeds listed in `scoring.high_confidence.authoritative_domain_feeds`
(shipped: urlhaus_hostfile, cert_pl — primary curators, never aggregators)
force HIGH on their own word. The effective-votes witness gate remains as a
secondary path; both honor require_threat_intel; tier-scoped whitelist is the
per-domain FP escape hatch. Live-verified: 459 urlhaus domains in HIGH.

Post-roster-audit refinements (2026-08-20, v2.4.8): **authority is revocable
by evidence** — an authoritative feed whose FP penalty factor drops below
FP_DEGRADED_FACTOR (0.6, the same threshold as the dashboard's "degraded"
badge) loses force-HIGH until the flags clear; keyed on the penalty factor,
not weight, so an operator-pinned low base weight never strips authority.
Rationale: tiers are pure vote math and never see reputation, so without this
the FP self-heal loop couldn't touch provenance-HIGH at all. Also noted from
the audit: the witness gate (>=3 effective votes) is currently SHADOWED by
the 2.0 boundary floor — the boundary is the easier corroboration path to
domain HIGH; this is deliberate layering, don't "fix" it. Open decision:
promotion criteria for drb_ra_c2 into authoritative_domain_feeds (proposed:
~2 weeks live, zero FP flags, stable fetches) — its live C2s currently sit
in low/medium, below urlhaus commodity malware, until promoted.
(Historical gotcha, fixed in v2.4.19: a config-only scoring change used to
leave the rescore gate unmoved and needed a forced recalc via
POST /api/recalculate-scores — there is no dashboard button for it.)

## Prod host: DNS resolver (2026-08-18)

The prod box has ONE working upstream resolver (its subnet gateway);
the second resolver once configured is unreachable from the prod subnet
(every query times out from the box, though it answers from other vantage
points, e.g. a
workstation). With no resolver redundancy, a single dropped UDP:53 query
surfaced as a hard "could not resolve feed host" and flapped random feeds —
seen on `alienVault_otx` and `talos_snort` (different hosts, same DNS error,
so it's the resolver, not the feed). Mitigated with
`dns_opt: ["attempts:3","timeout:2"]` in the box's
`docker-compose.override.yml` (alongside the 1g mem cap), so a dropped lookup
retries the working resolver before failing. This override is box-local, not
in the repo. The generic fetch path already treats `gaierror` as a retryable
`ConnectionError`; scraper paths (Talos) lean on this libc-level retry. Real
fix if it recurs: a genuinely reachable secondary resolver on the subnet.

## Considered and parked: LOLRAMP policy blocker (2026-08-18)

Working theory was a default-deny RMM domain feed from lolrmm.io (317
tools, keyless JSON, verified live): sanction the RMMs the org uses,
serve everything else's domains at a dedicated policy URL for DNS
blocking. Parked because Alex's deployment (and any FortiGate with an
App Control license) does this better at L7 — application signatures
catch RMM protocols regardless of domain/port.

Design notes that survive if revived: this is POLICY not intel — it must
never enter the indicators corpus or the votes engine (corroboration is
meaningless for legitimate tools, FP semantics invert). Separate serving
URL, catalog-with-sanction-toggle UX, Monitor-before-Block guidance,
regex artifacts reduce to static suffixes. Revive triggers: demand from
pfSense/OPNsense/UniFi users (no App Control there), or long-tail RMM
abuse evidence (unsignatured tools are why LOLRMM exists).
