# Threat Feed Me!

**Block at the edge. Feed your SIEM.** An on-prem threat-intelligence
aggregator for enterprise firewalls and SIEMs. Start with **22 free, keyless
feeds** (Spamhaus DROP, DShield/SANS, Emerging Threats, AbuseIPDB, OpenPhish,
ThreatFox and more), or bring API keys and TAXII 2.1 collections from your
preferred threat-intel platforms (OpenCTI, MISP, ISACs, OTX, URLhaus, HoneyDB)
to ingest, dedupe, and score together. One container, under 1 GB RAM, no
accounts needed to start.

![The block lists view](https://raw.githubusercontent.com/alexlinos/threat-feed-me/main/docs/assets/screens/lists.png)

## Quick start

```bash
docker run -d --name threat-feed-me --restart unless-stopped -p 8080:8080 \
  -v threatfeedme-data:/app/data alexlinos/threat-feed-me:latest
```

Open `http://<this-server-ip>:8080`, copy the **Medium** list URL, and paste it
into your firewall. The set-up guide shows when your firewall starts polling.

## What you get

- **High, Medium and Everything lists** for IPs and for domains, using fixed
  independent-vote thresholds so feeds that copy each other never inflate agreement.
- **Quick Block:** paste attacker IPs or CIDR ranges (even defanged or with
  ports) straight onto every IP list and push immediately to CrowdSec or UniFi,
  with optional 24-hour or 7-day expiry.
- **Application allow-lists:** built-in vendor lists for Microsoft 365, AWS,
  Azure, Google, Google Cloud, GitHub, Cloudflare, Fastly, Zoom, Atlassian,
  Okta, Stripe, Oracle Cloud and DigitalOcean, kept separate from threat scoring.
- **Works with** Palo Alto EDL, FortiGate, Cisco, Check Point, Sophos,
  SonicWall, pfSense and OPNsense by URL, plus CrowdSec and UniFi push.
- **Safety rails:** private, reserved and known-good addresses are kept off
  every list, plus Ownership Guard, Never-Block, and scoped whitelists.
- **TAXII 2.1**, CSV and JSON for SIEMs, TIPs and scripts.

## Protect the dashboard

The dashboard has no sign-in until you set one, under **System > Dashboard
sign-in** or with the two variables below. List URLs stay open so firewalls can
poll them, so don't expose the port to the internet.

## Settings

| Variable | What it does |
|---|---|
| `DASHBOARD_USER`, `DASHBOARD_PASSWORD` | Turn on dashboard sign-in (set both) |
| `TFM_ALLOWED_HOSTS` | Hostnames the dashboard answers to, comma-separated |
| `TFM_TLS_CERT`, `TFM_TLS_KEY` | Serve HTTPS with your own certificate (set both) |
| `TZ` | Time zone, default `UTC` |

Keep `/app/data` on a volume: it holds the database, settings and saved keys.

## Tags

- `latest`: the newest release
- `X.Y.Z`: a fixed release, for when you want to choose when to upgrade

Images are built for `linux/amd64` and `linux/arm64`, and run as a non-root user.

## Upgrade

```bash
docker pull alexlinos/threat-feed-me:latest
docker stop -t 600 threat-feed-me   # lets an in-progress refresh finish cleanly
docker rm threat-feed-me
```

Then run the quick start command again. Your data stays on the volume.

## Links

- [Website](https://threatfeedme.app)
- [Coming from MineMeld](https://threatfeedme.app/minemeld.html) · [vs OpenCTI](https://threatfeedme.app/opencti.html) · [Live Radar](https://threatfeedme.app/radar.html)
- [Source and full documentation](https://github.com/alexlinos/threat-feed-me)
- [Compose file](https://github.com/alexlinos/threat-feed-me/blob/main/docker-compose.yml) and [Synology version](https://github.com/alexlinos/threat-feed-me/blob/main/docker-compose.synology.yml)
- [Report a problem](https://github.com/alexlinos/threat-feed-me/issues)

MIT licensed. Each feed keeps its own terms, and some are for non-commercial
use only: see [Feed attribution](https://github.com/alexlinos/threat-feed-me#feed-attribution).
