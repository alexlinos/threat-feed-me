"""Static provenance, license, and attribution metadata for catalog feeds.

Kept in a dedicated Python module rather than extra keys inside
``feed_catalog.yaml`` so existing 2.7.x installs polling ``feed_catalog.yaml``
never encounter unexpected schema keys.
"""

from __future__ import annotations

from typing import Any, Dict

RETIRED_CATALOG_FEEDS: frozenset[str] = frozenset({
    "urlhaus_hostfile",
    "abuse_ch_threatfox",
    "bbcan177",
    "joewein_dom_bl",
})

# Everything the Feeds page files under "Retired": gone upstream, or still
# served but no longer updated. The report still lists the outdated ones.
OUTDATED_FEEDS: frozenset[str] = RETIRED_CATALOG_FEEDS | {"talos_snort"}

REQUIRED_METADATA_FIELDS: tuple[str, ...] = (
    "publisher",
    "homepage",
    "source_type",
    "license",
    "commercial_ok",
    "attribution",
    "summary",
)


def _entry(
    publisher: str,
    homepage: str,
    source_type: str,
    license_name: str,
    commercial_ok: bool | str,
    summary: str,
    attribution: str = "",
) -> Dict[str, Any]:
    return {
        "publisher": publisher,
        "homepage": homepage,
        "source_type": source_type,
        "license": license_name,
        "commercial_ok": commercial_ok,
        "attribution": attribution,
        "summary": summary,
    }


FEED_METADATA: Dict[str, Dict[str, Any]] = {
    "talos_snort": _entry(
        "Cisco Talos",
        "https://snort.org/downloads",
        "vendor_telemetry",
        "Free / Terms",
        "terms",
        "Sample IP block list from Cisco Talos on Snort.org. Not updated since May 2026.",
    ),
    "emerging_threats_compromised": _entry(
        "Proofpoint Emerging Threats",
        "https://rules.emergingthreats.net/",
        "vendor_telemetry",
        "Public / Free",
        True,
        "Known compromised host IPs tracked by Proofpoint Emerging Threats.",
    ),
    "emerging_threats_block": _entry(
        "Proofpoint Emerging Threats",
        "https://rules.emergingthreats.net/",
        "community_aggregator",
        "Public / Free",
        True,
        "Curated firewall blocklist combining Spamhaus, DShield, and Emerging Threats rules.",
    ),
    "bbcan177": _entry(
        "BBcan177 (pfBlockerNG)",
        "https://gist.github.com/BBcan177/bf29d47ea04391cb3eb0",
        "retired",
        "Public / Free",
        "terms",
        "Retired legacy pfBlockerNG MS-1 IP gist frozen upstream since December 2021.",
    ),
    "blocklist_de": _entry(
        "Blocklist.de",
        "https://www.blocklist.de/en/index.html",
        "community_sensor",
        "Public / Free",
        True,
        "Real-time SSH, FTP, mail, and web attack IPs reported by fail2ban sensors.",
    ),
    "cins_army": _entry(
        "CINS Score (Sentinel IPS)",
        "https://cinsscore.com/",
        "community_sensor",
        "Public / Free",
        True,
        "Actively attacking IPs with poor reputation scores from the CINS sensor network.",
    ),
    "urlhaus_keyed": _entry(
        "abuse.ch URLhaus",
        "https://urlhaus.abuse.ch/",
        "community_sensor",
        "CC0 1.0",
        True,
        "Malware-distribution domains exported from abuse.ch URLhaus (requires free Auth-Key).",
    ),
    "urlhaus_keyed_small": _entry(
        "abuse.ch URLhaus",
        "https://urlhaus.abuse.ch/",
        "community_sensor",
        "CC0 1.0",
        True,
        "Domains serving malware now or added to abuse.ch URLhaus in the last 48 hours "
        "(requires free Auth-Key).",
    ),
    "urlhaus_hostfile": _entry(
        "abuse.ch URLhaus",
        "https://urlhaus.abuse.ch/",
        "retired",
        "CC0 1.0",
        True,
        "Retired keyless URLhaus hostfile export (410 Gone upstream); replaced by urlhaus_keyed.",
    ),
    "openphish_community": _entry(
        "OpenPhish",
        "https://openphish.com/",
        "vendor_telemetry",
        "Free / Community",
        "terms",
        "Live phishing URLs extracted into domain indicators from the OpenPhish community feed.",
    ),
    "hagezi_threat_intel": _entry(
        "HaGeZi DNS Blocklists",
        "https://github.com/hagezi/dns-blocklists",
        "community_aggregator",
        "GPL-3.0",
        True,
        "Threat Intelligence Feeds (TIF mini) domain blocklist covering malware, phishing, and C2.",
    ),
    "phishing_army": _entry(
        "Phishing Army",
        "https://phishing.army/",
        "community_aggregator",
        "CC BY-NC 4.0",
        False,
        "Extended phishing domain blocklist aggregated from PhishTank, OpenPhish, and CERTs.",
        attribution="Phishing Army (https://phishing.army/), CC BY-NC 4.0",
    ),
    "cyberhost": _entry(
        "CyberHost.uk",
        "https://cyberhost.uk/malware-blocklist",
        "community_aggregator",
        "CC BY-SA 4.0",
        True,
        "Malware and phishing domain blocklist maintained by CyberHost.uk.",
        attribution="CyberHost.uk (https://cyberhost.uk/malware-blocklist), CC BY-SA 4.0",
    ),
    "hagezi_fake": _entry(
        "HaGeZi DNS Blocklists",
        "https://github.com/hagezi/dns-blocklists",
        "community_aggregator",
        "GPL-3.0",
        True,
        "Opt-in HaGeZi Fake domains list targeting scam, counterfeit, and deceptive storefronts.",
    ),
    "cert_pl": _entry(
        "CERT Polska (NASK)",
        "https://cert.pl/en/warning-list/",
        "national_cert",
        "Public / Free",
        True,
        "National CSIRT warning list of verified phishing and malicious domains targeting users.",
    ),
    "threatview_domains": _entry(
        "ThreatView.io",
        "https://threatview.io/",
        "community_aggregator",
        "Public / Free",
        "terms",
        "Large high-confidence malicious domain feed aggregated by ThreatView.io.",
    ),
    "drb_ra_c2": _entry(
        "drb-ra C2IntelFeeds",
        "https://github.com/drb-ra/C2IntelFeeds",
        "researcher_iocs",
        "CC BY-NC-SA 4.0",
        False,
        "30-day Cobalt Strike and command-and-control domains filtered for fronted CDNs.",
        attribution="drb-ra C2IntelFeeds (https://github.com/drb-ra/C2IntelFeeds), CC BY-NC-SA 4.0",
    ),
    "phishunt": _entry(
        "Phishunt.io",
        "https://phishunt.io/",
        "community_sensor",
        "Public / Free",
        "terms",
        "Live phishing URLs converted to domain indicators from Phishunt.",
    ),
    "phishtank_online_valid": _entry(
        "PhishTank (Cisco Talos)",
        "https://phishtank.org/",
        "community_sensor",
        "Public / Free",
        "terms",
        "Community-verified active phishing URLs converted to domain indicators.",
    ),
    "dshield_block": _entry(
        "SANS Internet Storm Center",
        "https://isc.sans.edu/block.txt",
        "curated_netblocks",
        "Public / Free",
        True,
        "Top attacking /24 IPv4 netblocks observed across SANS DShield global firewall sensors.",
    ),
    "spamhaus_drop": _entry(
        "The Spamhaus Project",
        "https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
        "curated_netblocks",
        "Public / Free",
        True,
        "Don't Route Or Peer (DROP) hijacked and cybercrime-controlled IPv4 netblocks.",
    ),
    "spamhaus_drop_v6": _entry(
        "The Spamhaus Project",
        "https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
        "curated_netblocks",
        "Public / Free",
        True,
        "Don't Route Or Peer (DROPv6) hijacked and cybercrime-controlled IPv6 netblocks.",
    ),
    "bsdly_traplist": _entry(
        "BSDly (Peter N. M. Hansteen)",
        "https://www.bsdly.net/~peter/bsdly.net.traplist",
        "first_party_honeypot",
        "Public / Free",
        True,
        "First-party spamd traplist of mail/SSH bruteforce and spam-sending IPs.",
    ),
    "greensnow": _entry(
        "GreenSnow",
        "https://greensnow.co/",
        "community_sensor",
        "Public / Free",
        True,
        "Automated scan, SSH, mail, and web attack IPs collected from GreenSnow sensors.",
    ),
    "dataplane_sshpwauth": _entry(
        "DataPlane.org",
        "https://dataplane.org/",
        "community_sensor",
        "Free / Non-Commercial",
        False,
        "SSH password-authentication brute-force source IPs from DataPlane telemetry.",
        attribution="DataPlane.org (https://dataplane.org/)",
    ),
    "bruteforceblocker": _entry(
        "DangerRulez BruteForceBlocker",
        "https://danger.rulez.sk/index.php/bruteforceblocker/",
        "community_sensor",
        "Public / Free",
        True,
        "SSH brute-force attacking IPs reported by participating BSD/Linux servers.",
    ),
    "turris_greylist": _entry(
        "CZ.NIC Turris Sentinel",
        "https://view.sentinel.turris.cz/",
        "community_sensor",
        "Public / Free",
        True,
        "Attacker IPs observed by the Turris Sentinel distributed router honeypot network.",
    ),
    "binarydefense": _entry(
        "Binary Defense",
        "https://www.binarydefense.com/",
        "vendor_telemetry",
        "Public / Free",
        True,
        "Artillery honeypot and threat intelligence banlist maintained by Binary Defense.",
    ),
    "threatfox_mirror": _entry(
        "abuse.ch ThreatFox (Mirror)",
        "https://threatfox.abuse.ch/",
        "community_sensor",
        "CC0 1.0",
        True,
        "Keyless mirror of abuse.ch ThreatFox botnet and malware C2 IP indicators.",
    ),
    "tweetfeed_ips": _entry(
        "TweetFeed",
        "https://tweetfeed.live/malicious-ips/",
        "researcher_iocs",
        "CC0 1.0",
        True,
        "30-day rolling feed of researcher-curated malware and C2 IPs shared on X.",
    ),
    "abuseipdb_s100_3d": _entry(
        "AbuseIPDB (borestad mirror)",
        "https://www.abuseipdb.com/",
        "community_sensor",
        "Free / With Permission",
        "terms",
        "Top 100%-confidence AbuseIPDB IPs over a 3-day window (keyless community mirror).",
    ),
    "threatview_ip_high": _entry(
        "ThreatView.io",
        "https://threatview.io/",
        "community_aggregator",
        "Public / Free",
        "terms",
        "High-confidence malicious IPv4 feed aggregated daily by ThreatView.io.",
    ),
    "trapline_ioc": _entry(
        "Trapline IOC feed",
        "https://github.com/Zikmadol/trapline-ioc",
        "first_party_honeypot",
        "CC BY 4.0",
        True,
        "First-party AI-infra, SSH/Redis/Docker, and canary-credential honeypot IPs (90-day window).",
        attribution="Trapline IOC feed (https://github.com/Zikmadol/trapline-ioc), CC BY 4.0",
    ),
    "threatcluster_domains": _entry(
        "ThreatCluster",
        "https://threatcluster.io/iocs",
        "curated_intel",
        "Free / Terms",
        "terms",
        "High-confidence malicious domains from the last 30 days, many of them fake "
        "download sites for developer tools.",
        attribution="ThreatCluster (https://threatcluster.io/), used under https://threatcluster.io/terms",
    ),
    "threatcluster_ips": _entry(
        "ThreatCluster",
        "https://threatcluster.io/iocs",
        "curated_intel",
        "Free / Terms",
        "terms",
        "High-confidence malicious IPs from the last 30 days, a short list of about 100.",
        attribution="ThreatCluster (https://threatcluster.io/), used under https://threatcluster.io/terms",
    ),
    "vetter": _entry(
        "Vetter (StackLinux)",
        "https://vetter.sh/",
        "first_party_honeypot",
        "Free / Terms",
        "terms",
        "IPs caught attacking the publisher's own servers, sites and decoys in the last 7 days.",
        attribution="Vetter (https://vetter.sh/), used under https://vetter.sh/terms.html",
    ),
    "netapi_nightwatch": _entry(
        "NetAPI Nightwatch",
        "https://netapi.com/compromised-ips/",
        "first_party_honeypot",
        "CC BY 4.0",
        True,
        "First-party honeypot network tracking attacking IPs over a rolling 48-hour window.",
        attribution="NetAPI Nightwatch (https://netapi.com/compromised-ips/), CC BY 4.0",
    ),
    "carpathian_ti": _entry(
        "Carpathian, LLC",
        "https://carpathian.ai/threat-intelligence",
        "first_party_honeypot",
        "CC BY 4.0",
        True,
        "Hourly first-party blocklist of attacking IPs observed on Carpathian infrastructure.",
        attribution="Carpathian, LLC (https://carpathian.ai/threat-intelligence), CC BY 4.0",
    ),
    "abuse_ch_threatfox": _entry(
        "abuse.ch ThreatFox",
        "https://threatfox.abuse.ch/",
        "retired",
        "CC0 1.0",
        True,
        "Retired keyless ThreatFox CSV export (410 Gone upstream); replaced by threatfox_mirror.",
    ),
    "alienVault_otx": _entry(
        "LevelBlue (AlienVault) OTX",
        "https://otx.alienvault.com/",
        "community_aggregator",
        "Free / API Key",
        "terms",
        "IPv4 indicators exported from your subscribed AlienVault OTX pulses (requires OTX_API_KEY).",
    ),
    "honeydb_bad_hosts": _entry(
        "HoneyDB",
        "https://honeydb.io/",
        "community_sensor",
        "Free / API Key",
        "terms",
        "Bad hosts observed across HoneyDB distributed honeypots (requires HoneyDB API credentials).",
    ),
    "honeydb_mydata": _entry(
        "HoneyDB (Own Sensor)",
        "https://honeydb.io/",
        "first_party_honeypot",
        "Free / API Key",
        True,
        "Attacking IPs observed by your own HoneyDB sensor account.",
    ),
    "crowdsec_local": _entry(
        "CrowdSec Local API",
        "https://www.crowdsec.net/",
        "crowdsec_integration",
        "Local / Operator",
        True,
        "Active decisions from your local CrowdSec LAPI security engine.",
    ),
    "crowdsec_community": _entry(
        "CrowdSec Community Blocklist",
        "https://www.crowdsec.net/",
        "crowdsec_integration",
        "Free / Terms",
        "terms",
        "CrowdSec CAPI community-validated attacker decisions pulled via local LAPI.",
    ),
    "crowdsec_lists": _entry(
        "CrowdSec Subscribed Blocklists",
        "https://app.crowdsec.net/",
        "crowdsec_integration",
        "Free / Terms",
        "terms",
        "Third-party blocklists subscribed on CrowdSec Console and synced through LAPI.",
    ),
    "crowdsec_console": _entry(
        "CrowdSec Service API",
        "https://app.crowdsec.net/",
        "crowdsec_integration",
        "Free / API Key",
        "terms",
        "CrowdSec Console integration decisions pulled directly from the CrowdSec Service API.",
    ),
    "custom_honeypot": _entry(
        "Threat Feed Me Sample",
        "https://github.com/alexlinos/threat-feed-me",
        "local_sample",
        "MIT",
        True,
        "Bundled sample local honeypot IP file demonstrating custom file-backed feeds.",
    ),
}


SOURCE_TYPE_LABELS: Dict[str, str] = {
    "community_aggregator": "Community aggregator",
    "community_sensor": "Community sensor",
    "crowdsec_integration": "CrowdSec integration",
    "curated_intel": "Curated intel",
    "curated_netblocks": "Curated netblocks",
    "custom": "Custom",
    "first_party_honeypot": "First-party honeypot",
    "local_sample": "Local sample",
    "national_cert": "National CERT",
    "researcher_iocs": "Researcher IOCs",
    "retired": "Retired",
    "vendor_telemetry": "Vendor telemetry",
}


def format_source_type(source_type: str) -> str:
    """Return a human-readable label for a feed's source_type key."""
    if not source_type:
        return "Unknown"
    return SOURCE_TYPE_LABELS.get(source_type) or source_type.replace("_", " ").strip().capitalize()


# Shown in the feed's row: what an operator should know before turning it on.
FEED_CHOICES: Dict[str, str] = {
    "bbcan177": "Retired: its author has not updated this list since December 2021. An old list "
                "still counts as a vote, so keep it off.",
    "threatcluster_domains": "Free for your own systems, with credit to ThreatCluster. "
                             "Reselling its data needs a license.",
    "threatcluster_ips": "Free for your own systems, with credit to ThreatCluster. "
                         "Reselling its data needs a license.",
    "vetter": "Free for your own systems. Sharing these addresses with others, or using them on "
              "systems you manage for clients, needs Vetter's permission or a paid plan.",
    "talos_snort": "Off by default: Cisco has not updated this list since May 2026. Its "
                   "addresses may have changed hands, and an old list still counts as a vote. "
                   "Leave it off unless updates resume.",
    "urlhaus_keyed": "Full list: the last 30 days, a download of about 75 MB each time. "
                     "On a slow or metered connection use urlhaus_keyed_small instead, not both.",
    "urlhaus_keyed_small": "Small list: domains active now or added in the last 48 hours, about "
                           "20 KB. Use this or urlhaus_keyed (same key), not both.",
}


def get_feed_metadata(name: str) -> Dict[str, Any]:
    """Return catalog provenance metadata for ``name`` or a safe custom fallback."""
    meta = FEED_METADATA.get(name)
    if meta is not None:
        out = dict(meta)
    else:
        out = _entry(
            "Operator / Custom",
            "",
            "custom",
            "Custom",
            "terms",
            "Custom or operator-added feed not part of the shipped catalog.",
        )
    out["choice"] = FEED_CHOICES.get(name, "")
    out["source_type_label"] = format_source_type(out["source_type"])
    return out
