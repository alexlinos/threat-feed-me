"""
Feed Ingestion Engine - Fetch, normalize, and ingest threat feeds
"""
import codecs
import csv
import hashlib
import io
import os
import re
import socket
import threading
import time
import ipaddress
import json
from typing import Callable, List, Dict, Optional, Set, Tuple, Union
from urllib.parse import parse_qs, quote, urljoin, urlsplit
import logging

import requests
import urllib3.util.connection as _u3_connection

# Maximum bytes to accept from a single feed HTTP fetch. Beyond this the
# connection is closed and the response is treated as an error to prevent
# memory exhaustion from a multi-GB feed response.
_MAX_FETCH_BYTES = 50 * 1024 * 1024  # 50 MB


_QUERY_RE = re.compile(r"\?[^\s'\"<>]*")
_USERINFO_RE = re.compile(r"(https?://)[^/\s@]+@", re.IGNORECASE)


def _redact(text, secrets=()) -> str:
    """A URL's query string and userinfo, gone: some providers put credentials
    there, and requests' exception text carries the full URL (review 2026-10-24).

    `secrets` additionally scrubs the literal and percent-encoded values of
    URL-embedded keys (issue #8): the URLhaus Auth-Key lives in the PATH, where
    the query-strip guard can't reach it and requests' exception text
    reproduces it verbatim."""
    out = _USERINFO_RE.sub(r"\1[redacted]@", _QUERY_RE.sub("?…", str(text)))
    for secret in secrets:
        if secret and secret in out:
            out = out.replace(secret, "[redacted]")
    return out


# URL-embedded credentials (issue #8). URLhaus keyed exports carry the
# Auth-Key as a path SEGMENT, not a header, so the shipped config stores the
# template with {auth_key} and the real value is read from feed.auth_env at
# fetch time only: it never round-trips through the feed row, the dashboard,
# the logs, or any exception text.
AUTH_URL_PLACEHOLDER = "{auth_key}"


def url_has_auth_placeholder(url: str) -> bool:
    return AUTH_URL_PLACEHOLDER in (url or "")


def _scrub_exception(exc: Exception, secrets) -> Exception:
    """The same exception with its message scrubbed of `secrets`. Type is
    preserved when the message round-trips through its constructor, so
    callers that branch on exception class keep working; RuntimeError is the
    fallback. Redaction must happen before an error message can reach a DB
    row (feed_stats.error_message), the dashboard, or a log line."""
    text = str(exc)
    if not any(secret and secret in text for secret in secrets):
        return exc
    scrubbed = _redact(text, secrets)
    try:
        return type(exc)(scrubbed)
    except Exception:
        return RuntimeError(scrubbed)


class ResponseTooLargeError(RuntimeError):
    """A body over its byte cap. A RuntimeError subclass so existing feed
    handlers keep working, but distinct, so a caller that treats RuntimeError
    as a bug (applications.refresh_list) can still record it as status."""


def _close_quietly(obj) -> None:
    if obj is not None and hasattr(obj, "close"):
        try:
            obj.close()
        except Exception:
            pass


def _read_capped_bytes(response, label: str, max_bytes: int = _MAX_FETCH_BYTES) -> bytes:
    """Read a streamed response body with a running byte counter, so a hostile
    or broken source can't exhaust memory. Every fetch path uses this (or
    _read_capped) — reading `response.text` on a stream=True response
    bypassed the cap entirely (the HoneyDB scraper and OTX pagination did,
    until the 2026-09-22 review)."""
    total = 0
    chunks = []
    for chunk in response.iter_content(chunk_size=65536, decode_unicode=False):
        total += len(chunk)
        if total > max_bytes:
            response.close()
            mb = 1024 * 1024
            cap = f"{max_bytes // mb} MB" if max_bytes >= mb else f"{max_bytes} bytes"
            raise ResponseTooLargeError(
                f"Feed '{label}' response exceeded {cap} "
                f"({total // mb} MB received) — download aborted"
            )
        chunks.append(chunk)
    return b''.join(chunks)


# Ceiling for a feed read line by line (_iter_capped_lines). Memory there is
# bounded by what the caller keeps, not by the file, so this only stops an
# endless download.
_MAX_STREAM_BYTES = 300 * 1024 * 1024
# Longest line such a feed may carry: a body with no line breaks would
# otherwise build up in memory as one line.
_MAX_STREAM_LINE = 1024 * 1024
# How often a dropped download is continued, and how long the whole of it may
# take. Feeds are fetched one after another, so a crawling one must give up.
# 300 s was too tight: a live install was cut off with 69 of about 71 MB in
# (2026-12-28). The server closes a connection after about 70 s, so the
# resumes have to outlast the time limit or they become the real limit.
_MAX_RESUMES = 12
_MAX_STREAM_SECONDS = 600


def _iter_capped_lines(response, label: str, reopen=None):
    """Decoded lines of a streamed body, one chunk in memory at a time.

    `reopen(headers)` repeats the request with extra headers. With it, a
    download that drops partway continues from the same byte: URLhaus closes
    a connection after about 70 seconds, which a slow link needs more than
    for 75 MB (measured 2026-12-27). If-Range makes that safe, because a file
    that changed in between comes back whole and is read from its start."""
    mb = 1024 * 1024
    deadline = time.monotonic() + _MAX_STREAM_SECONDS
    body, total, offset, resumes = response, 0, 0, 0

    def too_large(what):
        body.close()
        return ResponseTooLargeError(f"Feed '{label}' {what} — download aborted")

    def plain_size(resp):
        """Whole-file size, or None when byte positions can't be trusted."""
        size = resp.headers.get('Content-Length') or ''
        plain = (resp.headers.get('Content-Encoding') or 'identity') == 'identity'
        return int(size) if plain and size.isdigit() else None

    def new_decoder():
        return codecs.getincrementaldecoder(response.encoding or 'utf-8')(errors='replace')

    size, etag, decoder, tail = plain_size(body), body.headers.get('ETag'), new_decoder(), ''
    try:
        while True:
            dropped = None
            try:
                for chunk in body.iter_content(chunk_size=65536, decode_unicode=False):
                    total += len(chunk)
                    offset += len(chunk)
                    if total > _MAX_STREAM_BYTES:
                        raise too_large(f"response exceeded {_MAX_STREAM_BYTES // mb} MB")
                    if time.monotonic() > deadline:
                        raise RuntimeError(
                            f"Feed '{label}' download took over {_MAX_STREAM_SECONDS} "
                            f"seconds ({offset // mb} MB received) — gave up")
                    *lines, tail = (tail + decoder.decode(chunk)).split('\n')
                    if len(tail) > _MAX_STREAM_LINE:
                        raise too_large("response has a line over 1 MB")
                    for line in lines:
                        yield line.rstrip('\r')
            except (requests.exceptions.ChunkedEncodingError,
                    requests.exceptions.ConnectionError,
                    requests.exceptions.Timeout) as e:
                dropped = e
            # An early close is not always an error to requests. Half a list
            # must never be stored as the feed's whole membership.
            if dropped is None and size is not None and offset < size:
                dropped = RuntimeError(f"Feed '{label}' download was cut short "
                                       f"({offset} of {size} bytes)")
            if dropped is None:
                break
            if (reopen is None or size is None or not etag or etag.startswith('W/')
                    or not 0 < offset < size or resumes >= _MAX_RESUMES):
                raise dropped
            resumes += 1
            logger.info(f"{label}: connection dropped at {offset // mb} of {size // mb} MB; "
                        f"continuing ({resumes}/{_MAX_RESUMES})")
            _close_quietly(body)
            body = reopen({'Range': f'bytes={offset}-', 'If-Range': etag,
                           'Accept-Encoding': 'identity'})
            if body.status_code == 206:
                if not (body.headers.get('Content-Range') or '').startswith(f'bytes {offset}-'):
                    raise dropped
            elif body.status_code == 200:
                offset, decoder, tail = 0, new_decoder(), ''
                size, etag = plain_size(body), body.headers.get('ETag')
            else:
                raise dropped
        tail += decoder.decode(b'', final=True)
        if tail:
            yield tail.rstrip('\r')
    finally:
        if body is not response:
            _close_quietly(body)


def _read_capped(response, label: str) -> str:
    """_read_capped_bytes at the feed cap, decoded."""
    return _read_capped_bytes(response, label).decode(response.encoding or 'utf-8',
                                                      errors='replace')


from threatfeedme.credentials import (CROSS_ORIGIN_SAFE_HEADERS, KeyPolicy,
                                      host_of, same_origin)
from threatfeedme.domains import normalize_domain
from threatfeedme.models import FeedSource
from threatfeedme.database import Database

logger = logging.getLogger(__name__)

# Retry policy for transient HTTP failures (5xx, timeouts, connection errors).
# _sleep is a module attribute so tests can stub out the real backoff delays.
_MAX_ATTEMPTS = 3
_BACKOFF_SECONDS = (2, 4)
# Cap honored Retry-After values so a hostile server can't pin the
# refresh thread for hours with one header.
_RETRY_AFTER_CAP = 120
_sleep = time.sleep

# Redirects are followed manually (not by requests) so that every hop — not
# just the URL the operator typed — passes the SSRF guard below.
_MAX_REDIRECTS = 5
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}


def _host_addresses(host: str) -> List[str]:
    """Resolve a hostname to all its addresses. Module-level so tests can stub
    it out instead of doing real DNS lookups."""
    return [info[4][0] for info in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)]


class UnsafeURLError(RuntimeError):
    """An SSRF refusal. A RuntimeError subclass so existing handlers keep
    working, but distinct, so a caller that treats RuntimeError as a bug
    (applications.refresh_list) can still record a refusal as status."""


def _is_public_ip(ip: Union[ipaddress.IPv4Address, ipaddress.IPv6Address]) -> bool:
    """True only for globally routable unicast addresses. Explicitly checks
    IANA special-purpose registries (catching NAT64 64:ff9b::/96, multicast,
    and IPv4-mapped/6to4/Teredo embedded private addresses regardless of Python
    patch level)."""
    from threatfeedme.safety import _SPECIAL_V4, _SPECIAL_V6
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None and not _is_public_ip(ip.ipv4_mapped):
            return False
        if ip.sixtofour is not None and not _is_public_ip(ip.sixtofour):
            return False
        if ip.teredo is not None:
            server, client = ip.teredo
            if not _is_public_ip(server) or not _is_public_ip(client):
                return False
        if any(ip in net for net in _SPECIAL_V6):
            return False
    else:
        if any(ip in net for net in _SPECIAL_V4):
            return False
    return bool(ip.is_global) and not ip.is_multicast


def _assert_public(host: str, addresses: List[str]) -> None:
    """The SSRF rule, shared by the early URL check and the connect-time
    guard so the two can never disagree."""
    for addr in addresses:
        ip = ipaddress.ip_address(addr.split('%', 1)[0])
        if not _is_public_ip(ip):
            # The message reaches the dashboard and stored statuses; naming the
            # address made it an internal DNS lookup oracle.
            raise UnsafeURLError(
                f"feed URL host '{host}' resolves to a non-public address; "
                "refusing to fetch (set safety.allow_private_feed_urls: true "
                "to permit internal feed URLs)"
            )


# requests merges env proxies with setdefault, then drops None values, so
# naming every scheme (and ALL_PROXY's "all") as None disables them all.
_FETCH_TIMEOUT = 30   # seconds, connect and read; a slow source can pass its own
_NO_PROXIES = {"http": None, "https": None, "all": None}


def _require_public_url(url: str) -> None:
    """SSRF guard: reject a URL whose host is (or resolves to) a non-public
    address. Feed URLs can be added at runtime from the dashboard, so without
    this an operator-facing page could be pointed at cloud metadata services
    or internal hosts and use the stored fetch errors as a port-scan oracle.

    This is the EARLY check (clear error before any request). It is not the
    enforcing one: requests resolves the host again to connect, so a
    DNS-rebinding host could answer public here and private there. The
    connect-time guard below closes that gap."""
    host = urlsplit(url).hostname
    if not host:
        raise UnsafeURLError(f"feed URL has no host: {url!r}")
    try:
        addresses = _host_addresses(host)
    except socket.gaierror as e:
        # A resolution failure is retryable, like any other connection error.
        raise requests.exceptions.ConnectionError(
            f"could not resolve feed host '{host}': {e}"
        )
    _assert_public(host, addresses)


# ---- Connect-time SSRF guard -------------------------------------------------
# Every urllib3 connection is opened through util.connection.create_connection.
# While a feed fetch runs on this thread, the wrapper resolves the host ONCE,
# validates those addresses, and connects to exactly the address it validated —
# there is no second lookup a rebinding DNS server could answer differently
# (review 2026-09-22). It applies to every hop, so it also covers redirects the
# Talos scraper's session follows on its own. Thread-local on purpose: the
# UniFi pusher (other threads/requests) must still reach its LAN gateway.
_ssrf_guard = threading.local()
_original_create_connection = _u3_connection.create_connection


def _guarded_create_connection(address, *args, **kwargs):
    if not getattr(_ssrf_guard, "active", False):
        return _original_create_connection(address, *args, **kwargs)
    host, port = address[0], address[1]
    addresses = _host_addresses(host)   # gaierror propagates -> retryable
    _assert_public(host, addresses)
    last_error = None
    for addr in addresses:
        try:
            return _original_create_connection((addr, port), *args, **kwargs)
        except OSError as e:
            last_error = e
    raise last_error or OSError(f"no address to connect to for '{host}'")


_u3_connection.create_connection = _guarded_create_connection


def guarded_get(url: str, *, allow_private: bool = False,
                get: Callable = requests.get, **kwargs) -> requests.Response:
    """One GET under the feed SSRF policy, for fetch paths outside
    FeedIngestor. The guard is thread-local and does nothing unless armed,
    which is how 2.7.0's application lists shipped unguarded, so a new
    fetch path should call this rather than requests.get.

    Arms the connect-time guard for the request (it validates the address
    it connects to, on every redirect hop, with one DNS lookup), ignores
    env proxies while guarded (through a proxy the guard would pin the
    proxy's address), and always streams: read the body with
    _read_capped_bytes. allow_private is safety.allow_private_feed_urls.
    The guard can be released when this returns: with stream=True the
    connection is already open and the body arrives on it."""
    guard_was = getattr(_ssrf_guard, "active", False)
    _ssrf_guard.active = not allow_private
    try:
        return get(url, stream=True, proxies=None if allow_private else dict(_NO_PROXIES),
                   **kwargs)
    finally:
        _ssrf_guard.active = guard_was


class _NotModified:
    """Sentinel type for a 304 response: the feed's content is unchanged and
    the previously ingested indicators remain valid."""

NOT_MODIFIED = _NotModified()

# IPv4 address; the CIDR variant additionally captures the prefix length.
_IP_PATTERN = r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
_CIDR_PATTERN = r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)/\d{1,2}\b'

# Hosts-file line: a sinkhole address then one OR MORE hostnames (multi-
# hostname lines are valid hosts syntax and common in compacted blocklists).
_HOSTS_FILE_RE = re.compile(r'^(?:0\.0\.0\.0|127\.0\.0\.1|::1)\s+(.+)$', re.IGNORECASE)
# URL whose host we keep (openphish style). Captures the full authority;
# userinfo/port are stripped below before validation.
_URL_RE = re.compile(r'^https?://([^/\s]+)', re.IGNORECASE)

# Ceiling on the submitted URL kept in indicator metadata (issue #17). The
# metadata minimum is deliberate — feed_type/feed_weight/fetched_at used to be
# written into every row and were read by nothing — so the one thing this
# addition stores is length-bounded. 512 chars is far above the release-asset
# URLs that motivated it (a measured corpus averaged 90-120) while keeping a
# hostile feed from inflating every row with a megabyte of path. A longer
# submission is stored truncated, which still carries the host and the leading
# path segments that host+path keying will need; only the tail is lost.
_MAX_STORED_URL = 512


def _submitted_url(line: str) -> Optional[str]:
    """scheme://host/path of a submitted URL: no query string, fragment or
    userinfo. Those carry the targeted victim's address and one-time tokens
    (phishunt, measured: parameters named email, token, lptoken and code, one
    real address in 1,090 URLs), and the path alone is what separates
    payloads. None for a line urlsplit rejects: no URL beats a raw one."""
    try:
        u = urlsplit(line)
        return u._replace(netloc=u.netloc.rpartition('@')[2], query='', fragment='').geturl()
    except ValueError:
        return None


def _url_host(authority: str) -> str:
    """Bare hostname from a URL authority: drop user:pass@ and :port. A feed
    entry like http://evil.example:8080/x must yield evil.example, not be
    dropped because the port fails domain validation."""
    host = authority.rpartition('@')[2]
    return host.partition(':')[0]


def parse_domain_feed_content(content: str) -> List[Dict]:
    """Parse domain feed content: hosts-file lines (urlhaus style), plain
    domain-per-line lists, or URLs whose host we keep (openphish; the full
    host, not the registrable domain — blocking login.evil.weebly.com must
    not take down the whole hosting platform).

    Returns ['ip': domain, 'kind': 'domain'] dicts, deduped within the feed
    AFTER normalize_domain (lowercase, IDNA to punycode), so the unicode and
    punycode spellings of one domain collapse to one indicator. IPs, CIDRs,
    and comments are never treated as domains — normalize_domain rejects
    them (including all-numeric-TLD shapes like 1.2.3.4.5), so no separate
    IP-pattern guard is needed and domains that merely EMBED a dotted quad
    (10.0.0.1.nip.io — real phishing infrastructure) still ingest.

    A URL-shaped line additionally carries 'url': the submitted URL, capped at
    _MAX_STORED_URL (issue #17). Only the URL branch sets it — a plain
    domain-per-line or hosts-file entry has no submission path to remember, so
    those rows stay {'ip', 'kind'} and still store {} metadata. On a host that
    several URLs collapse onto (dedupe), the FIRST submission wins: it is the
    one that made the row, and the rest carry no extra evidence about it.
    """
    indicators: Dict[str, Dict] = {}

    def _add(candidate: str, url: Optional[str] = None) -> None:
        domain = normalize_domain(candidate)
        if not domain:
            return
        # One host, one identity: URL lists prefix www. spam onto the same
        # hosts that plain lists carry bare, splitting votes across two rows.
        # Strip it everywhere (only when a registrable name remains, so a
        # literal www.com is left alone).
        if domain.startswith('www.') and domain.count('.') >= 2:
            domain = domain[4:]
        entry = indicators.setdefault(domain, {'ip': domain, 'kind': 'domain'})
        if url and 'url' not in entry:
            entry['url'] = url[:_MAX_STORED_URL]

    # A UTF-8 BOM survives .strip() (U+FEFF is not whitespace) and breaks the
    # ^-anchored regexes on the first line.
    for line in content.lstrip('﻿').split('\n'):
        line = line.strip()
        if not line or line.startswith('#') or line.startswith(';'):
            continue
        # Inline comments: domains can never contain '#' or ';', so truncate.
        line = line.split('#')[0].split(';')[0].strip()
        if not line:
            continue
        hosts = _HOSTS_FILE_RE.match(line)
        if hosts:
            for token in hosts.group(1).split():
                _add(token)
            continue
        url = _URL_RE.match(line)
        if url:
            # Pass the whole line, not just the authority: the path is the
            # difference between a payload parked on a shared platform and
            # malware on a domain the attacker owns, and it is what host+path
            # keying will need later. Only scheme, host and path are kept
            # (_submitted_url): the query is where victim data lives.
            _add(_url_host(url.group(1).lower()), url=_submitted_url(line))
            continue
        # Plain domain-per-line (first token, so trailing annotations on
        # loosely-formatted lists don't cost the indicator).
        _add(line.split()[0])
    return list(indicators.values())


def _extract_ips_from_text(text: str, indicators: Dict[str, Dict], *,
                           include_ipv6: bool = False) -> bool:
    """Extract IPv4 (and optionally IPv6) addresses and CIDRs from a single
    line fragment into `indicators`. Returns True if at least one valid
    indicator was found."""
    found_any = False
    valid_v4_cidr = False
    for cidr in re.findall(_CIDR_PATTERN, text):
        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        # Store the network address as the indicator but keep the
        # canonical CIDR (with real prefix) for exact matching.
        net_addr = str(network.network_address)
        indicators[net_addr] = {'ip': net_addr, 'cidr': str(network)}
        valid_v4_cidr = True
        found_any = True

    if not valid_v4_cidr:
        for found_ip in re.findall(_IP_PATTERN, text):
            # Validate + canonicalize: the regex alone admits shapes
            # ipaddress rejects (leading-zero octets like 01.2.3.4), and
            # serving such a string on the IP-only URLs errors a strict
            # firewall address import — the exact D2 failure. The CIDR
            # branch above already gets this via ip_network().
            try:
                canon = str(ipaddress.ip_address(found_ip))
            except ValueError:
                continue
            # Do not let a bare IP overwrite a netblock's CIDR metadata.
            indicators.setdefault(canon, {'ip': canon, 'cidr': None})
            found_any = True

    # Opt-in IPv6 addresses and CIDRs (STIX/TAXII 2.1, CrowdSec, or feeds with
    # include_ipv6 / feeds_settings.ingest_ipv6 enabled).
    if include_ipv6 and ':' in text:
        for token in re.split(r'[\s,|";]+', text):
            tok = token.strip('[]')
            if ':' not in tok or '://' in tok:
                continue
            if '/' in tok:
                try:
                    net = ipaddress.ip_network(tok, strict=False)
                except ValueError:
                    continue
                if net.version == 6:
                    net_addr = str(net.network_address)
                    indicators[net_addr] = {'ip': net_addr, 'cidr': str(net)}
                    found_any = True
            else:
                try:
                    addr = ipaddress.ip_address(tok)
                except ValueError:
                    continue
                if addr.version == 6:
                    canon = str(addr)
                    indicators.setdefault(canon, {'ip': canon, 'cidr': None})
                    found_any = True
    return found_any


def parse_feed_content(content: str, *, include_ipv6: bool = False) -> List[Dict]:
    """Parse feed content and extract IPv4 (and optionally IPv6) addresses and
    netblocks.

    Netblocks retain their real CIDR notation so downstream overlap detection is
    exact rather than a /16-/20-/24 guess. Module-level so callers (e.g. upload
    validation) can reuse it without a Database. `include_ipv6` defaults to
    False so bare /feeds/*.txt pollers on IPv4-only firewalls aren't surprised.
    """
    # Keyed by stored indicator value so duplicates within one feed collapse.
    indicators: Dict[str, Dict] = {}

    for line in content.lstrip('\ufeff').split('\n'):
        line = line.strip()

        # Skip full-line comments and empty lines
        if not line or line.startswith('#') or line.startswith(';'):
            continue

        # Prefer the prefix before an inline '#' or ';' comment when it already
        # carries an address/CIDR (so an IP mentioned in a trailing comment is
        # not ingested). If the prefix has no address — e.g. a semicolon-
        # separated CSV ("desc;198.51.100.1;high") or a description containing
        # "# 39" ahead of the IP — fall back to scanning the full line so real
        # entries are never dropped.
        if '#' in line or ';' in line:
            prefix = line.split('#', 1)[0].split(';', 1)[0].strip()
            if prefix and _extract_ips_from_text(prefix, indicators, include_ipv6=include_ipv6):
                continue
        _extract_ips_from_text(line, indicators, include_ipv6=include_ipv6)

    return list(indicators.values())


class FeedIngestor:
    # Scraper registry: scraper name -> callable(self, feed) -> str content.
    # Filled at the bottom of this module, once every scraper is defined.
    _SCRAPERS: Dict[str, object] = {}

    def row_metadata(self, entry: dict, value, kind: str) -> dict:
        """Metadata stored with one ingested row.

        Deliberately tiny: feed_type / feed_weight / fetched_at used to be
        written here on every fetch into every row and were read by nothing
        (the scorer takes them from the feed). The two additions are audit
        context rather than scoring input:

        * shared_platform names the platform a payload host sits on, so a
          domain the tier guard refuses to promote is visibly a decision
          instead of looking like the feed went quiet;
        * url is the submitted URL of a URL-shaped line (issue #17), already
          capped by the parser. Without it a payload parked on a shared
          platform and malware on an attacker-owned domain are the same row —
          the path is the only thing that tells them apart, and it is the
          prerequisite for keying those feeds at host+path.

        Both are domains-only and only on a match, so an ordinary row still
        stores {} — and so does a URL-shaped row once the operator switches
        feeds.retain_submitted_url off.
        """
        meta = {'cidr': entry['cidr']} if entry.get('cidr') else {}
        if kind == 'domain':
            platform = self._shared_platform_for(value, self.shared_platforms)
            if platform:
                meta['shared_platform'] = platform
            if self.retain_submitted_url and entry.get('url'):
                meta['url'] = entry['url']
        return meta

    def __init__(self, db: Database, safety=None, allow_private_urls: bool = False,
                 key_policy: Optional[KeyPolicy] = None,
                 crowdsec_lapi: str = "", crowdsec_console_id: str = "",
                 crowdsec_verify_ssl: bool = True,
                 shared_platforms=None, retain_submitted_url: bool = True,
                 ingest_ipv6: bool = False):
        self.db = db
        # Keep the submitted URL of URL-shaped feed lines in row metadata
        # (see row_metadata). On by default: the path is what makes a shared
        # platform legible in the database at all. Off, ingestion stores no
        # URL and metadata is exactly what it was before issue #17.
        self.retain_submitted_url = bool(retain_submitted_url)
        # Global opt-in for IPv6 extraction on plain-text IP feeds (default
        # False so IPv4-only firewalls polling bare /feeds/*.txt don't break).
        self.ingest_ipv6 = bool(ingest_ipv6)
        # Shared-platform tag at ingest. Import inside: scorer is the tier
        # layer and must stay importable without pulling the ingest layer in.
        from threatfeedme.scorer import shared_platform_for, DEFAULT_SHARED_PLATFORMS
        self._shared_platform_for = shared_platform_for
        self.shared_platforms = (DEFAULT_SHARED_PLATFORMS if shared_platforms is None
                                 else tuple(shared_platforms))
        # CrowdSec integration targets (crowdsec.py), set from the dashboard's
        # CrowdSec panel: the operator's LAPI base URL and Console Raw IP List
        # integration id. The crowdsec_* scrapers build their URLs from these,
        # never from a feed URL, so a feed can't redirect the credentials.
        self.crowdsec_lapi = crowdsec_lapi or ""
        self.crowdsec_console_id = crowdsec_console_id or ""
        self.crowdsec_verify_ssl = crowdsec_verify_ssl
        # Optional SafetyFilter; when set, private/reserved/known-good entries
        # are skipped at ingest so they never reach outputs.
        self.safety = safety
        # Which env vars a feed may send as its key, and to which hosts (see
        # credentials.py). None = the empty policy: only TFM_FEED_* keys may be
        # sent, so an ingestor built without a roster fails closed.
        self.key_policy = key_policy or KeyPolicy([])
        # Opt-out for the SSRF guard, for deployments that legitimately fetch
        # feeds from internal servers (e.g. an on-prem honeypot).
        self.allow_private_urls = allow_private_urls
        # Validators from the most recent HTTP 200, held here until the whole
        # ingest succeeds. Persisting them any earlier would let the next
        # refresh 304 against content that was never stored (e.g. a crash
        # mid-ingest). None means "nothing to persist" (local file or 304);
        # (None, None) means "clear the stored validators".
        self._pending_validators: Optional[Tuple[Optional[str], Optional[str]]] = None
        # Per-feed values from each COMPLETE ingest this ingestor performed,
        # keyed by feed name — the churn log diffs these against source_state
        # (see Database.update_source_sightings). A not-modified or failed
        # fetch deliberately leaves no entry: no clean snapshot, no diff, so a
        # partial refresh can never fake a mass-leave. Post-safety-filter, so
        # the log tracks what actually entered the corpus.
        self.ingested_values: Dict[str, Set[str]] = {}

    def fetch_feed(self, feed: FeedSource,
                   download: Optional[Callable] = None) -> Union[List[Dict], _NotModified]:
        """Fetch indicators from a feed source. `download`, when given, stands
        in for download_feed: it returns that call's result, or raises.

        Returns a list of dicts: {'ip': str, 'cidr': Optional[str]}. For
        netblocks the network address is stored as 'ip' and the full CIDR
        (e.g. '1.2.0.0/16') is preserved in 'cidr' so the scorer can perform
        accurate membership checks instead of guessing the prefix length.

        HTTP feeds are fetched conditionally; when the server answers 304 the
        NOT_MODIFIED sentinel is returned instead of a list.

        Feeds with a custom scraper (feed.scraper) use registered scraper logic
        instead of a plain HTTP GET.
        """
        content = (download or self.download_feed)(feed)
        if content is NOT_MODIFIED:
            return NOT_MODIFIED

        want_ipv6 = (
            self.ingest_ipv6
            or bool(getattr(feed, "include_ipv6", False))
            or feed.scraper in ("taxii21", "crowdsec_lapi", "crowdsec_console")
        )
        parsed = self._parse_feed_content(content, kind=feed.indicator_kind,
                                          include_ipv6=want_ipv6)
        # A scraper feed that yields zero indicators means the scrape returned
        # something other than the block list (e.g. an HTTP 200 error/terms
        # page, a Cloudflare interstitial). Treat that as a failure rather than
        # a healthy empty feed — otherwise the run is marked 'success' with 0
        # indicators and the retention sweep silently drains the feed's stored
        # IPs (their last_seen never gets refreshed).
        if feed.scraper and not parsed:
            raise RuntimeError(
                f"Scraper '{feed.scraper}' for feed '{feed.name}' returned no "
                f"indicators ({len(content)} bytes) — treating as a failed fetch"
            )
        return parsed

    def download_feed(self, feed: FeedSource) -> Union[str, _NotModified]:
        """The network half of fetch_feed: the feed's raw content. Everything
        thread-bound (the SSRF guard) is armed and released in here, so it can
        run on another thread; `_pending_validators` lives on the instance, so
        parallel downloads each need their own (pipeline.fetch_feeds copies)."""
        logger.info(f"Fetching feed: {feed.name}")

        self._pending_validators = None
        # Arm the connect-time SSRF guard for every connection this fetch
        # opens on this thread (generic GET, scrapers, pagination, redirects).
        guard_was = getattr(_ssrf_guard, "active", False)
        _ssrf_guard.active = not self.allow_private_urls
        try:
            if feed.scraper:
                scraper_fn = self._SCRAPERS.get(feed.scraper)
                if not scraper_fn:
                    raise RuntimeError(
                        f"Scraper '{feed.scraper}' not registered for feed '{feed.name}'"
                    )
                return scraper_fn(self, feed)
            if feed.local_file:
                return self._read_local_file(feed.url)
            return self._fetch_url(feed)
        except Exception as e:
            logger.error(f"Failed to fetch {feed.name}: {_redact(e, self._key_secret(feed))}")
            raise
        finally:
            _ssrf_guard.active = guard_was

    def _key_secret(self, feed: FeedSource) -> Tuple[str, ...]:
        """The live value (raw and percent-encoded) of a feed's URL-embedded
        key, for scrubbing error text (issue #8). Empty for header-key and
        keyless feeds."""
        if url_has_auth_placeholder(feed.url) and feed.auth_env:
            key = os.environ.get(feed.auth_env.strip())
            if key:
                encoded = quote(key, safe="")
                return (key, encoded) if encoded != key else (key,)
        return ()

    def _resolved_auth_url(self, feed: FeedSource) -> Tuple[str, Tuple[str, ...]]:
        """The URL to actually fetch, plus the secrets it now embeds.

        A feed whose url carries {auth_key} (issue #8: the URLhaus keyed
        export) gets the placeholder substituted from os.environ at fetch
        time — the resolved URL lives only here, never in the feed row. The
        key is percent-encoded so its value can never escape its path segment
        (a key containing '/' or '?' cannot rewrite the request target), and
        KeyPolicy decides whether this variable may go to this host at all,
        the same discipline as header keys."""
        if not url_has_auth_placeholder(feed.url):
            return feed.url, ()
        var = (feed.auth_env or "").strip()
        if not var or "," in var:
            raise RuntimeError(
                f"Feed '{feed.name}': url embeds '{AUTH_URL_PLACEHOLDER}' but "
                f"auth_env must name exactly one env var (got {feed.auth_env!r})")
        key = os.environ.get(var)
        if not key:
            # A saved ETag could answer 304 against the last good fetch even
            # while the key is invalid, leaving the feed green on stale
            # membership (a 403 re-validated with old validators is exactly
            # that). Clear them so the next configured-key fetch re-downloads.
            self.db.set_feed_http_cache(feed.name, None, None)
            raise RuntimeError(
                f"Feed '{feed.name}': no key available — Set {var} to your "
                f"feed credential first")
        if not self.key_policy.may_send(var, feed.url):
            raise RuntimeError(self.key_policy.send_refusal(var, feed.url))
        encoded = quote(key, safe="")
        secrets = (key, encoded) if encoded != key else (key,)
        return feed.url.replace(AUTH_URL_PLACEHOLDER, encoded), secrets

    def _fetch_url(self, feed: FeedSource, timeout=None,
                   read=None) -> Union[str, _NotModified]:
        """Fetch raw feed content from a URL, applying auth if required.

        `read(response, label, reopen)` turns the body into the content to
        parse; without one the whole body is held, up to _MAX_FETCH_BYTES. It
        runs inside this method so its errors are scrubbed of the key too.

        Sends the validators from the last full download so an unchanged feed
        can answer 304 (returned as NOT_MODIFIED) instead of shipping the full
        list again. Transient failures are retried by _get_with_retries."""
        headers = {'User-Agent': 'ThreatFeedMe/1.0'}

        # Inject an API key from the environment when the feed requires auth.
        # Keys are never hardcoded; the env var and header name come from config.
        # auth_env may be a comma-separated list (multi-credential APIs like
        # HoneyDB); those feeds must use a scraper that builds its own headers
        # — the generic path can only map ONE var onto auth_header, so here it
        # just verifies the credentials exist and names any that are missing.
        # Feeds that embed their key via {auth_key} in the URL path (issue #8)
        # validate, bind, and inject it in _resolved_auth_url() below rather
        # than also sending it in an Authorization header.
        if feed.requires_auth and not url_has_auth_placeholder(feed.url):
            env_vars = [v.strip() for v in (feed.auth_env or '').split(',') if v.strip()]
            missing = [v for v in env_vars if not os.environ.get(v)]
            if not env_vars or missing:
                raise RuntimeError(
                    f"Feed '{feed.name}' requires auth but env var(s) "
                    f"'{', '.join(missing) or feed.auth_env}' not set"
                )
            if len(env_vars) == 1:
                # Bound to the built-in feed's host (credentials.KeyPolicy): a
                # feed re-pointed at another server, or a runtime-added feed
                # naming someone else's key, must not carry it off-box.
                if not self.key_policy.may_send(env_vars[0], feed.url):
                    raise RuntimeError(self.key_policy.send_refusal(env_vars[0], feed.url))
                headers[feed.auth_header] = os.environ[env_vars[0]]

        etag, last_modified = self.db.get_feed_http_cache(feed.name)
        if etag:
            headers['If-None-Match'] = etag
        if last_modified:
            headers['If-Modified-Since'] = last_modified

        # Substitute any {auth_key} placeholder (issue #8). From here on the
        # resolved URL — and the key inside it — must not escape into an
        # exception message, so every fetch call is wrapped and the result
        # scrubbed: exception text is what lands in feed_stats.error_message
        # (rendered by the dashboard feed table) and in log lines.
        url, secrets = self._resolved_auth_url(feed)
        # A key-embedded URL must never leave its declared host, not even on
        # a redirect: pin the hop chain to the template's own host.
        allowed_host = host_of(feed.url) if secrets else None
        # Pass the redaction/pinning extras only when set: most callers (and
        # many test seams) use the plain fetch signature.
        extra = {"secrets": secrets, "allowed_host": allowed_host} \
            if secrets else {}
        response = None
        try:
            response = self._get_with_retries(url, headers, timeout=timeout,
                                              **extra)
            if response.status_code == 304:
                return NOT_MODIFIED
            response.raise_for_status()

            if read is None:
                content = _read_capped(response, feed.name)
            else:
                # The validators would turn a request for the rest into a 304.
                again = {k: v for k, v in headers.items()
                         if k not in ('If-None-Match', 'If-Modified-Since')}
                content = read(response, feed.name, lambda more: self._get_with_retries(
                    url, {**again, **more}, timeout=timeout, **extra))
            # Stash this download's validators; ingest_feed persists them only
            # after the whole ingest succeeds. A 200 without validators stashes
            # (None, None) so any stored ones get cleared: sending stale
            # validators could yield a 304 for content we never ingested.
            self._pending_validators = (
                response.headers.get('ETag'),
                response.headers.get('Last-Modified'),
            )
            return content
        except Exception as e:
            raise _scrub_exception(e, secrets) from None
        finally:
            if response is not None:
                try:
                    response.close()
                except Exception:
                    pass

    def _get_with_retries(self, url: str, headers: Dict[str, str],
                          timeout=None, secrets=(), allowed_host=None) -> requests.Response:
        """GET with up to _MAX_ATTEMPTS attempts on transient failures.

        5xx responses, timeouts, connection errors, and 429 are retried;
        other client errors (4xx) fail immediately since repeating them
        cannot succeed and just hammers the feed operator. 429 is the one
        client error that is explicitly "try again later" — GitHub raw
        rate-limits per source IP, and a refresh burst across several
        raw.githubusercontent-hosted feeds trips it (live-observed on prod:
        hagezi 429'd hourly while the same URL fetched fine elsewhere). Its
        Retry-After header is honored, capped so a hostile server can't
        pin the refresh thread. The final attempt's failure propagates
        unchanged so callers' error handling stays the same."""
        for attempt in range(1, _MAX_ATTEMPTS + 1):
            retry_after = None
            extra = {"secrets": secrets, "allowed_host": allowed_host} \
                if secrets or allowed_host else {}
            try:
                response = self._get_following_redirects(url, headers,
                                                         timeout=timeout, **extra)
            except (requests.exceptions.Timeout, requests.exceptions.ConnectionError):
                if attempt == _MAX_ATTEMPTS:
                    raise
            else:
                if response.status_code == 429:
                    if attempt == _MAX_ATTEMPTS:
                        try:
                            response.raise_for_status()
                        finally:
                            response.close()
                    try:
                        retry_after = max(0, min(int(response.headers.get('Retry-After', '')),
                                                 _RETRY_AFTER_CAP))
                    except (ValueError, TypeError):
                        retry_after = None
                    response.close()
                elif response.status_code < 500:
                    return response
                elif attempt == _MAX_ATTEMPTS:
                    try:
                        response.raise_for_status()
                    finally:
                        response.close()
                else:
                    # Release the discarded 5xx response's pooled connection
                    # before retrying.
                    response.close()

            delay = retry_after if retry_after is not None else \
                _BACKOFF_SECONDS[min(attempt, len(_BACKOFF_SECONDS)) - 1]
            logger.warning(
                f"Transient failure fetching {_redact(url, secrets)} "
                f"(attempt {attempt}/{_MAX_ATTEMPTS}); retrying in {delay}s"
            )
            _sleep(delay)

        # Defensive: every path above returns or raises on the final attempt.
        raise RuntimeError(f"retry loop exited without a response for "
                           f"{_redact(url, secrets)}")

    def _get_following_redirects(self, url: str, headers: Dict[str, str],
                                 timeout=None, secrets=(),
                                 allowed_host=None) -> requests.Response:
        """Single GET, following redirects manually so every hop passes the
        SSRF guard (requests' automatic redirects would only let us check the
        first URL).

        `allowed_host` additionally pins every hop to one host: a URL that
        embeds a key (issue #8) must never let a redirect carry it off its
        declared origin — a foreign Location is refused, not followed."""
        origin = url
        for _ in range(_MAX_REDIRECTS + 1):
            if not self.allow_private_urls:
                _require_public_url(url)
            # Credentials never cross an origin change (other host, port, or an
            # https->http downgrade): a feed that redirects elsewhere gets the
            # request, not the API key.
            hop_headers = headers if same_origin(origin, url) else {
                k: v for k, v in headers.items() if k.lower() in CROSS_ORIGIN_SAFE_HEADERS}
            # Env proxies (HTTP(S)_PROXY / ALL_PROXY) are ignored while the
            # SSRF guard is on: through a proxy the guard would pin the PROXY's
            # address, and the proxy re-resolves the target itself, reopening
            # the check-then-connect rebinding window. An install that opted
            # into private feed URLs has no guard to protect, so it keeps its
            # proxy.
            response = requests.get(url, headers=hop_headers, timeout=timeout or _FETCH_TIMEOUT,
                                    stream=True, allow_redirects=False,
                                    proxies=None if self.allow_private_urls else dict(_NO_PROXIES))
            if response.status_code in _REDIRECT_STATUSES:
                location = response.headers.get('Location')
                response.close()
                if not location:
                    raise RuntimeError(f"redirect without a Location header fetching "
                                       f"{_redact(url, secrets)}")
                url = urljoin(url, location)
                if allowed_host and (host_of(url) != allowed_host or not same_origin(origin, url)):
                    raise RuntimeError(
                        f"redirect left {allowed_host} (or changed scheme/port) for "
                        f"{host_of(url) or _redact(url, secrets)}; "
                        "refusing to follow — a URL-embedded key never travels off its host")
                continue
            return response
        raise RuntimeError(f"too many redirects fetching {_redact(url, secrets)}")

    def _read_local_file(self, path: str) -> str:
        """Read raw content from a local file with a hard byte cap. Explicit
        UTF-8 (mirroring the HTTP path's decode) — the locale default on
        Windows is cp1252, which reads a UTF-8 domain list as mojibake that
        then IDNA-encodes into a WRONG punycode domain."""
        with open(path, 'rb') as f:
            raw = f.read(_MAX_FETCH_BYTES + 1)
        if len(raw) > _MAX_FETCH_BYTES:
            raise ResponseTooLargeError(
                f"Local feed file exceeded {_MAX_FETCH_BYTES // (1024 * 1024)} MB limit"
            )
        return raw.decode('utf-8', errors='replace')

    def _parse_feed_content(self, content: str, kind: str = "ip",
                            include_ipv6: bool = False) -> List[Dict]:
        """Instance shim around the module-level parser, dispatching by kind.

        Domain feeds go through parse_domain_feed_content (hosts-file/domain/
        URL extraction); IP feeds (the default) keep the historical path.
        The feed declares its kind; the caller passes it through.
        """
        if kind == "domain":
            return parse_domain_feed_content(content)
        return parse_feed_content(content, include_ipv6=bool(include_ipv6 or self.ingest_ipv6))

    def ingest_feed(self, feed: FeedSource, download: Optional[Callable] = None) -> int:
        """Fetch and ingest all indicators from a feed. `download` hands over
        content fetched earlier (see fetch_feed)."""
        try:
            entries = self.fetch_feed(feed, download) if download else self.fetch_feed(feed)

            if entries is NOT_MODIFIED:
                # Upstream content is unchanged, so re-parsing is skipped --
                # but last_seen must still advance: run_refresh purges by
                # last_seen right after fetching, so untouched indicators
                # would age out of retention even though the feed still
                # serves them.
                touched = self.db.touch_feed_indicators(feed.name)
                if touched:
                    logger.info(
                        f"{feed.name}: not modified ({touched} indicators kept current)"
                    )
                    # Report the live indicator count; 'unchanged' is not
                    # 'zero', and a preceding error run may have recorded 0.
                    self.db.update_feed_stats(
                        feed_name=feed.name,
                        total_indicators=touched,
                        status='success',
                    )
                    if hasattr(self.db, "start_content_clock"):
                        self.db.start_content_clock(feed.name)
                    return touched
                # 304 but nothing live: retention already purged everything
                # this feed contributed (e.g. it sat disabled or erroring past
                # max_age), and a 304 can never restore it. Drop the stored
                # validators and re-download once, unconditionally.
                logger.info(
                    f"{feed.name}: not modified but no live indicators; re-fetching in full"
                )
                self.db.set_feed_http_cache(feed.name, None, None)
                entries = self.fetch_feed(feed)
                if entries is NOT_MODIFIED:
                    # A compliant server cannot 304 an unconditional request;
                    # treat it as an empty feed rather than looping.
                    entries = []

            logger.info(f"Fetched {len(entries)} indicators from {feed.name}")

            skipped = 0
            # Filter in Python, write in one bulk call: per-row add_indicator()
            # commits per IP, which wedged the refresh on 90k-row feeds.
            rows = []
            for entry in entries:
                value = entry.get('cidr') or entry['ip']
                # Drop internal/reserved/known-good addresses before storing.
                if self.safety and self.safety.excluded_reason(value):
                    skipped += 1
                    continue

                rows.append((entry['ip'],
                             self.row_metadata(entry, value, feed.indicator_kind)))

            count = self.db.add_indicators_bulk(rows, source=feed.name, kind=feed.indicator_kind)
            # Full parse succeeded: this IS the source's current membership.
            # (The not-modified path returns earlier and records nothing —
            # unchanged content means no transitions by definition.)
            self.ingested_values[feed.name] = {r[0] for r in rows}

            if skipped:
                logger.info(f"{feed.name}: skipped {skipped} private/reserved/known-good entries")

            self.db.update_feed_stats(
                feed_name=feed.name,
                total_indicators=count,
                status='success',
            )
            if hasattr(self.db, "record_feed_content_hash"):
                digest = hashlib.sha256(
                    "\n".join(sorted(self.ingested_values[feed.name])).encode("utf-8")
                ).hexdigest()
                self.db.record_feed_content_hash(feed.name, digest)

            # Persist the response validators only now, after the ingest fully
            # succeeded: caching them any earlier would let the next refresh
            # 304 against content that was never stored.
            if self._pending_validators is not None:
                self.db.set_feed_http_cache(feed.name, *self._pending_validators)

            return count

        except Exception as e:
            # error_message is rendered verbatim in the dashboard feed table,
            # so scrub before it reaches the DB row (issue #8 redaction).
            self.db.update_feed_stats(
                feed_name=feed.name,
                total_indicators=0,
                status='error',
                error_message=_redact(e, self._key_secret(feed)),
            )
            raise


# =============================================================================
# Talos Snort.org IP block list scraper
# =============================================================================
#
# Snort.org gates its IP block list behind a one-click terms-acceptance form
# protected by a Rails CSRF authenticity_token. The scraper:
#   1. GETs the terms page with a browser User-Agent (Cloudflare 403s the
#      default UA).
#   2. Scrapes the CSRF token from the HTML.
#   3. POSTs to accept-terms; the response body IS the raw IP list.
#   4. Returns the raw text (NOT_MODIFIED not supported — Snort.org doesn't
#      provide ETags/Last-Modified for this endpoint).
#
# The scraper is registered under "talos_snort" and wired to any feed whose
# config sets `scraper: talos_snort`.

_TALOS_TERMS_URL = "https://snort.org/downloads/ip-block-list/terms"
_TALOS_ACCEPT_URL = "https://snort.org/downloads/ip-block-list/accept-terms"
# Accept-terms redirects (issue #6) are followed through a bounded chain,
# and every hop must land on this allowlist. Measured 2026-10-25: the
# success path is POST -> 302 /downloads/ip-block-list -> 302 to the site's
# OWN S3 storage host (Rails/ActiveStorage hands the list off to
# snort-org-site.s3.amazonaws.com with a signed URL) -> 200 text/plain.
# The S3 host is therefore part of the origin's trust boundary; anything
# off this set still fails loud.
_TALOS_HOSTS = {"snort.org", "www.snort.org", "snort-org-site.s3.amazonaws.com"}
_TALOS_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/126.0.0.0 Safari/537.36"
)
_TALOS_TIMEOUT = 30

# Regex for the CSRF authenticity_token. The markup has an id= attribute
# between name= and value=, so a naive name="authenticity_token" value="..."
# fails. The anchored regex first tries within the accept-terms form block;
# a fallback scans the entire page.
_TALOS_TOKEN_RE = re.compile(
    r'accept-terms"[\s\S]*?name="authenticity_token"[^>]*?value="([^"]+)"',
    re.DOTALL,
)
_TALOS_TOKEN_RE_FALLBACK = re.compile(
    r'name="authenticity_token"[^>]*?value="([^"]+)"',
)


def _scrape_talos(self: FeedIngestor, feed: FeedSource) -> str:
    """Scrape the Snort.org IP block list via the terms-acceptance form.

    Returns the raw IP list text. Raises on failure (no fallback to stale
    data — the caller's exception handler logs and marks the feed errored).
    """
    logger.info(f"Talos scraper: fetching terms page for {feed.name}")

    # Step 1: GET the terms page with a browser UA to pass Cloudflare.
    # Same discipline as every other fetch path (review 2026-10-24): no env
    # proxies (the connect-time SSRF pin would check the proxy's address),
    # capped reads, and a bounded redirect chain for the GET only.
    # allow_private_feed_urls keeps the operator's proxy, as on the generic
    # path (the guard is off there too).
    session = requests.Session()
    session.headers["User-Agent"] = _TALOS_UA
    session.trust_env = bool(self.allow_private_urls)
    session.max_redirects = 3
    proxies = None if self.allow_private_urls else dict(_NO_PROXIES)
    try:
        resp = session.get(_TALOS_TERMS_URL, timeout=_TALOS_TIMEOUT,
                           proxies=proxies, stream=True)
        try:
            resp.raise_for_status()
            page = _read_capped(resp, feed.name)
        finally:
            _close_quietly(resp)
    except Exception as e:
        _close_quietly(session)
        logger.error(f"Talos scraper: terms page GET failed: {e}")
        raise

    # Step 2: extract the CSRF authenticity_token.
    token = None
    m = _TALOS_TOKEN_RE.search(page)
    if m:
        token = m.group(1)
    else:
        m = _TALOS_TOKEN_RE_FALLBACK.search(page)
        if m:
            token = m.group(1)
    if not token:
        raise RuntimeError(
            f"Talos scraper: could not find authenticity_token in terms page "
            f"(content length={len(page)}, "
            f"'accept-terms' found={'accept-terms' in page})"
        )

    logger.info(
        f"Talos scraper: extracted authenticity_token "
        f"(length={len(token)}), posting accept-terms"
    )

    # Step 3: POST accept-terms with the token; the response body IS the list.
    try:
        post_resp = session.post(
            _TALOS_ACCEPT_URL,
            data={"authenticity_token": token, "commit": "Accept"},
            timeout=_TALOS_TIMEOUT, proxies=proxies,
            stream=True, allow_redirects=False,
        )
        # Issue #6: the blanket 3xx refusal added in 7abc9a1 was wrong for
        # THIS one call — snort.org's accept-terms success path is a 302
        # CHAIN to the list (measured 2026-10-25: POST 302 -> 302 -> list).
        # Follow a bounded same-origin chain: every hop must carry a
        # Location that stays on the snort.org origin, max 3 hops. Everything
        # else keeps failing loud: off-site handoff, missing Location, and
        # ping-pong chains all raise; no empty 3xx body is ever read as a list.
        if 300 <= post_resp.status_code < 400:
            current_url = _TALOS_ACCEPT_URL
            hops = 0
            while 300 <= post_resp.status_code < 400:
                post_resp.close()
                hops += 1
                if hops > 3:
                    raise RuntimeError(
                        "Talos scraper: accept-terms redirect chain too long "
                        "(possible ping-pong); refusing")
                location = post_resp.headers.get("location") or ""
                target = urljoin(current_url, location) if location else ""
                parsed_target = urlsplit(target) if target else None
                if (not parsed_target or parsed_target.scheme != "https"
                        or parsed_target.hostname not in _TALOS_HOSTS):
                    raise RuntimeError(
                        f"Talos scraper: accept-terms answered HTTP "
                        f"{post_resp.status_code} with a redirect Location "
                        "missing, non-HTTPS, or off the snort.org allowlist; refusing to follow")
                current_url = target
                post_resp = session.get(target, timeout=_TALOS_TIMEOUT,
                                        proxies=proxies,  # type: ignore[reportArgumentType]  # None values disable proxies at runtime
                                        stream=True,
                                        allow_redirects=False)
        try:
            post_resp.raise_for_status()
            body = _read_capped(post_resp, feed.name).strip()
            content_type = post_resp.headers.get('content-type', 'unknown')
        finally:
            _close_quietly(post_resp)
    except Exception as e:
        logger.error(f"Talos scraper: accept-terms POST failed: {e}")
        raise
    finally:
        _close_quietly(session)

    logger.info(
        f"Talos scraper: got {len(body)} bytes from accept-terms "
        f"(content-type: {content_type})"
    )
    return body


# Register the scraper so fetch_feed can dispatch to it.


# =============================================================================
# DShield (SANS ISC) recommended block list
# =============================================================================
#
# block.txt rows are tab-separated "start<TAB>end<TAB>mask<TAB>..." with the
# prefix length as a bare number (no slash), e.g.:
#   203.0.113.0	203.0.113.255	24	342	SOMENET	US	abuse@example.com
# The generic parser would ingest the start AND end addresses as two bare
# IPs and lose the netblock, so this scraper rewrites each row to CIDR
# ("203.0.113.0/24") before parsing. Fetching still goes through _fetch_url,
# so conditional GET, retries, size caps, and the SSRF guard all apply.

def _scrape_dshield_block(self: FeedIngestor, feed: FeedSource):
    content = self._fetch_url(feed)
    if content is NOT_MODIFIED:
        return NOT_MODIFIED
    lines = []
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        parts = line.split('\t')
        if len(parts) >= 3 and parts[2].strip().isdigit():
            lines.append(f"{parts[0].strip()}/{parts[2].strip()}")
    return "\n".join(lines)


# -----------------------------------------------------------------------------
# AlienVault OTX subscribed-pulses scraper (JSON feed)
#
# The OTX /indicators/export endpoint is broken upstream (504/hangs), so this
# feed pulls IPv4 indicators from the working /pulses/subscribed endpoint,
# which returns JSON:
#   {"results": [{..., "indicators": [{"indicator": "...", "type": "IPv4"}, ...]}],
#    "count": N, "next": "<url or null>"}
# Each pulse's `indicators` is an array of {indicator, type}; we keep only
# type=="IPv4" and flatten them back into the same one-IP-per-line text the
# generic parser expects, so the rest of the pipeline needs no changes.
_OTX_MAX_PAGES = 20  # guard against a runaway `next` chain
# (connect, read) seconds. OTX can take ~20-30 s to START answering a pulses
# page from some networks (measured from a deployment, 2026-09-29: DNS, TCP
# and TLS in 0.1 s, first byte 18-25 s, while other vantage points got <2 s).
# The generic 30 s read timeout then failed a page now and then, and one
# failed page fails the whole paged fetch. Connect stays short: a dead host
# should still fail fast.
_OTX_TIMEOUT = (10, 90)


def _scrape_otx_pulses(self: FeedIngestor, feed: FeedSource):
    content = self._fetch_url(feed, timeout=_OTX_TIMEOUT)
    if content is NOT_MODIFIED:
        return NOT_MODIFIED
    try:
        page = json.loads(content)
    except ValueError:
        raise RuntimeError(f"{feed.name}: OTX pulses JSON parse failed")

    lines = []
    for _ in range(_OTX_MAX_PAGES):
        for pulse in page.get('results') or []:
            for indicator in pulse.get('indicators') or []:
                if indicator.get('type') == 'IPv4':
                    value = str(indicator.get('indicator') or '').strip()
                    if value:
                        lines.append(value)
        next_url = page.get('next')
        if not next_url:
            break

        # Cap the pages we ingest: never pull a page we won't process on a
        # later iteration (avoids a wasted rate-limited call).
        if _ == _OTX_MAX_PAGES - 1:
            break

        # `next` comes from the response body, so it is attacker-influenced:
        # the key only follows it to the feed's own origin. Failing the fetch
        # (rather than stopping early) keeps the prior membership intact — a
        # silently partial page set would be recorded as a mass leave.
        if not same_origin(feed.url, next_url):
            raise RuntimeError(
                f"{feed.name}: OTX pagination pointed off-origin ({next_url}); refusing")
        headers = {}
        if feed.requires_auth:
            api_key = os.environ.get(feed.auth_env) if feed.auth_env else None
            if not api_key:
                raise RuntimeError(
                    f"{feed.name}: requires auth but env var "
                    f"'{feed.auth_env}' is not set"
                )
            if not self.key_policy.may_send(feed.auth_env, next_url):
                raise RuntimeError(self.key_policy.send_refusal(feed.auth_env, next_url))
            headers[feed.auth_header] = api_key
        response = self._get_with_retries(next_url, headers, timeout=_OTX_TIMEOUT)
        try:
            response.raise_for_status()
            raw_page = _read_capped(response, feed.name)
        finally:
            _close_quietly(response)
        try:
            page = json.loads(raw_page)
        except ValueError:
            raise RuntimeError(f"{feed.name}: OTX pulses JSON parse failed")

    return "\n".join(lines)


# HoneyDB bad-hosts scraper (JSON feed)
#
# HoneyDB authenticates with TWO headers (X-HoneyDb-ApiId + X-HoneyDb-ApiKey),
# which the generic single-var auth path can't express, so this scraper builds
# its own headers from two env vars. Serves both shipped feeds: /bad-hosts
# (community, rolling 24h window — retention accumulates the union across
# fetches) and /bad-hosts/mydata (only sensors this account operates).
# Response: JSON array of {"remote_host": "<ip>", ...}; unknown shapes are
# handled leniently so an upstream field rename degrades, not breaks.
_HONEYDB_ENV_ID = "HONEYDB_API_ID"
_HONEYDB_ENV_KEY = "HONEYDB_API_KEY"


def _scrape_honeydb(self: FeedIngestor, feed: FeedSource):
    api_id = os.environ.get(_HONEYDB_ENV_ID)
    api_key = os.environ.get(_HONEYDB_ENV_KEY)
    missing = [name for name, val in ((_HONEYDB_ENV_ID, api_id),
                                      (_HONEYDB_ENV_KEY, api_key)) if not val]
    if missing:
        raise RuntimeError(
            f"{feed.name}: requires HoneyDB credentials; missing env var(s): "
            f"{', '.join(missing)} (set both via the dashboard's Set key button)"
        )
    for var in (_HONEYDB_ENV_ID, _HONEYDB_ENV_KEY):
        if not self.key_policy.may_send(var, feed.url):
            raise RuntimeError(self.key_policy.send_refusal(var, feed.url))
    headers = {"X-HoneyDb-ApiId": api_id, "X-HoneyDb-ApiKey": api_key}
    response = self._get_with_retries(feed.url, headers)
    try:
        response.raise_for_status()
        raw_body = _read_capped(response, feed.name)
    finally:
        _close_quietly(response)
    try:
        data = json.loads(raw_body)
    except ValueError:
        raise RuntimeError(f"{feed.name}: HoneyDB JSON parse failed")
    if not isinstance(data, list):
        raise RuntimeError(f"{feed.name}: unexpected HoneyDB response shape")

    # A valid-but-empty window is normal for /mydata (your sensors saw no
    # attacks in the last 24h). NOT_MODIFIED keeps previously ingested
    # indicators alive instead of tripping the zero-indicator scraper guard.
    if not data:
        logger.info(f"{feed.name}: HoneyDB window empty; keeping prior indicators")
        return NOT_MODIFIED

    lines = []
    for entry in data:
        if isinstance(entry, dict):
            value = entry.get('remote_host') or entry.get('ip') or entry.get('host')
        else:
            value = entry
        value = str(value or '').strip()
        if value:
            lines.append(value)
    return "\n".join(lines)


# CrowdSec LAPI decisions (see crowdsec.py). The feed URL only carries the
# origin selector (?origins=crowdsec,cscli | CAPI | lists); host and path come
# from the integration's configured LAPI, which is the ONE host the bouncer
# key goes to. The LAPI is the operator's own LAN service, so the SSRF guard is
# lifted for exactly this request, the same trust the UniFi gateway gets.
_CROWDSEC_ORIGINS_RE = re.compile(r'^[A-Za-z0-9_:,-]{1,128}$')


def _scrape_crowdsec_lapi(self: FeedIngestor, feed: FeedSource):
    from threatfeedme import crowdsec
    if not self.crowdsec_lapi:
        raise RuntimeError(f"{feed.name}: set the CrowdSec LAPI URL in the dashboard's "
                           "CrowdSec panel")
    key = os.environ.get(crowdsec.ENV_BOUNCER_KEY)
    if not key:
        raise RuntimeError(f"{feed.name}: set the CrowdSec bouncer key "
                           f"({crowdsec.ENV_BOUNCER_KEY}) in the CrowdSec panel")
    params = {"type": "ban",
              # never read back what threat-feed-me itself published
              "scenarios_not_containing": crowdsec.SCENARIO_PREFIX.rstrip("/")}
    origins = (parse_qs(urlsplit(feed.url).query).get("origins") or [""])[0]
    if origins:
        if not _CROWDSEC_ORIGINS_RE.match(origins):
            raise RuntimeError(f"{feed.name}: invalid origins selector {origins!r}")
        params["origins"] = origins
    guard_was = getattr(_ssrf_guard, "active", False)
    _ssrf_guard.active = False
    try:
        session = crowdsec._session(verify=self.crowdsec_verify_ssl)
        try:
            response = session.get(f"{self.crowdsec_lapi}/v1/decisions",
                                   headers={"X-Api-Key": key, "User-Agent": "ThreatFeedMe/1.0"},
                                   params=params, timeout=60, stream=True,
                                   allow_redirects=False)
            try:
                crowdsec._check(response, "pull")
                body = _read_capped(response, feed.name)
            finally:
                _close_quietly(response)
        finally:
            _close_quietly(session)
    finally:
        _ssrf_guard.active = guard_was
    try:
        data = json.loads(body) if body.strip() else None
    except ValueError:
        raise RuntimeError(f"{feed.name}: CrowdSec LAPI answer is not JSON")
    values = crowdsec.decision_values(data)
    if not values:
        # No active bans is a normal state for a quiet sensor (the LAPI
        # answers null), not a broken fetch: keep what was ingested, like
        # HoneyDB's empty window.
        logger.info(f"{feed.name}: no active CrowdSec decisions; keeping prior indicators")
        return NOT_MODIFIED
    return "\n".join(values)


# CrowdSec Console "Raw IP List" integration: the blocklists the operator's
# Console account subscribes to, as plain text behind Basic auth. The two
# credential vars are declared by the shipped feed, so KeyPolicy binds them to
# admin.api.crowdsec.net; the integration id (a path segment) comes from the
# CrowdSec panel, validated as a slug.
def _scrape_crowdsec_console(self: FeedIngestor, feed: FeedSource):
    import base64
    from threatfeedme import crowdsec
    if not self.crowdsec_console_id:
        raise RuntimeError(f"{feed.name}: set the Console integration id in the dashboard's "
                           "CrowdSec panel")
    url = crowdsec.CONSOLE_CONTENT_URL.format(id=self.crowdsec_console_id)
    env_vars = [v.strip() for v in (feed.auth_env or "").split(",") if v.strip()]
    if len(env_vars) != 2 or not all(os.environ.get(v) for v in env_vars):
        raise RuntimeError(f"{feed.name}: set both Console integration credentials "
                           f"({', '.join(env_vars) or 'auth_env'}) with Set key")
    for var in env_vars:
        if not self.key_policy.may_send(var, url):
            raise RuntimeError(self.key_policy.send_refusal(var, url))
    token = base64.b64encode(
        f"{os.environ[env_vars[0]]}:{os.environ[env_vars[1]]}".encode()).decode()
    response = self._get_with_retries(url, {"Authorization": f"Basic {token}",
                                            "User-Agent": "ThreatFeedMe/1.0"})
    try:
        response.raise_for_status()
        return _read_capped(response, feed.name)
    finally:
        _close_quietly(response)


# =============================================================================
# CSV-column scrapers (drb-ra C2 domains, PhishTank online-valid)
# =============================================================================
#
# The domain parser wants domain/URL/hosts-file lines; a CSV row like
# "evil.example,Possible Cobalt Strike C2 Domain" fails domain validation on
# the comma (deliberately — never loosen the validator for a feed's framing).
# These scrapers reduce a CSV to one column of plain values and hand the
# result to the normal parser. Fetching goes through _fetch_url, so
# conditional GET, retries, size caps, and the SSRF guard all apply.

def _scrape_csv_column(self: FeedIngestor, feed: FeedSource, column: int):
    content = self._fetch_url(feed)
    if content is NOT_MODIFIED:
        return NOT_MODIFIED
    out = []
    # csv module (not str.split): PhishTank quotes fields, and a quoted URL
    # may legally contain commas.
    for row in csv.reader(io.StringIO(content)):
        if not row or row[0].lstrip().startswith('#'):
            continue  # drb-ra's "#domain,ioc" header
        if len(row) <= column:
            continue
        value = row[column].strip()
        if not value or value.lower() in ('domain', 'url'):
            continue  # PhishTank's unquoted "phish_id,url,..." header row
        out.append(value)
    return "\n".join(out)


def _scrape_drb_ra_domains(self: FeedIngestor, feed: FeedSource):
    """drb-ra C2IntelFeeds: '#domain,ioc' — the domain is column 0."""
    return _scrape_csv_column(self, feed, 0)


def _scrape_phishtank_urls(self: FeedIngestor, feed: FeedSource):
    """PhishTank online-valid.csv: 'phish_id,url,...' — the URL is column 1;
    the URL parser keeps the full host (see parse_domain_feed_content)."""
    return _scrape_csv_column(self, feed, 1)


def _urlhaus_csv_rows(lines):
    """Rows of a URLhaus CSV export (an iterable of lines) as dicts.

    csv.DictReader alone takes the FIRST line as the header, which for the
    live export is the '####' banner, so every row lacked a 'url' key and the
    feed failed on a valid download. Comment lines are skipped; a comment that
    parses as a field list containing 'url' becomes the header. With no such
    comment, the first data line is the header (the plain-header format)."""
    header = None

    def data():
        nonlocal header
        for n, raw in enumerate(lines):
            if n == 0:
                raw = raw.lstrip('\ufeff')
            stripped = raw.strip()
            if not stripped:
                continue
            if stripped.startswith('#'):
                fields = [f.strip() for f in next(csv.reader([stripped.lstrip('#').strip()]), [])]
                if 'url' in fields:
                    header = fields
                continue
            yield raw

    for row in csv.reader(data()):
        if header is None:
            header = row
            continue
        yield dict(zip(header, row))


def _read_urlhaus_urls(response, label: str, reopen=None) -> str:
    """The first URL of each host in a URLhaus export, one per line.

    The export lists every URL of the last 30 days and outgrew the 50 MB
    whole-body cap (32 MB in October 2026, 75 MB in December), which stopped
    the feed. Many URLs share a host, and the parser keeps one row per host
    with its first URL, so the rest is dropped as it is read. What is kept
    stays under the ordinary cap."""
    seen, urls, kept = set(), [], 0
    for row in _urlhaus_csv_rows(_iter_capped_lines(response, label, reopen)):
        value = (row.get('url') or '').strip()
        if not value:
            continue
        match = _URL_RE.match(value)
        host = _url_host(match.group(1).lower()) if match else value
        if host in seen:
            continue
        seen.add(host)
        urls.append(value)
        kept += len(value)
        if kept > _MAX_FETCH_BYTES:
            raise ResponseTooLargeError(
                f"Feed '{label}' carries more than {_MAX_FETCH_BYTES // (1024 * 1024)} MB "
                "of distinct hosts — download aborted")
    return "\n".join(urls)


def _scrape_urlhaus_keyed(self: FeedIngestor, feed: FeedSource):
    """URLhaus keyed recent.csv (issue #8). abuse.ch retired every keyless
    /downloads/ endpoint; exports now need a free Auth-Key from auth.abuse.ch
    and live at .../exports/<KEY>/recent.csv. The key travels in the URL
    PATH, so the shipped feed stores a {auth_key} template and _fetch_url
    substitutes it at fetch time (and scrubs it from every error path).

    recent.csv is quoted CSV. The live export opens with a '#' banner and its
    header is a COMMENTED line ("# id,dateadded,url,url_status,..."); a plain
    header row is also accepted (see _urlhaus_csv_rows). The domain material
    lives in the `url` column — parsed
    with the csv module, not regex lines (a quoted URL may legally contain
    commas), then handed to the normal domain pipeline."""
    content = self._fetch_url(feed, read=_read_urlhaus_urls)
    if content is NOT_MODIFIED:
        return NOT_MODIFIED
    if not content:
        # A 200 that isn't a usable export (auth error page, changed schema)
        # must not ingest zero domains — fail loud so prior membership holds.
        raise RuntimeError(
            f"{feed.name}: recent.csv carried no 'url' values — treating as "
            "a failed fetch")
    return content


# =============================================================================
# TAXII 2.1 collection (v2.5.0): a MISP, OpenCTI or commercial TAXII server
# as a feed. Parsing lives in stix_ingest.py (indicators only, unconditional
# patterns only; see its docstring for why so little is read).
# =============================================================================
#
# Membership semantics: every refresh reads the WHOLE collection and keeps
# what is current (not revoked, not past valid_until). An incremental
# added_after read would only ever see arrivals, so a withdrawn indicator
# would never leave; the churn log and vote grace need true membership. For
# the same reason a read cut short by the page cap FAILS the fetch rather
# than recording the partial set as a mass leave (the OTX rule).
#
# The feed URL is the collection (…/collections/<id>/) or its objects
# endpoint. Paging uses the TAXII 2.1 `next` token as a query parameter on
# that same URL, so a hostile server can't steer the key to another origin
# (redirects are handled by _get_following_redirects, which drops the auth
# header across origins).
_TAXII_ACCEPT = "application/taxii+json;version=2.1"
_TAXII_PAGE_LIMIT = 1000
_TAXII_MAX_PAGES = 250
_TAXII_MAX_OBJECTS = 250_000


def taxii_objects_url(url: str) -> str:
    """The objects endpoint for a collection URL, or ValueError if the URL
    isn't one (the add-feed API uses this to reject a discovery/api-root URL
    with a useful message instead of failing on every refresh)."""
    parts = urlsplit(url.strip())
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise ValueError("TAXII collection URL must be http(s)://host/…/collections/<id>/")
    path = parts.path if parts.path.endswith("/") else parts.path + "/"
    if not path.endswith("/objects/"):
        segs = [s for s in path.split("/") if s]
        if len(segs) < 2 or segs[-2] != "collections":
            raise ValueError("Paste a TAXII 2.1 collection URL ending in /collections/<id>/ "
                             "(not the discovery or API-root URL)")
        path += "objects/"
    return f"{parts.scheme.lower()}://{parts.netloc}{path}"


def _scrape_taxii21(self: FeedIngestor, feed: FeedSource):
    from urllib.parse import urlencode
    from threatfeedme.stix_ingest import indicator_values
    try:
        base = taxii_objects_url(feed.url)
    except ValueError as e:
        raise RuntimeError(f"{feed.name}: {e}")
    headers = {"User-Agent": "ThreatFeedMe/1.0", "Accept": _TAXII_ACCEPT}
    if feed.requires_auth:
        env_vars = [v.strip() for v in (feed.auth_env or "").split(",") if v.strip()]
        if len(env_vars) != 1 or not os.environ.get(env_vars[0]):
            raise RuntimeError(f"{feed.name}: set the TAXII key with Set key "
                               f"({feed.auth_env or 'no key variable'})")
        if not self.key_policy.may_send(env_vars[0], base):
            raise RuntimeError(self.key_policy.send_refusal(env_vars[0], base))
        headers[feed.auth_header or "Authorization"] = os.environ[env_vars[0]]

    objects: List[dict] = []
    seen_objects = 0
    token = None
    for _ in range(_TAXII_MAX_PAGES):
        params = {"limit": str(_TAXII_PAGE_LIMIT)}
        if token:
            params["next"] = token
        response = self._get_with_retries(f"{base}?{urlencode(params)}", headers)
        try:
            if response.status_code in (401, 403):
                raise RuntimeError(f"{feed.name}: the TAXII server refused the credentials "
                                   f"(HTTP {response.status_code})")
            if response.status_code == 406:
                raise RuntimeError(f"{feed.name}: the server doesn't speak TAXII 2.1 (HTTP 406)")
            response.raise_for_status()
            raw_env = _read_capped(response, feed.name)
        finally:
            _close_quietly(response)
        try:
            envelope = json.loads(raw_env)
        except ValueError:
            raise RuntimeError(f"{feed.name}: response is not TAXII JSON")
        page = envelope.get("objects") if isinstance(envelope, dict) else None
        if page is None:
            page = []
        if not isinstance(page, list):
            raise RuntimeError(f"{feed.name}: malformed TAXII envelope")
        seen_objects += sum(1 for o in page if isinstance(o, dict))
        if seen_objects > _TAXII_MAX_OBJECTS:
            raise RuntimeError(f"{feed.name}: collection has more than {_TAXII_MAX_OBJECTS:,} "
                               "objects; point the feed at a narrower collection")
        # Keep only indicator objects across pages so non-indicator SDOs/SROs
        # don't sit in memory until indicator_values() discards them.
        objects.extend(o for o in page if isinstance(o, dict) and o.get("type") == "indicator")
        if not envelope.get("more"):
            break
        token = envelope.get("next")
        if not isinstance(token, str) or not token or len(token) > 4096:
            raise RuntimeError(f"{feed.name}: TAXII server said more=true without a next token")
    else:
        raise RuntimeError(f"{feed.name}: collection is longer than {_TAXII_MAX_PAGES} pages; "
                           "refusing a partial read (it would look like mass removals)")

    values, stats = indicator_values(objects, feed.indicator_kind)
    logger.info(f"{feed.name}: TAXII {stats['indicators']} indicators, {len(values)} "
                f"{feed.indicator_kind} values; skipped revoked={stats['revoked']} "
                f"expired={stats['expired']} benign={stats['benign']} "
                f"conditional={stats['conditional']} other-kind={stats['other_kind']} "
                f"non-STIX={stats['not_stix']}")
    if not values:
        # Surface WHY instead of the generic "scraper returned nothing": the
        # usual cause is a collection of the other kind, or every indicator
        # being conditional (IP-and-port) patterns.
        raise RuntimeError(
            f"{feed.name}: no current {feed.indicator_kind} indicators in the collection "
            f"({stats['indicators']} indicators; {stats['other_kind']} of another kind, "
            f"{stats['conditional']} conditional, {stats['revoked'] + stats['expired']} "
            "revoked or expired)")
    return "\n".join(values)


FeedIngestor._SCRAPERS.update({
    "talos_snort": _scrape_talos,
    "dshield_block": _scrape_dshield_block,
    "otx_pulses": _scrape_otx_pulses,
    "honeydb": _scrape_honeydb,
    "crowdsec_lapi": _scrape_crowdsec_lapi,
    "crowdsec_console": _scrape_crowdsec_console,
    "drb_ra_domains": _scrape_drb_ra_domains,
    "phishtank_urls": _scrape_phishtank_urls,
    "urlhaus_keyed_csv": _scrape_urlhaus_keyed,
    "taxii21": _scrape_taxii21,
})
