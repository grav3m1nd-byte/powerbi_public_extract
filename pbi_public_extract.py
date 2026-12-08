#!/usr/bin/env python3
# pbi_public_extract.py
#
# Copyright (c) 2026 grav3m1nd-byte
# Released under the MIT License.
#
# A self-contained (standard-library-only) client for reports published to the web
# from Power BI ("publish to web" / "publish to web (public)"). Given only the public
# viewer URL, it discovers the data-plane endpoints the report's own viewer uses and
# can read the model schema, enumerate the report's visuals, and run the underlying
# queries to extract the data behind them.
#
# AUTHORIZED TESTING ONLY. Run this only against reports that are in scope for an
# engagement you are authorized to perform. "Publish to web" makes a report readable
# by anyone with the link and with no authentication; this tool automates reading it.
"""
pbi_public_extract.py - query a publish-to-web Power BI report from just its URL.

Bootstrap chain (all derived from the report's own viewer, nothing guessed):

   1. GET  https://app.powerbi.com/view?r=<r>
            -> HTML carries:  var resolvedClusterUri = '...'
                              var requestId          = '...'
                              var telemetrySessionId = '...'
            cluster host = resolvedClusterUri with '-redirect' -> '-api'

   2. GET  {cluster}/public/reports/{resourceKey}/modelsAndExploration?preferReadOnlySession=true
            headers: X-PowerBI-ResourceKey, ActivityId, RequestId
            -> models[*]        = modelId / datasetId / (sometimes) inline table schema
               exploration.report.objectId                  = reportId
               exploration.sections[].visualContainers[]    = each visual + its query
            When the inline schema is absent, POST .../conceptualschema for it.

   3. POST {cluster}/public/reports/querydata?synchronous=true
            headers: X-PowerBI-ResourceKey
            body: {"queries":[{"Query":<query>,"ApplicationContext":{...}}],
                   "cancelQueries":[],"modelId":<modelId>}

So schema, visuals and data all work from `--url` alone. A HAR capture is only an
escape hatch for when the viewer page or payload has changed shape.

Commands
    decode    --url U                 decode the r= key only, no network
    info      --url U                 bootstrap and print ids/cluster
    schema    --url U                 every table and column in the model
    visuals   --url U                 each visual and the query it runs
    structure --url U                 report -> pages -> visuals tree (--raw: payload layout)
    query     --url U --entity T ...  build + run a query (see --help)
    dump      --url U                 run every visual's query, one CSV each
    discover  [urls] --tenant ID ...  group/validate candidate resource keys by tenant
    tenant    --token T               list the tenant's publish-to-web reports (admin token)
    replay    --har F                 fallback: replay captured querydata requests
    har-schema --har F                fallback: schema from a captured HAR

Note: there is no anonymous way to enumerate a tenant's resource keys - they are
unguessable GUIDs and the public data plane offers no listing. `discover` groups keys you
supply (OSINT); `tenant` uses the authenticated Power BI Admin REST API and needs a
tenant-admin bearer token.

Global options (every command)
    -v / --verbose    progress messages to stderr
    -d / --debug      wire-level diagnostics to stderr + tracebacks (implies -v)
    --proxy URL       route all HTTP(S) through this proxy (e.g. http://127.0.0.1:8080)
    --insecure        skip TLS verification (for an intercepting proxy's self-signed cert)

Request inspection (every URL command, and replay)
    --show-request    echo the exact method/URL/headers/body of each request
    --save-request D  persist each request as JSON under D for replay / manual use

Identity overrides (every URL command)
    --resource-key K  use K as X-PowerBI-ResourceKey instead of the r= value
    --model-id ID     use ID as the modelId (e.g. a value lifted from a HAR)

Examples
    python3 pbi_public_extract.py info      "https://app.powerbi.com/view?r=..." -v
    python3 pbi_public_extract.py structure "https://app.powerbi.com/view?r=..."
    python3 pbi_public_extract.py query     "https://app.powerbi.com/view?r=..." \
            --entity Customers --columns Name,Email --count 0 --all --out staff.csv
    python3 pbi_public_extract.py query     "https://app.powerbi.com/view?r=..." \
            --entity Customers --columns '*' --show-request -d
    python3 pbi_public_extract.py query     "https://app.powerbi.com/view?r=..." \
            --entity Customers --columns '*' --pii --count 0 --all --out pii.csv
    python3 pbi_public_extract.py dump      "https://app.powerbi.com/view?r=..." --out dump

Authorized testing only: run against reports inside your engagement scope.
"""
from __future__ import annotations

import argparse
import base64
import csv
import gzip
import ipaddress
import json
import os
import re
import ssl
import sys
import time
import zlib
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Optional

# A desktop Chrome UA; some fronting layers behave differently for non-browser agents.
DEFAULT_USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
VIEWER_URL_BASE = "https://app.powerbi.com/view?r="

# Public Power BI data-plane hosts, across the commercial, US-gov and China clouds.
DATAPLANE_HOST_RE = re.compile(
    r"https://([a-z0-9-]+\.analysis\.(?:windows\.net|usgovcloudapi\.net|chinacloudapi\.cn))")

# Publish-to-web viewer links, across the commercial (app.powerbi.com), US-gov
# (app.powerbigov.us) and China (app.powerbi.cn) clouds. Used by `discover` to scrape
# candidate URLs out of a fetched page.
VIEW_LINK_RE = re.compile(
    r"https://app\.powerbi(?:gov)?\.(?:com|us|cn)/view\?r=[^\s\"'<>()]+", re.I)

CACHE_DIR = os.path.join(os.path.expanduser("~"), ".cache", "pbi_public")
CACHE_VERSION = 3  # bump whenever the cached context shape changes

# HTTP statuses worth retrying (throttling + transient gateway errors).
RETRYABLE_STATUSES = frozenset({429, 500, 502, 503, 504})

# querydata windows each response; these bound the fetch-everything pagination loop.
DEFAULT_PAGE_SIZE = 30000
MAX_PAGES = 100000

# Power BI REST API base per national cloud, for the authenticated `tenant` command.
POWERBI_API_BASES = {
    "commercial": "https://api.powerbi.com",
    "gov": "https://api.powerbigov.us",
    "china": "https://api.powerbi.cn",
}
# An r= token as it appears inside a view URL anywhere in an admin-API response body.
R_TOKEN_RE = re.compile(r"[?&]r=([A-Za-z0-9\-_%.]+)")

# ---- PII detection (query --pii) ----
# Value matchers. Each finds a candidate inside a cell; digit/structure validation
# (Luhn, mod-97, octet range, SSN rules, ...) happens in the detector functions so
# plain IDs, ZIPs and version strings do not slip through.
PII_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
# Optional +, then digits separated by the usual phone glue (space . - ( )).
PII_PHONE_RE = re.compile(r"(?<![\w.])\+?\d[\d\s().\-]{5,}\d(?![\w])")
PII_SSN_RE = re.compile(r"(?<!\d)(\d{3})[- ](\d{2})[- ](\d{4})(?!\d)")
PII_CC_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?<=\d)")
PII_IPV4_RE = re.compile(r"(?<![\w.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\w.])")
PII_IPV6_RE = re.compile(r"(?<![\w:])[0-9A-Fa-f:]{2,}:[0-9A-Fa-f:.]{2,}(?![\w])")
PII_IBAN_RE = re.compile(r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}[A-Z0-9]{11,30}(?![A-Za-z0-9])")
PII_MAC_RE = re.compile(r"(?<![\w:.-])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![\w:-])")
PII_NINO_RE = re.compile(
    r"(?<![A-Za-z0-9])[ABCEGHJ-PRSTW-Z][ABCEGHJ-NPRSTW-Z]\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D]"
    r"(?![A-Za-z0-9])", re.I)
PII_ADDRESS_RE = re.compile(
    r"\b\d{1,6}[A-Za-z]?\s+(?:[A-Za-z0-9.'\-]+\s+){0,4}"
    r"(?:Street|St|Avenue|Ave|Boulevard|Blvd|Road|Rd|Lane|Ln|Drive|Dr|Court|Ct|Place|Pl|"
    r"Square|Sq|Terrace|Ter|Way|Parkway|Pkwy|Highway|Hwy|Circle|Cir|Trail|Trl|Close|"
    r"Crescent|Cres|Walk|Row|Alley|Plaza)\b\.?", re.I)
# A comma-joined coordinate pair; the pair shape (two signed decimals) is what tells geo
# apart from a lone decimal such as a price, so 2 fractional digits is enough.
PII_GEO_RE = re.compile(r"(?<![\d.])(-?\d{1,3}\.\d{2,})\s*,\s*(-?\d{1,3}\.\d{2,})(?![\d.])")
# Disqualifiers so a phone match does not also fire on an SSN, a date, or a decimal.
PII_PHONE_NOT_RE = re.compile(
    r"\d{3}[- ]\d{2}[- ]\d{4}"                               # SSN shape
    r"|\d{4}[-/]\d{1,2}[-/]\d{1,2}|\d{1,2}[-/]\d{1,2}[-/]\d{2,4}"  # date shape
    r"|[+]?\d+\.\d+")                                        # single-dot decimal
PII_DATE_RE = re.compile(
    r"(?<![\d/])(?:\d{4}[-/]\d{1,2}[-/]\d{1,2}|\d{1,2}[-/]\d{1,2}[-/]\d{2,4})(?![\d/])")

# Column-name hints. A secondary signal only: a name hit plus one confirming value flags
# a column, and (for name-only kinds like dob/passport/name, whose values are too generic
# to stand alone) a name hit is *required*. A boolean "EmailOptIn" is never flagged on
# name alone because a confirming value must also be present.
PII_EMAIL_NAME_RE = re.compile(r"e[\-_ ]?mail", re.I)
PII_PHONE_NAME_RE = re.compile(
    r"(?:\bphone\b|\bmobile\b|\bcell(?:phone)?\b|\btel(?:ephone)?\b|\bfax\b|"
    r"\bmsisdn\b|\bwhatsapp\b)", re.I)
PII_SSN_NAME_RE = re.compile(r"\bssn\b|social\s*security|\bsin\b", re.I)
PII_CC_NAME_RE = re.compile(
    r"credit\s*card|debit\s*card|\bcard\s*(?:no|num|number|#)|\bpan\b|\bccnum", re.I)
PII_IBAN_NAME_RE = re.compile(r"\biban\b|bank\s*account|account\s*(?:no|num|number)", re.I)
PII_IP_NAME_RE = re.compile(r"\bip\b|ip[\s_]*addr|ipv4|ipv6|\bclient\s*ip\b", re.I)
PII_MAC_NAME_RE = re.compile(r"\bmac\b|mac[\s_]*addr|hardware\s*addr", re.I)
PII_NINO_NAME_RE = re.compile(r"\bnino\b|national\s*insurance|\bni\s*(?:no|number)\b", re.I)
PII_ADDRESS_NAME_RE = re.compile(r"address|\bstreet\b|\baddr\b|mailing|\bcity\b|postal", re.I)
PII_GEO_NAME_RE = re.compile(
    r"lat(?:itude)?\b|long(?:itude)?\b|\blng\b|coordinates?|\bgeo\b|\bgps\b", re.I)
PII_DOB_NAME_RE = re.compile(r"\bdob\b|birth|\bborn\b|d\.?o\.?b", re.I)
PII_PASSPORT_NAME_RE = re.compile(r"passport", re.I)
PII_DL_NAME_RE = re.compile(r"driver|licen[cs]e|\bdln\b|\bdl\s*(?:no|num|number)\b", re.I)
PII_NAME_NAME_RE = re.compile(
    r"\b(?:full\s*name|first\s*name|last\s*name|sur\s*name|given\s*name|"
    r"middle\s*name|legal\s*name|name)\b", re.I)
# Header of a person-identifier column, used to attach the owner's name to each PII row.
# Requires the word "name" (optionally qualified) so an "Employee ID" is not mistaken for it.
PII_NAME_COLUMN_RE = re.compile(
    r"\b(?:full|first|last|sur|given|middle|legal|display|preferred|employee|staff|"
    r"contact|person)?\s*name\b", re.I)


# ============================================================ logging / verbosity
# Two independent switches, set once from the CLI in main():
#   VERBOSE  (-v/--verbose) : high-level progress to stderr, prefixed "[*]".
#   DEBUG    (-d/--debug)   : wire-level diagnostics to stderr, prefixed "[debug]";
#                             implies verbose, and prints full tracebacks on error.
# All human-facing chatter goes to stderr so stdout stays clean for data (previews,
# CSV paths, JSON) and can be piped without the logging getting in the way.
VERBOSE = False
DEBUG = False
PROXY: Optional[str] = None   # set from --proxy; routes every request through it
INSECURE = False              # set from --insecure; skips TLS verification
_opener = None                # lazily built urllib opener bound to PROXY/INSECURE


def log_progress(message: str) -> None:
    """Progress line to stderr, shown with --verbose or --debug."""
    if VERBOSE or DEBUG:
        sys.stderr.write(message if message.endswith("\n") else message + "\n")


def log_debug(message: str) -> None:
    """Diagnostic line to stderr, shown only with --debug."""
    if DEBUG:
        sys.stderr.write("[debug] " + (message if message.endswith("\n") else message + "\n"))


def log_warning(message: str) -> None:
    """Warning to stderr, always shown regardless of the verbosity switches."""
    sys.stderr.write(message if message.endswith("\n") else message + "\n")


# ============================================================ r= decoding
def base64url_decode(value: str) -> bytes:
    """Decode a base64url string, tolerating missing padding."""
    value = value.strip().replace("-", "+").replace("_", "/")
    value += "=" * (-len(value) % 4)
    try:
        return base64.b64decode(value)
    except Exception:
        raise SystemExit("[x] r= value is not valid base64 (usually truncated on copy)")


def decode_resource_param(value: str) -> dict:
    """Return {'k': resourceKey, 't': tenantId, ...} from a URL, query string or bare key.

    The `r` parameter of a publish-to-web URL is base64url(JSON). The JSON's `k` is the
    resource key used as the X-PowerBI-ResourceKey header. Secure (AAD) embeds carry an
    opaque token here instead and do not decode offline."""
    value = value.strip().strip("'\"")
    if "r=" in value:
        query_string = urllib.parse.urlparse(value).query or value
        params = urllib.parse.parse_qs(query_string)
        if "r" not in params:
            raise SystemExit("[x] no r= parameter in that URL")
        value = urllib.parse.unquote(params["r"][0])
    try:
        decoded = json.loads(base64url_decode(value))
    except SystemExit:
        raise
    except Exception:
        raise SystemExit("[x] r= payload is not JSON - secure (AAD) embeds do not decode offline")
    if not isinstance(decoded, dict) or "k" not in decoded:
        raise SystemExit(f"[x] unexpected r= payload keys: {list(decoded)[:10]}")
    return decoded


# ============================================================ HTTP
def _decompress(body: bytes, headers: dict) -> bytes:
    """Undo Content-Encoding. A compressed body naively decoded as utf-8 looks like
    'not JSON', so this must run before any parse. brotli is optional."""
    encoding = ""
    for name, value in (headers or {}).items():
        if name.lower() == "content-encoding":
            encoding = (value or "").lower()
    if not body:
        return body
    if "br" in encoding:
        try:
            import brotli  # optional third-party module
            return brotli.decompress(body)
        except Exception:
            return body
    if "gzip" in encoding or body[:2] == b"\x1f\x8b":
        try:
            return gzip.decompress(body)
        except Exception:
            return body
    if "deflate" in encoding:
        for window_bits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):  # zlib- and raw-deflate
            try:
                return zlib.decompress(body, window_bits)
            except Exception:
                continue
    return body


def parse_json_lenient(text: str) -> Any:
    """Parse JSON that may carry a BOM, an anti-XSSI prefix, or JSONP wrapping."""
    if not text:
        return None
    trimmed = text.lstrip("﻿").strip()
    for prefix in (")]}',", ")]}'", "while(1);", "throw 1;"):
        if trimmed.startswith(prefix):
            trimmed = trimmed[len(prefix):].lstrip()
            break
    if trimmed[:1] in ("{", "["):
        try:
            return json.loads(trimmed)
        except Exception:
            return None
    jsonp_match = re.match(r"^[A-Za-z_$][\w$.]*\((.*)\)\s*;?$", trimmed, re.S)  # name({...});
    if jsonp_match:
        try:
            return json.loads(jsonp_match.group(1))
        except Exception:
            return None
    return None


def _urlopen(request: urllib.request.Request, timeout: int):
    """urlopen, honouring --proxy and --insecure. Builds one opener lazily and reuses it,
    since PROXY/INSECURE do not change within a run."""
    global _opener
    if not PROXY and not INSECURE:
        return urllib.request.urlopen(request, timeout=timeout)
    if _opener is None:
        handlers: list = []
        if PROXY:
            log_debug(f"routing HTTP(S) through proxy {PROXY}")
            handlers.append(urllib.request.ProxyHandler({"http": PROXY, "https": PROXY}))
        if INSECURE:
            log_debug("TLS verification disabled (--insecure)")
            handlers.append(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
        _opener = urllib.request.build_opener(*handlers)
    return _opener.open(request, timeout=timeout)


def http_request(method: str, url: str, headers: dict | None = None, body: Any = None,
                 timeout: int = 90, retries: int = 3,
                 raw_body: bool = False) -> tuple[int, dict, str]:
    """Minimal HTTP client. Returns (status, response_headers, text).

    Decompresses the body, retries transient 429/5xx with Retry-After backoff, and under
    --debug logs the method/URL and the response status/size/elapsed. `body` is JSON by
    default; pass raw_body=True to send pre-serialized bytes/str verbatim."""
    request_headers = {"User-Agent": DEFAULT_USER_AGENT, "Accept": "*/*"}
    request_headers.update(headers or {})
    payload_bytes = None
    if body is not None:
        payload_bytes = body if raw_body else json.dumps(body).encode()
        if isinstance(payload_bytes, str):
            payload_bytes = payload_bytes.encode()
        request_headers.setdefault("Content-Type", "application/json;charset=UTF-8")

    last_result: tuple[int, dict, str] = (0, {}, "")
    for attempt in range(retries):
        log_debug(f"{method} {url}" + (f" (attempt {attempt + 1}/{retries})" if attempt else ""))
        started = time.monotonic()
        request = urllib.request.Request(url, data=payload_bytes, headers=request_headers, method=method)
        try:
            with _urlopen(request, timeout) as response:
                response_headers = dict(response.headers)
                text = _decompress(response.read(), response_headers).decode("utf-8", "replace")
                log_debug(f"  -> {response.status} {len(text)}B "
                          f"{(time.monotonic() - started) * 1000:.0f}ms "
                          f"ct={content_type(response_headers) or '-'}")
                return response.status, response_headers, text
        except urllib.error.HTTPError as err:
            response_headers = dict(err.headers)
            error_text = _decompress(err.read(), response_headers).decode("utf-8", "replace")
            last_result = (err.code, response_headers, error_text)
            log_debug(f"  -> HTTP {err.code} {len(error_text)}B "
                      f"{(time.monotonic() - started) * 1000:.0f}ms")
            if err.code in RETRYABLE_STATUSES and attempt < retries - 1:
                wait_seconds = float(err.headers.get("Retry-After") or 2 ** attempt)
                log_warning(f"[!] {err.code}, waiting {wait_seconds:.0f}s")
                time.sleep(min(wait_seconds, 60))
                continue
            return last_result
        except urllib.error.URLError as err:
            log_debug(f"  -> connection error: {err.reason}")
            return 0, {}, f"connection error: {err.reason}"
    return last_result


# ============================================================ request inspection
# --show-request / --save-request surface the exact bytes a command sends, so a request
# can be reproduced with curl / another client or fed back via `query --query-file`.
def _body_for_record(body: Any) -> Any:
    """Normalize a request body to something JSON-serializable for display/saving."""
    if isinstance(body, (bytes, bytearray)):
        try:
            return json.loads(body.decode("utf-8", "replace"))
        except Exception:
            return body.decode("utf-8", "replace")
    return body


def print_request(method: str, url: str, headers: dict, body: Any = None,
                  label: str = "request") -> None:
    """Pretty-print one request to stdout inside a box (for --show-request)."""
    box_width = 68
    print(f"\n┌─ {label} " + "─" * max(0, box_width - len(label) - 4))
    print(f"│ {method} {url}")
    for name, value in (headers or {}).items():
        print(f"│   {name}: {value}")
    body = _body_for_record(body)
    if body is not None:
        print("│ body:")
        rendered = body if isinstance(body, str) else json.dumps(body, indent=2, ensure_ascii=False)
        for line in rendered.splitlines():
            print(f"│   {line}")
    print("└" + "─" * (box_width - 1))


def write_request_record(directory: str, name: str, method: str, url: str,
                         headers: dict, body: Any = None) -> str:
    """Write one request as a JSON record to directory/req_<name>.json (--save-request)."""
    os.makedirs(directory, exist_ok=True)
    record = {"method": method, "url": url, "headers": headers, "body": _body_for_record(body)}
    safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", name)
    path = os.path.join(directory, f"req_{safe_name}.json")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(record, handle, indent=2, ensure_ascii=False)
    log_progress(f"[*] saved request -> {path}")
    return path


def write_response_record(directory: str, name: str, status: int, text: str) -> str:
    """Write one raw response body to directory/resp_<name>.json (--save-response).

    The body is saved verbatim (pretty-printed when it parses as JSON) so the exact DSR /
    ValueDicts / DM0 shape is preserved for offline decoding of dictionary-encoded columns."""
    os.makedirs(directory, exist_ok=True)
    safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", name)
    path = os.path.join(directory, f"resp_{safe_name}.json")
    parsed = parse_json_lenient(text)
    with open(path, "w", encoding="utf-8") as handle:
        if parsed is not None:
            json.dump(parsed, handle, indent=2, ensure_ascii=False)
        else:
            handle.write(text)
    log_progress(f"[*] saved response (HTTP {status}, {len(text)}B) -> {path}")
    return path


# ============================================================ cluster resolution
def _scrape_js_var(html: str, var_name: str) -> Optional[str]:
    """Pull a `var name = '...'` string literal out of the viewer HTML."""
    match = re.search(r"var\s+" + re.escape(var_name) + r"\s*=\s*'([^']*)'", html)
    return match.group(1) if match else None


def to_api_host(cluster_url: Optional[str]) -> Optional[str]:
    """resolvedClusterUri is normally a '-redirect' host; the API lives on '-api'."""
    if not cluster_url:
        return None
    cluster_url = cluster_url.rstrip("/")
    if "-redirect." in cluster_url:
        cluster_url = cluster_url.replace("-redirect.", "-api.", 1)
    return cluster_url


def candidate_hosts(cluster_url: Optional[str]) -> list[str]:
    """Hosts to try, best first.

    The '-redirect' host answers 403 with an EMPTY body for these paths, which surfaces
    as 'did not return JSON'. The '-api' host answers 401 + JSON or 200. We try the
    normalized '-api' form first, then the original, then a derived '-redirect'."""
    hosts: list[str] = []

    def add(host: Optional[str]) -> None:
        if host and host not in hosts:
            hosts.append(host)

    cluster_url = (cluster_url or "").rstrip("/")
    if not cluster_url:
        return hosts
    add(to_api_host(cluster_url))
    add(cluster_url)
    if "-api." in cluster_url:
        add(cluster_url.replace("-api.", "-redirect.", 1))
    return hosts


# Known data-plane error codes -> plain-English cause, for the fetch diagnostics.
DATAPLANE_ERROR_HINTS = {
    "UnableToFindKeyInDBorCacheException":
        "this cluster does not know the resource key - report unpublished/expired, or wrong cluster",
    "TokenExpired": "the resource key has expired",
    "KeyNotFound": "resource key unknown to this cluster",
    "ReportNotFound": "the report no longer exists",
}


def content_type(headers: dict) -> str:
    """Case-insensitive Content-Type lookup."""
    for name, value in (headers or {}).items():
        if name.lower() == "content-type":
            return value
    return ""


def fetch_models_and_exploration(hosts: list[str], resource_key: str, headers: dict,
                                 save_raw: str | None = None, show_request: bool = False,
                                 save_request: str | None = None) -> tuple[str, dict]:
    """GET modelsAndExploration from the first candidate host that returns real JSON.

    Returns (host_that_worked, payload). On total failure, raise SystemExit with a
    per-host diagnostic so the cause (wrong host, expired key, HTML interstitial) is
    obvious."""
    diagnostics = []
    for index, host in enumerate(hosts):
        url = f"{host}/public/reports/{resource_key}/modelsAndExploration?preferReadOnlySession=true"
        if show_request:
            print_request("GET", url, headers, label=f"modelsAndExploration [{index}]")
        if save_request:
            write_request_record(save_request, f"mex_{index}", "GET", url, headers)
        log_progress(f"[*] GET {url}")
        status, response_headers, text = http_request("GET", url, headers=headers)
        payload = parse_json_lenient(text)
        ctype = content_type(response_headers)
        if status == 200 and payload is not None:
            log_debug(f"modelsAndExploration OK from candidate [{index}] {host}")
            return host, payload

        # Build a human diagnostic for this candidate; collected and raised if all fail.
        note = f"      {host}\n        HTTP {status}  content-type={ctype or 'none'}  {len(text)} bytes"
        if not text.strip():
            note += "\n        body is EMPTY (typical of a -redirect host, not the API host)"
        elif "html" in ctype.lower() or text.lstrip()[:1] == "<":
            note += "\n        body is HTML, not JSON (wrong host / login or error interstitial)"
        else:
            note += f"\n        body[:200]={text.strip()[:200]!r}"
        if isinstance(payload, dict):
            err = payload.get("error") or {}
            code = err.get("code") or (err.get("pbi.error") or {}).get("code")
            if code:
                hint = DATAPLANE_ERROR_HINTS.get(code, "")
                note += f"\n        error.code={code}" + (f" ({hint})" if hint else "")
        diagnostics.append(note)
        log_debug(f"candidate [{index}] {host} rejected (HTTP {status}, ct={ctype or '-'})")

        if save_raw:
            try:
                os.makedirs(save_raw, exist_ok=True)
                path = os.path.join(save_raw, f"mex_{index}.txt")
                with open(path, "w", encoding="utf-8", errors="replace") as handle:
                    handle.write(f"URL: {url}\nSTATUS: {status}\nCONTENT-TYPE: {ctype}\n\n{text}")
                diagnostics.append(f"        saved raw body -> {path}")
            except Exception as err:
                diagnostics.append(f"        (could not save raw body: {err})")

    raise SystemExit(
        "[x] modelsAndExploration did not return usable JSON.\n\n"
        + "\n\n".join(diagnostics)
        + "\n\n    What to do:\n"
          "      - 403 + empty body  -> you are on the -redirect host; use the -api host\n"
          "      - 401 + UnableToFindKeyInDBorCacheException -> wrong cluster, or the key\n"
          "        is unpublished/expired\n"
          "      - HTML -> the request did not reach the Power BI data plane\n"
          "    Re-run with --save-raw raw_out to keep the exact bodies."
    )


# ============================================================ tolerant extraction
# The modelsAndExploration payload is not a fixed schema across tenants / report
# versions: the model block has appeared under both `models` and `model`, key casing
# varies, and each visual's query is a JSON *string* wrapping
#   {"Commands":[{"SemanticQueryDataShapeCommand":{"Query":{From,Select}}}]}
# so From/Select are NOT at the top level. Everything below therefore searches the tree
# by key name rather than walking a hardcoded path.

def ci_field(mapping: Any, key: str, default: Any = None) -> Any:
    """Case-insensitive single-level dict lookup."""
    if not isinstance(mapping, dict):
        return default
    for name, value in mapping.items():
        if isinstance(name, str) and name.lower() == key.lower():
            return value
    return default


def find_all(obj: Any, keys: set, results: list | None = None, path: str = "") -> list:
    """Recursively collect (path, key, value) for every key whose lowercase form is in
    `keys`, anywhere in the nested structure."""
    if results is None:
        results = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            key_lower = key.lower() if isinstance(key, str) else ""
            child_path = f"{path}.{key}" if path else str(key)
            if key_lower in keys:
                results.append((child_path, key, value))
            find_all(value, keys, results, child_path)
    elif isinstance(obj, list):
        for i, value in enumerate(obj):
            find_all(value, keys, results, f"{path}[{i}]")
    return results


def first_string(mapping: dict, names: tuple) -> Optional[str]:
    """First non-empty string value among the named keys of `mapping` (case-insensitive)."""
    for name in names:
        value = ci_field(mapping, name)
        if isinstance(value, str) and value:
            return value
    return None


def _columns_in(table_obj: dict) -> list[dict]:
    """Column dicts directly under a table's columns/properties/measures lists."""
    columns = []
    for list_key in ("columns", "properties", "measures"):
        items = ci_field(table_obj, list_key)
        if isinstance(items, list):
            for item in items:
                if not isinstance(item, dict):
                    continue
                name = first_string(item, ("name", "columnName"))
                if name:
                    columns.append({"name": name,
                                    "type": first_string(item, ("type", "dataType", "dataCategory"))})
    return columns


def extract_tables(payload: Any) -> list[dict]:
    """Collect table schemas, tolerant to shape: the modelsAndExploration `tables`/`columns`
    form AND the conceptualschema `entities`/`properties` form, whatever the casing.
    Columns are de-duplicated per table and preserve first-seen order."""
    tables: dict[str, dict] = {}

    def add(name: str, columns: list[dict]) -> None:
        entry = tables.setdefault(name, {"name": name, "columns": []})
        existing = {c["name"] for c in entry["columns"]}
        entry["columns"].extend(c for c in columns if c["name"] not in existing)

    for wanted_keys in ({"tables", "tableschemas"}, {"entities"}):
        for _, _, table_list in find_all(payload, wanted_keys):
            for table_obj in (table_list if isinstance(table_list, list) else [table_list]):
                if not isinstance(table_obj, dict):
                    continue
                name = first_string(table_obj, ("name", "tableName", "entityName"))
                if not name:
                    continue
                add(name, _columns_in(table_obj))
    return list(tables.values())


def extract_query_objects(blob: Any) -> list[dict]:
    """Find every object that looks like a SemanticQuery Query (has both From and Select),
    descending through JSON strings as well as native dicts/lists."""
    found: list[dict] = []

    def walk(node: Any) -> None:
        if isinstance(node, str):
            stripped = node.strip()
            if stripped[:1] in ("{", "["):
                try:
                    walk(json.loads(stripped))
                except Exception:
                    return
        elif isinstance(node, dict):
            if ci_field(node, "From") is not None and ci_field(node, "Select") is not None:
                found.append(node)
                return
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(blob)
    return found


def _visual_title(container: dict) -> Optional[str]:
    """The visual type (e.g. 'tableEx', 'card') from a container's parsed config."""
    config = ci_field(container, "config")
    if isinstance(config, str):
        try:
            config = json.loads(config)
        except Exception:
            config = None
    if isinstance(config, dict):
        return (ci_field(ci_field(config, "singleVisual") or {}, "visualType")
                or ci_field(config, "name"))
    return None


def extract_visuals(payload: Any) -> list[dict]:
    """Flat list of visual containers with the query object(s) parsed out of each."""
    visuals = []
    for _, _, container_list in find_all(payload, {"visualcontainers"}):
        for container in (container_list if isinstance(container_list, list) else [container_list]):
            if not isinstance(container, dict):
                continue
            raw_query = ci_field(container, "query")
            queries = extract_query_objects(raw_query) if raw_query is not None else []
            visuals.append({
                "index": len(visuals),
                "id": ci_field(container, "id"),
                "title": _visual_title(container),
                "queries": queries,
                "query": queries[0] if queries else None,
                "raw_query": raw_query,
            })
    return visuals


def summarize_query(query: dict) -> tuple[list[str], list[str]]:
    """(entities, select-column-names) for one Query object - used by visuals/structure."""
    entities = []
    for from_clause in (ci_field(query, "From") or []):
        entity = ci_field(from_clause, "Entity") if isinstance(from_clause, dict) else None
        if isinstance(entity, str) and entity not in entities:
            entities.append(entity)
    column_names = []
    for select_node in (ci_field(query, "Select") or []):
        name = ci_field(select_node, "Name") if isinstance(select_node, dict) else None
        properties = [v for _, _, v in find_all(select_node, {"property"}) if isinstance(v, str)]
        column_names.append(name or (properties[0] if properties else "?"))
    return entities, column_names


def extract_sections(payload: Any) -> list[dict]:
    """Ordered report pages, each with its visuals summarised. Tolerant to nesting/casing.

    Produces the hierarchy `visualContainers` flattens away, so `structure` can show
    report -> page -> visual. Each visual keeps the stable container id so it maps back
    to the flat `visuals` index used by `query --visual N`."""
    seen_ids: set[int] = set()
    sections = []
    for _, _, section_list in find_all(payload, {"sections"}):
        for section in (section_list if isinstance(section_list, list) else [section_list]):
            if not isinstance(section, dict) or ci_field(section, "visualContainers") is None:
                continue
            if id(section) in seen_ids:  # same section reachable by several tree paths
                continue
            seen_ids.add(id(section))

            visual_rows, non_data_count = [], 0
            for container in (ci_field(section, "visualContainers") or []):
                if not isinstance(container, dict):
                    continue
                raw_query = ci_field(container, "query")
                queries = extract_query_objects(raw_query) if raw_query is not None else []
                if queries:
                    entities, column_names = summarize_query(queries[0])
                else:
                    entities, column_names = [], []
                    non_data_count += 1  # slicers / text boxes / shapes carry no query
                visual_rows.append({
                    "title": _visual_title(container) or "visual",
                    "id": ci_field(container, "id"),
                    "entities": entities,
                    "ncols": len(column_names),
                    "has_query": bool(queries),
                })

            order = len(sections)
            sections.append({
                "order": order,
                "name": ci_field(section, "name") or order,
                "display": ci_field(section, "displayName") or ci_field(section, "name") or f"section {order}",
                "visuals": visual_rows,
                "empty": non_data_count,
            })
    return sections


def fetch_conceptual_schema(cluster_url: str, resource_key: str, model_id: str,
                            save_raw: str | None = None, show_request: bool = False,
                            save_request: str | None = None) -> Any:
    """POST conceptualschema for the full table/column list when the inline schema is
    absent (visuals only reveal the columns they actually use). The response shape drifts
    across versions, so it is handed straight to extract_tables, which is shape-tolerant."""
    numeric_model_id = int(model_id) if str(model_id).isdigit() else model_id
    url = f"{cluster_url}/public/reports/conceptualschema"
    body = {"modelIds": [numeric_model_id]}
    headers = {"X-PowerBI-ResourceKey": resource_key, "Content-Type": "application/json;charset=UTF-8"}
    if show_request:
        print_request("POST", url, headers, body, label="conceptualschema")
    if save_request:
        write_request_record(save_request, "conceptualschema", "POST", url, headers, body)
    log_progress(f"[*] POST {url} (modelId={model_id})")
    status, _, text = http_request("POST", url, headers={"X-PowerBI-ResourceKey": resource_key}, body=body)
    if save_raw:
        try:
            os.makedirs(save_raw, exist_ok=True)
            with open(os.path.join(save_raw, "conceptualschema.txt"), "w",
                      encoding="utf-8", errors="replace") as handle:
                handle.write(f"URL: {url}\nSTATUS: {status}\n\n{text}")
        except Exception:
            pass
    payload = parse_json_lenient(text)
    if status == 200 and payload is not None:
        return payload
    log_warning(f"[!] conceptualschema HTTP {status}; staying with visual-derived columns")
    return None


# ============================================================ report context + cache
@dataclass
class ReportContext:
    """Everything resolved for one report: ids, cluster, schema and parsed visuals.

    `raw_payload` holds the modelsAndExploration JSON for `structure --raw`; it is kept
    out of the on-disk cache (repr/compare excluded, serialized separately)."""

    resource_key: str
    tenant_id: Optional[str]
    cluster: str
    request_id: Optional[str]
    activity_id: Optional[str]
    model_id: Optional[str]
    dataset_id: Optional[str]
    report_id: Optional[str]
    tables: list
    visuals: list
    sections: list
    cache_version: int = CACHE_VERSION
    raw_payload: Optional[dict] = field(default=None, repr=False, compare=False)

    @classmethod
    def from_cache(cls, data: dict) -> "ReportContext":
        """Build from a cached dict, ignoring unknown keys and mapping the version field."""
        return cls(
            resource_key=data["resource_key"],
            tenant_id=data.get("tenant_id"),
            cluster=data["cluster"],
            request_id=data.get("request_id"),
            activity_id=data.get("activity_id"),
            model_id=data.get("model_id"),
            dataset_id=data.get("dataset_id"),
            report_id=data.get("report_id"),
            tables=data.get("tables") or [],
            visuals=data.get("visuals") or [],
            sections=data.get("sections") or [],
            cache_version=data.get("v", CACHE_VERSION),
        )

    def to_cache(self) -> dict:
        """Serializable dict for the on-disk cache (raw_payload intentionally omitted)."""
        return {
            "resource_key": self.resource_key,
            "tenant_id": self.tenant_id,
            "cluster": self.cluster,
            "request_id": self.request_id,
            "activity_id": self.activity_id,
            "model_id": self.model_id,
            "dataset_id": self.dataset_id,
            "report_id": self.report_id,
            "tables": self.tables,
            "visuals": self.visuals,
            "sections": self.sections,
            "v": self.cache_version,
        }


def read_cache(resource_key: str) -> Optional[dict]:
    """Load a cached context dict by resource key, or None."""
    path = os.path.join(CACHE_DIR, resource_key + ".json")
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                return json.load(handle)
        except Exception:
            return None
    return None


def write_cache(resource_key: str, data: dict) -> None:
    """Persist a context dict by resource key (best-effort; failure is non-fatal)."""
    try:
        os.makedirs(CACHE_DIR, exist_ok=True)
        with open(os.path.join(CACHE_DIR, resource_key + ".json"), "w", encoding="utf-8") as handle:
            json.dump(data, handle)
    except Exception as err:
        log_debug(f"could not cache bootstrap: {err}")


def _find_model_identity(payload: Any) -> tuple[Optional[str], Optional[str]]:
    """(model_id, dataset_id) from the first model-ish object anywhere in the payload."""
    for _, _, model_list in find_all(payload, {"models", "model"}):
        for model in (model_list if isinstance(model_list, list) else [model_list]):
            if not isinstance(model, dict):
                continue
            model_id = ci_field(model, "id")
            dataset_id = ci_field(model, "dbName") or ci_field(model, "name")
            if model_id is not None or dataset_id:
                return model_id, dataset_id
    return None, None


def _find_report_id(payload: Any) -> Optional[str]:
    """The report objectId from the exploration block."""
    for _, _, report in find_all(payload, {"report"}):
        if isinstance(report, dict):
            object_id = ci_field(report, "objectId")
            if object_id:
                return object_id
    return None


def build_report_context(url: str | None = None, cluster_override: str | None = None,
                         use_cache: bool = True, save_raw: str | None = None,
                         show_request: bool = False, save_request: str | None = None,
                         resource_key: str | None = None,
                         model_id: str | None = None) -> ReportContext:
    """Resolve r= -> resource key, cluster, modelId, datasetId, reportId, schema, visuals.

    resource_key / model_id override what the r= payload and modelsAndExploration give,
    for a secure embed that won't decode or a modelId the payload hides (e.g. values
    lifted from a HAR). An override skips the cache so it never reads or writes stale ids."""
    if url is None and not resource_key:
        raise SystemExit("[x] need --url (or --resource-key)")

    # Resource key: from the decoded r= unless explicitly overridden. A failed decode is
    # only tolerated when the caller supplied a key (the secure-embed escape hatch).
    decoded = {}
    if url:
        try:
            decoded = decode_resource_param(url)
        except SystemExit:
            if not resource_key:
                raise
    resource_key = resource_key or decoded.get("k")
    if not resource_key:
        raise SystemExit("[x] no resource key - pass a decodable --url or --resource-key KEY")
    model_id_override = model_id
    # An identity override (explicit key or model id) skips the cache entirely, so it
    # never reads or writes a context keyed by the decoded value.
    is_override = bool(model_id_override) or (resource_key != decoded.get("k"))

    if use_cache and not cluster_override and not is_override:
        cached = read_cache(resource_key)
        if cached and cached.get("v") == CACHE_VERSION:
            log_progress(f"[*] using cached bootstrap for {resource_key}")
            return ReportContext.from_cache(cached)

    # Step 1: fetch the viewer HTML and scrape the cluster + telemetry ids out of it.
    viewer_url = url if url.startswith("http") else VIEWER_URL_BASE + urllib.parse.quote(url)
    viewer_headers = {"Accept": "text/html,application/xhtml+xml"}
    if show_request:
        print_request("GET", viewer_url, viewer_headers, label="viewer page")
    if save_request:
        write_request_record(save_request, "viewer", "GET", viewer_url, viewer_headers)
    log_progress(f"[*] GET {viewer_url}")
    status, _, html = http_request("GET", viewer_url, headers=viewer_headers)
    if status != 200:
        log_warning(f"[!] viewer page returned HTTP {status}")
    log_debug(f"viewer page {len(html)} bytes")

    resolved_cluster = _scrape_js_var(html, "resolvedClusterUri")
    request_id = _scrape_js_var(html, "requestId")
    activity_id = _scrape_js_var(html, "telemetrySessionId")
    log_debug(f"resolvedClusterUri={resolved_cluster!r} requestId={request_id!r} "
              f"activityId={activity_id!r}")

    cluster_url = cluster_override or to_api_host(resolved_cluster)
    if not cluster_url:  # fall back to any data-plane host named in the HTML body
        hosts_in_html = DATAPLANE_HOST_RE.findall(html)
        if hosts_in_html:
            cluster_url = "https://" + hosts_in_html[0]
            log_progress(f"[*] cluster from HTML body: {cluster_url}")
    if not cluster_url:
        raise SystemExit(
            "[x] could not determine the cluster host.\n"
            "    The viewer page did not expose resolvedClusterUri (empty value usually means\n"
            "    the key is invalid or the report was unpublished). If you know the host, pass\n"
            "    --cluster https://wabi-<region>-<x>-primary-api.analysis.windows.net\n"
            "    e.g. https://wabi-west-europe-e-primary-api.analysis.windows.net"
        )
    log_progress(f"[*] cluster: {cluster_url}")

    api_headers = {"X-PowerBI-ResourceKey": resource_key, "Accept": "application/json"}
    if activity_id:
        api_headers["ActivityId"] = activity_id
    if request_id:
        api_headers["RequestId"] = request_id

    # Step 2: fetch modelsAndExploration and parse schema / visuals / pages out of it.
    cluster_url, report_payload = fetch_models_and_exploration(
        candidate_hosts(cluster_url), resource_key, api_headers,
        save_raw=save_raw, show_request=show_request, save_request=save_request)

    visuals = extract_visuals(report_payload)
    sections = extract_sections(report_payload)
    log_debug(f"parsed {len(visuals)} visual(s), {len(sections)} section(s)")

    model_id, dataset_id = _find_model_identity(report_payload)
    if model_id_override:
        model_id = model_id_override
    report_id = _find_report_id(report_payload)
    log_debug(f"modelId={model_id} datasetId={dataset_id} reportId={report_id}")

    # Step 3: schema - inline first; if absent, ask the data plane for the conceptual schema.
    tables = extract_tables(report_payload)
    if not tables and model_id is not None:
        log_progress("[*] no inline schema; requesting conceptualschema")
        conceptual = fetch_conceptual_schema(
            cluster_url, resource_key, model_id,
            save_raw=save_raw, show_request=show_request, save_request=save_request)
        if conceptual:
            tables = extract_tables(conceptual)
            log_progress(f"[*] conceptualschema -> {len(tables)} table(s)")
    log_debug(f"schema has {len(tables)} table(s)")

    if not tables and not visuals:
        raise SystemExit(
            "[x] modelsAndExploration returned JSON but nothing recognisable inside it.\n"
            "    No table schemas and no visual containers were found.\n"
            "    Run `structure --raw` to dump the payload layout, or --save-raw DIR to keep it."
        )

    context = ReportContext(
        resource_key=resource_key,
        tenant_id=decoded.get("t"),
        cluster=cluster_url,
        request_id=request_id,
        activity_id=activity_id,
        model_id=model_id,
        dataset_id=dataset_id,
        report_id=report_id,
        tables=tables,
        visuals=visuals,
        sections=sections,
    )
    context.raw_payload = report_payload  # for `structure --raw`; not cached
    if use_cache and not is_override:
        write_cache(resource_key, context.to_cache())
    return context


def report_context_from_args(args: argparse.Namespace) -> ReportContext:
    """build_report_context() wired from a parsed URL-command namespace."""
    return build_report_context(
        args.url, args.cluster, use_cache=not args.no_cache, save_raw=args.save_raw,
        show_request=getattr(args, "show_request", False),
        save_request=getattr(args, "save_request", None),
        resource_key=getattr(args, "resource_key", None),
        model_id=getattr(args, "model_id", None),
    )


# ============================================================ query building
def columns_for_entity(tables: list[dict], entity: str) -> Optional[list[dict]]:
    """Column dicts for `entity` from the extracted table list, or None."""
    for table in tables or []:
        if (table.get("name") or "").lower() == (entity or "").lower():
            return table.get("columns") or []
    return None


def entities_in_visuals(context: ReportContext) -> list[str]:
    """Entity names referenced by the report's own visuals (fallback when no schema)."""
    entities = []
    for visual in context.visuals:
        for query in visual.get("queries") or []:
            for entity in summarize_query(query)[0]:
                if entity not in entities:
                    entities.append(entity)
    return entities


def _source_and_property(select_node: dict) -> tuple[Optional[str], Optional[str]]:
    """(source_alias, property) from a Select node across Column/Measure/Aggregation."""
    node = ci_field(select_node, "Column") or ci_field(select_node, "Measure")
    if not node:
        expression = ci_field(ci_field(select_node, "Aggregation") or {}, "Expression") or {}
        node = ci_field(expression, "Column") or ci_field(expression, "Measure") or {}
    source_ref = ci_field(ci_field(node, "Expression") or {}, "SourceRef") or {}
    return ci_field(source_ref, "Source"), ci_field(node, "Property")


def entity_columns_from_visuals(context: ReportContext, entity: str) -> list[str]:
    """Columns referenced for `entity` across every visual query, in first-seen order.

    When the inline/conceptual schema is unavailable, each visual still spells out the
    exact entity name and the columns/measures it pulls - enough to build a query. This
    only ever sees columns the report actually uses, not the full table."""
    entity_lower = (entity or "").lower()
    columns, seen = [], set()
    for visual in context.visuals:
        for query in visual.get("queries") or []:
            alias_to_entity = {ci_field(f, "Name"): ci_field(f, "Entity")
                               for f in (ci_field(query, "From") or []) if isinstance(f, dict)}
            for select_node in (ci_field(query, "Select") or []):
                if not isinstance(select_node, dict):
                    continue
                source_alias, prop = _source_and_property(select_node)
                if prop and (alias_to_entity.get(source_alias) or "").lower() == entity_lower \
                        and prop not in seen:
                    seen.add(prop)
                    columns.append(prop)
    return columns


def resolve_entity_columns(context: ReportContext, entity: str) -> tuple[list[str], Optional[str]]:
    """Column names for `entity`: schema payload first, else synthesized from visuals.
    Returns (names, source) where source is 'schema', 'visuals', or None."""
    schema_cols = columns_for_entity(context.tables, entity)
    if schema_cols:
        return [c.get("name") for c in schema_cols], "schema"
    synthesized = entity_columns_from_visuals(context, entity)
    if synthesized:
        return synthesized, "visuals"
    return [], None


def build_query(entity: str, columns: list[str], count: int = 1000,
                data_volume: int = 4) -> tuple[dict, dict]:
    """Build a (Query, Binding) pair projecting `columns` of one entity.

    The Binding's Projections MUST list every Select index or the server silently omits
    the column and still returns 200."""
    selects, projections = [], []
    for index, column in enumerate(columns):
        selects.append({
            "Column": {"Expression": {"SourceRef": {"Source": "t"}}, "Property": column},
            "Name": f"{entity}.{column}",
        })
        projections.append(index)
    query = {
        "Version": 2,
        "From": [{"Name": "t", "Entity": entity}],
        "Select": selects,
    }
    binding = {
        "Primary": {"Groupings": [{"Projections": projections}]},
        "DataReduction": {"DataVolume": data_volume, "Primary": {"Window": {"Count": count}}},
        "Version": 1,
    }
    return query, binding


# ============================================================ query execution
def _page_binding(query: dict, base_binding: dict | None, window: int) -> dict:
    """Binding for one page: reuse the visual's own binding if given (preserving its
    groupings/aggregations), else project the Select in order; always set the row window
    to `window`. Deep-copies so a cached binding is never mutated."""
    if base_binding is None:
        select_count = len(query.get("Select") or [])
        return {
            "Primary": {"Groupings": [{"Projections": list(range(select_count))}]},
            "DataReduction": {"DataVolume": 4, "Primary": {"Window": {"Count": window}}},
            "Version": 1,
        }
    binding = json.loads(json.dumps(base_binding))
    reduction = binding.setdefault("DataReduction", {})
    reduction.setdefault("DataVolume", 4)
    reduction.setdefault("Primary", {})["Window"] = {"Count": window}
    return binding


def execute_query(context: ReportContext, query: dict, count: int = 1000,
                  binding: dict | None = None, show_request: bool = False,
                  save_request: str | None = None, request_name: str = "query",
                  save_response: str | None = None,
                  page_size: int = DEFAULT_PAGE_SIZE,
                  max_pages: int = MAX_PAGES) -> tuple[list[str], list[list]]:
    """POST SemanticQueryDataShapeCommand(s) and return (columns, rows).

    count<=0 means 'every row': the server caps each response, so we follow the DSR
    restart token (DS[0].RT), resend it, and concatenate pages until it stops or repeats.
    A positive count is an upper bound on total rows. --show-request/--save-request
    capture the first page's request; --save-response writes every page's raw body."""
    fetch_all = not count or count <= 0
    remaining = None if fetch_all else count
    url = f"{context.cluster}/public/reports/querydata?synchronous=true"
    request_headers = {"X-PowerBI-ResourceKey": context.resource_key,
                       "Content-Type": "application/json;charset=UTF-8"}

    columns: list[str] | None = None
    all_rows: list[list] = []
    restart_token = None
    seen_tokens: set[str] = set()
    page_num = 0

    while True:
        page_num += 1
        window = page_size if fetch_all else min(page_size, remaining)
        command = {"SemanticQueryDataShapeCommand":
                   {"Query": query, "Binding": _page_binding(query, binding, window)}}
        query_entry = {
            "Query": {"Commands": [command]},
            "CacheKey": "", "QueryId": "",
            "ApplicationContext": {
                "DatasetId": context.dataset_id,
                "Sources": [{"ReportId": context.report_id}],
            },
        }
        if restart_token is not None:  # continuation page: carry the token forward
            query_entry["RestartTokens"] = restart_token
        body = {"queries": [query_entry], "cancelQueries": [], "modelId": context.model_id}

        if show_request and page_num == 1:
            print_request("POST", url, request_headers, body, label=f"querydata ({request_name})")
        if save_request and page_num == 1:
            write_request_record(save_request, request_name, "POST", url, request_headers, body)
        page_note = f" page {page_num}, window {window}" if (fetch_all or page_num > 1) else ""
        log_progress(f"[*] POST {url} (modelId={context.model_id}){page_note}")

        status, _, text = http_request(
            "POST", url, headers={"X-PowerBI-ResourceKey": context.resource_key}, body=body)
        if save_response:
            write_response_record(save_response, f"{request_name}_p{page_num}", status, text)
        if status != 200:
            if all_rows:  # keep what we already have rather than failing the whole pull
                log_warning(f"[!] querydata HTTP {status} on page {page_num}; "
                            f"returning {len(all_rows)} row(s) gathered so far")
                break
            raise SystemExit(f"[x] querydata HTTP {status}\n    {text.strip()[:800]}")

        page_columns, page_rows, restart_token = rows_and_restart_token(json.loads(text))
        if columns is None:
            columns = page_columns
        all_rows.extend(page_rows)
        log_debug(f"page {page_num}: +{len(page_rows)} row(s) (total {len(all_rows)}), "
                  f"restart_token={'yes' if restart_token else 'no'}")
        if remaining is not None:
            remaining -= len(page_rows)
            if remaining <= 0:
                break
        if not restart_token or not page_rows:  # nothing more to fetch
            break
        token_signature = json.dumps(restart_token, sort_keys=True)
        if token_signature in seen_tokens:  # same token back -> no progress; stop, don't loop
            log_debug("restart token repeated; stopping pagination")
            break
        seen_tokens.add(token_signature)
        if page_num >= max_pages:
            log_warning(f"[!] stopped after {page_num} pages")
            break

    all_rows = all_rows if remaining is None else all_rows[:count]
    return columns or [], all_rows


# ============================================================ DSR (result) decoding
# A querydata response carries its rows in a DataShapeResult (DSR) that comes in two
# dialects. Both are handled: _expand_flat_stream() for the flat scalar stream,
# _decode_row_objects() for the object-per-row form.
def _expand_flat_stream(stream: list, width: int) -> list:
    """Expand the flat DM0 cell stream into a flat list of cell values.

    `{"R": n}` repeats the value from the SAME COLUMN one row up (i.e. `width` cells
    back), NOT the previous cell. `{"Ø": n}` is n nulls, `{"T": V}` a literal. Reading R
    against the previous cell produces plausible-but-wrong rows, so this matters."""
    cells: list = []
    for item in stream:
        if isinstance(item, dict) and len(item) == 1:
            (marker, operand), = item.items()
            if marker == "R":  # repeat same-column value `operand` times
                repeats = int(operand) if isinstance(operand, (int, float)) else 1
                prev_in_column = len(cells) - width
                cells.extend([cells[prev_in_column]] * repeats
                             if prev_in_column >= 0 else [None] * repeats)
                continue
            if marker == "Ø":  # "Ø" - run of nulls
                nulls = int(operand) if isinstance(operand, (int, float)) and not isinstance(operand, bool) else 1
                cells.extend([None] * nulls)
                continue
            if marker == "T":  # tagged literal value
                cells.append(item.get("V"))
                continue
        cells.append(item)
    return cells


def _resolve_dict_value(value: Any, dict_name: Optional[str], value_dicts: dict) -> Any:
    """Dictionary-encoded cells arrive as an int index into value_dicts[dict_name]."""
    if dict_name and isinstance(value, int) and not isinstance(value, bool):
        lookup = value_dicts.get(dict_name)
        if isinstance(lookup, list) and 0 <= value < len(lookup):
            return lookup[value]
    return value


def _decode_row_objects(rows_raw: list, column_keys: list, dict_names: list,
                        value_dicts: dict) -> list[list]:
    """Decode the object-per-row DSR form: each item is a row object carrying either a
    positional "C" array or named keys (G0/M0/D0 ...), with "R"/"Ø" as *bitmasks* (bit i
    -> column i repeats the previous row / is null). This is the form that makes a naive
    reader emit whole cell dicts as values."""
    column_count = len(column_keys) or 1
    rows, previous_row = [], [None] * column_count
    for item in rows_raw:
        if not isinstance(item, dict):
            row = [item] + [None] * (column_count - 1)
            rows.append(row)
            previous_row = row
            continue
        repeat_mask = item.get("R") or 0          # bit i set -> column i repeats previous row
        null_mask = item.get("Ø") or 0       # bit i set -> column i is null
        row = [None] * column_count
        packed = item.get("C")
        if isinstance(packed, list):               # positional: values packed in order
            packed_index = 0
            for i in range(column_count):
                if repeat_mask & (1 << i):
                    row[i] = previous_row[i]
                elif null_mask & (1 << i):
                    row[i] = None
                else:
                    row[i] = packed[packed_index] if packed_index < len(packed) else None
                    packed_index += 1
        else:                                       # keyed: values under column keys (G0...)
            for i in range(column_count):
                key = column_keys[i] if i < len(column_keys) else None
                if repeat_mask & (1 << i):
                    row[i] = previous_row[i]
                elif null_mask & (1 << i):
                    row[i] = None
                elif key is not None and key in item:
                    row[i] = item[key]
                else:
                    row[i] = previous_row[i]        # omitted key -> repeat previous value
        row = [_resolve_dict_value(row[i], dict_names[i] if i < len(dict_names) else None, value_dicts)
               for i in range(column_count)]
        rows.append(row)
        previous_row = row
    return rows


def rows_from_response(response: dict) -> tuple[list[str], list[list]]:
    """Return (columns, rows) from the first result set that carries data.

    Handles both DSR dialects: the flat scalar stream with {"R":n}/{"Ø":n} run markers,
    and the object-per-row form (keyed G0/M0/D0, or positional "C" with R/Ø bitmasks)."""
    for result_set in response.get("results", []) or []:
        data = (result_set.get("result") or {}).get("data") or {}
        descriptor = data.get("descriptor") or {}
        selects = descriptor.get("Select") or descriptor.get("select") or []
        # column_keys = per-column row-object key (G0...); column_names = header (Table.Column)
        column_keys = [(s.get("Value") or s.get("value") or f"G{i}") for i, s in enumerate(selects)]
        column_names = [(s.get("Name") or s.get("name") or s.get("Value") or f"col{i}")
                        for i, s in enumerate(selects)]
        dict_names = [(s.get("DN") or s.get("dn")) for s in selects]  # value-dict name per column

        dsr = data.get("dsr") or {}
        datasets = dsr.get("DS") or []
        if not datasets:
            continue
        dataset = datasets[0]
        value_dicts = dataset.get("ValueDicts") or dsr.get("ValueDicts") or {}

        # gather every DM* window under the primary hierarchy into one row stream
        cell_stream: list = []
        for window in (dataset.get("PH") or dataset.get("PG") or []):
            if isinstance(window, dict):
                for key in window:
                    if key.startswith("DM") and isinstance(window[key], list):
                        cell_stream.extend(window[key])
        if not cell_stream and isinstance(dataset.get("DM0"), list):
            cell_stream = dataset["DM0"]
        if not cell_stream:
            continue

        # The inline "S" schema (first row object) carries the per-column value-dict name
        # (DN) keyed by the column's G-name; descriptor.Select omits it, so without this the
        # dictionary-encoded columns come back as their raw integer codes.
        schema_item = next((item for item in cell_stream
                            if isinstance(item, dict) and isinstance(item.get("S"), list)), None)
        if schema_item:
            if not column_keys:
                column_keys = [s.get("N") for s in schema_item["S"] if isinstance(s, dict)]
                column_names = column_names or column_keys
            dn_by_key = {s.get("N"): (s.get("DN") or s.get("dn"))
                         for s in schema_item["S"] if isinstance(s, dict)}
            dict_names = [dn_by_key.get(key) or (dict_names[i] if i < len(dict_names) else None)
                          for i, key in enumerate(column_keys)]

        is_row_object = any(
            isinstance(item, dict)
            and ("C" in item or "S" in item or any(k and k in item for k in column_keys))
            for item in cell_stream[:8]
        )
        log_debug(f"DSR dialect={'row-object' if is_row_object else 'flat-stream'}, "
                  f"{len(column_keys) or '?'} column(s)")

        if is_row_object:
            if not column_keys:
                column_keys = ["G0"]
            return (column_names or column_keys,
                    _decode_row_objects(cell_stream, column_keys, dict_names, value_dicts))

        column_count = len(column_keys) or 1
        flat = _expand_flat_stream(cell_stream, column_count)
        columns = column_names or column_keys or [f"col{i}" for i in range(column_count)]
        if len(flat) % column_count:
            log_warning(f"[!] {len(flat)} cells is not a multiple of {column_count} columns - "
                        "row boundaries may be wrong for this visual")
        rows = [flat[i:i + column_count] for i in range(0, len(flat), column_count)
                if len(flat[i:i + column_count]) == column_count]
        # Dictionary-encoded columns arrive in the flat stream as int codes too; resolve
        # them the same way the row-object path does, or strings come back as indices.
        if any(dict_names):
            rows = [[_resolve_dict_value(row[i], dict_names[i] if i < len(dict_names) else None,
                                         value_dicts)
                     for i in range(column_count)] for row in rows]
        return columns, rows
    return [], []


def rows_and_restart_token(response: dict) -> tuple[list[str], list[list], Any]:
    """(columns, rows, restart_token) - the token signals the result was windowed."""
    columns, rows = rows_from_response(response)
    restart_token = None
    for result_set in response.get("results", []) or []:
        datasets = (((result_set.get("result") or {}).get("data") or {}).get("dsr") or {}).get("DS") or []
        if datasets and isinstance(datasets[0], dict):
            restart_token = datasets[0].get("RT") or datasets[0].get("Rt") or datasets[0].get("rt")
            break
    return columns, rows, restart_token


# ============================================================ PII detection
def looks_like_phone(value: str) -> bool:
    """True if `value` contains a phone-shaped run of 7-15 digits.

    A bare integer is only accepted at 10-11 digits (US/E.164 national length); any
    other length needs a '+' prefix or separator glue to qualify, which keeps 5- and
    8-digit record IDs out of the phone bucket."""
    for candidate in PII_PHONE_RE.findall(value):
        candidate = candidate.strip()
        if PII_DATE_RE.search(candidate):
            continue  # a date/timestamp swallowed into the run - not a phone
        if PII_PHONE_NOT_RE.fullmatch(candidate):
            continue  # an SSN or a plain decimal - not a phone
        digits = re.sub(r"\D", "", candidate)
        if not 7 <= len(digits) <= 15:
            continue
        has_shape = any(ch in candidate for ch in "+ .-()")
        if has_shape or len(digits) in (10, 11):
            return True
    return False


def _luhn_ok(digits: str) -> bool:
    """Luhn (mod-10) checksum - the gate that separates a real PAN from any digit run."""
    total, parity = 0, len(digits) % 2
    for position, char in enumerate(digits):
        digit = ord(char) - 48
        if position % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def looks_like_credit_card(value: str) -> bool:
    """True if `value` holds a 13-19 digit, Luhn-valid PAN with a plausible brand IIN."""
    for match in PII_CC_RE.finditer(value):
        digits = re.sub(r"\D", "", match.group())
        if 13 <= len(digits) <= 19 and digits[0] in "23456" and _luhn_ok(digits):
            return True
    return False


def looks_like_ssn(value: str) -> bool:
    """True if `value` holds a structurally valid US SSN (AAA-GG-SSSS, '-' or space)."""
    for area, group, serial in PII_SSN_RE.findall(value):
        if area in ("000", "666") or area[0] == "9":
            continue
        if group == "00" or serial == "0000":
            continue
        return True
    return False


def looks_like_ip(value: str) -> bool:
    """True if `value` holds a valid IPv4 or IPv6 address."""
    for candidate in PII_IPV4_RE.findall(value):
        parts = candidate.split(".")
        if all(part.isdigit() and 0 <= int(part) <= 255 for part in parts):
            return True
    for candidate in PII_IPV6_RE.findall(value):
        try:
            ipaddress.ip_address(candidate)
            return True
        except ValueError:
            continue
    return False


def _iban_ok(iban: str) -> bool:
    """ISO 13616 mod-97 check (==1) after the standard head-to-tail rotation."""
    rotated = iban[4:] + iban[:4]
    try:
        numeric = "".join(str(int(ch, 36)) for ch in rotated)
    except ValueError:
        return False
    return int(numeric) % 97 == 1


def looks_like_iban(value: str) -> bool:
    """True if `value` holds a mod-97-valid IBAN (spaces ignored)."""
    for candidate in PII_IBAN_RE.findall(value.replace(" ", "")):
        if _iban_ok(candidate):
            return True
    return False


def looks_like_mac(value: str) -> bool:
    return bool(PII_MAC_RE.search(value))


def looks_like_nino(value: str) -> bool:
    return bool(PII_NINO_RE.search(value))


def looks_like_address(value: str) -> bool:
    return bool(PII_ADDRESS_RE.search(value))


def looks_like_geo(value: str) -> bool:
    """True if `value` holds an in-range 'lat, long' coordinate pair."""
    for lat, lon in PII_GEO_RE.findall(value):
        if abs(float(lat)) <= 90 and abs(float(lon)) <= 180:
            return True
    return False


def looks_like_date(value: str) -> bool:
    return bool(PII_DATE_RE.search(value))


def _looks_like_person_name(value: str) -> bool:
    """A corroborating check for name-gated 'name' columns: letters plus the usual name
    punctuation, no digits. Only consulted when the column NAME already says 'name'."""
    stripped = value.strip()
    return (1 < len(stripped) <= 60
            and bool(re.fullmatch(r"[^\W\d_][\w'’.\- ]{1,59}", stripped, re.UNICODE))
            and not any(ch.isdigit() for ch in stripped))


def _alnum_id_matcher(lo: int, hi: int):
    """Corroborating check for name-gated id columns (passport/licence): a single
    alphanumeric token of length lo..hi that contains at least one digit."""
    pattern = re.compile(r"[A-Za-z0-9]{%d,%d}" % (lo, hi))
    def matcher(value: str) -> bool:
        token = value.strip()
        return bool(pattern.fullmatch(token)) and any(ch.isdigit() for ch in token)
    return matcher


# Registry of every PII kind --pii can flag. `value` tests a single cell; `name` is the
# column-name hint; `name_required` marks kinds whose values are too generic to stand on
# their own (a date, a name, a short id), so they fire only when the column name says so.
PII_DETECTORS: dict[str, dict] = {
    "email":           {"value": lambda v: bool(PII_EMAIL_RE.search(v)),
                        "name": PII_EMAIL_NAME_RE, "name_required": False},
    "phone":           {"value": looks_like_phone,
                        "name": PII_PHONE_NAME_RE, "name_required": False},
    "ssn":             {"value": looks_like_ssn,
                        "name": PII_SSN_NAME_RE, "name_required": False},
    "credit_card":     {"value": looks_like_credit_card,
                        "name": PII_CC_NAME_RE, "name_required": False},
    "iban":            {"value": looks_like_iban,
                        "name": PII_IBAN_NAME_RE, "name_required": False},
    "ip":              {"value": looks_like_ip,
                        "name": PII_IP_NAME_RE, "name_required": False},
    "mac":             {"value": looks_like_mac,
                        "name": PII_MAC_NAME_RE, "name_required": False},
    "nino":            {"value": looks_like_nino,
                        "name": PII_NINO_NAME_RE, "name_required": False},
    "address":         {"value": looks_like_address,
                        "name": PII_ADDRESS_NAME_RE, "name_required": False},
    "geo":             {"value": looks_like_geo,
                        "name": PII_GEO_NAME_RE, "name_required": False},
    "dob":             {"value": looks_like_date,
                        "name": PII_DOB_NAME_RE, "name_required": True},
    "passport":        {"value": _alnum_id_matcher(6, 9),
                        "name": PII_PASSPORT_NAME_RE, "name_required": True},
    "drivers_license": {"value": _alnum_id_matcher(5, 20),
                        "name": PII_DL_NAME_RE, "name_required": True},
    "name":            {"value": _looks_like_person_name,
                        "name": PII_NAME_NAME_RE, "name_required": True},
}

PII_KINDS = tuple(PII_DETECTORS)


def detect_pii_columns(columns: list[str], rows: list[list], threshold: float = 0.5,
                       min_matches: int = 1,
                       kinds: list[str] | None = None) -> list[dict]:
    """Classify which columns carry PII, by the actual VALUES fetched.

    A column is flagged for a kind only when the share of its non-empty values matching
    that kind is >= `threshold` with >= `min_matches` absolute hits. The column NAME never
    keeps a column on its own: it is a scope for name-gated kinds (dob, passport,
    drivers_license, name), whose values are too generic to stand alone, and otherwise
    just a reported signal. A column whose cells are integers, nulls or other non-PII
    placeholders therefore does not match - even when it is named "phone" or "email" -
    because nothing in it matches the pattern. Returns one dict per (column, kind):
    {index, name, kind, rate, matches, total, basis}, column order preserved. `basis` is
    'values' or 'name+values'. `kinds` limits the scan (default: every kind)."""
    selected = list(kinds) if kinds else list(PII_KINDS)
    findings: list[dict] = []
    for index, name in enumerate(columns):
        values = [str(row[index]) for row in rows
                  if index < len(row) and row[index] not in (None, "")]
        total = len(values)
        if total == 0:
            continue  # no values to confirm against; a name alone never flags a column
        name_text = str(name)
        for kind in selected:
            detector = PII_DETECTORS[kind]
            name_hit = bool(detector["name"] and detector["name"].search(name_text))
            if detector["name_required"] and not name_hit:
                continue  # generic-valued kinds are scoped by the column name
            value_fn = detector["value"]
            matches = sum(1 for value in values if value_fn(value)) if value_fn else 0
            rate = matches / total
            if matches >= min_matches and rate >= threshold:
                findings.append({"index": index, "name": name_text, "kind": kind,
                                 "rate": rate, "matches": matches, "total": total,
                                 "basis": "name+values" if name_hit else "values"})
    return findings


def _resolve_pii_kinds(spec: str | None) -> list[str]:
    """Parse --pii-kinds (comma list, or 'all'/None) into validated kind names."""
    if not spec or spec.strip().lower() == "all":
        return list(PII_KINDS)
    requested = [part.strip().lower() for part in spec.split(",") if part.strip()]
    unknown = [kind for kind in requested if kind not in PII_DETECTORS]
    if unknown:
        raise SystemExit(f"[x] unknown --pii-kinds {unknown}; choose from: {', '.join(PII_KINDS)}")
    # Preserve registry order, drop duplicates.
    return [kind for kind in PII_KINDS if kind in requested]


def project_columns(columns: list[str], rows: list[list],
                    keep: list[int]) -> tuple[list[str], list[list]]:
    """Reduce (columns, rows) to only the column indices in `keep`, preserving order."""
    new_columns = [columns[i] for i in keep]
    new_rows = [[row[i] if i < len(row) else None for i in keep] for row in rows]
    return new_columns, new_rows


def drop_null_columns(columns: list[str], rows: list[list]) -> tuple[list[str], list[list]]:
    """Drop columns that are null/empty in every row (--no-nulls)."""
    keep = [j for j in range(len(columns))
            if any(j < len(row) and row[j] not in (None, "") for row in rows)]
    return project_columns(columns, rows, keep)


def row_has_real_value(row: list) -> bool:
    """True if the row holds at least one real value - a non-null that is not a bare
    integer. A row of only integers is unresolved Power BI dictionary codes (no real
    data); used by --drop-coded-rows to filter those out."""
    for value in row:
        if value in (None, ""):
            continue
        if isinstance(value, bool):          # bool is a real value, not a code
            return True
        if isinstance(value, int):           # bare integer = unresolved dictionary index
            continue
        return True                          # string / float / other = real data
    return False


def find_name_columns(columns: list[str]) -> list[int]:
    """Indices of person-name columns, to attach the PII owner's name to each row.

    Matches on the column name alone (the part after the last '.'), so the entity prefix
    - e.g. 'Staff Listing - MF West Region.' repeated on every column - is never matched."""
    found = []
    for index, name in enumerate(columns):
        short = str(name).rsplit(".", 1)[-1]
        if PII_NAME_COLUMN_RE.search(short):
            found.append(index)
    return found


def value_is_pii(value: Any, kinds: set[str]) -> bool:
    """True if `value` itself matches any of `kinds`. Used to blank the non-PII cells
    (integer dictionary codes, nulls, placeholders) inside a flagged column."""
    if value in (None, ""):
        return False
    text = str(value)
    for kind in kinds:
        fn = PII_DETECTORS[kind]["value"]
        if fn and fn(text):
            return True
    return False


def filter_pii_values(rows: list[list], col_kinds: list[set[str]],
                      drop_empty_rows: bool = True, mask: bool = False,
                      context_cols: set[int] | None = None) -> tuple[list[list], int, int]:
    """Blank every cell that is not itself valid PII for its column's matched kinds, so a
    flagged column shows only real values and not the codes/nulls around them. With `mask`,
    the kept PII values are redacted (XXX-XX-1234) for evidence instead of shown in full.

    `col_kinds[j]` is the set of kinds flagged for projected column j. `context_cols` are
    identifier columns (the owner's name): their valid values are shown for every retained
    row but do NOT by themselves keep a row. Returns (rows, kept_cell_count,
    blanked_cell_count); with `drop_empty_rows`, rows with no PII in any *subject* column
    are dropped."""
    context_cols = context_cols or set()
    out, kept, blanked = [], 0, 0
    for row in rows:
        new_row, has_value = [], False
        for index, value in enumerate(row):
            kinds = col_kinds[index] if index < len(col_kinds) else set()
            if value_is_pii(value, kinds):
                new_row.append(mask_pii_value(value, kinds) if mask else value)
                if index not in context_cols:   # name columns don't keep a row on their own
                    has_value = True
                kept += 1
            else:
                new_row.append(None)
                if value not in (None, ""):
                    blanked += 1
        if has_value or not drop_empty_rows:
            out.append(new_row)
    return out, kept, blanked


# ---- evidence masking (query --evidence) ----
# Each masker reveals only a non-identifying fragment of a matched value, leaving any
# surrounding text intact, so a report can prove exposure without reproducing the PII.
def _mask_tail(text: str, keep: int = 4) -> str:
    """Mask every alphanumeric except the last `keep`, preserving separators."""
    positions = [i for i, ch in enumerate(text) if ch.isalnum()]
    reveal = set(positions[-keep:]) if keep > 0 and len(positions) > keep else (
        set() if keep <= 0 else set(positions))
    return "".join(ch if (not ch.isalnum() or i in reveal) else "X"
                   for i, ch in enumerate(text))


def _mask_email(value: str) -> str:
    def repl(match: re.Match) -> str:
        local, _, domain = match.group().partition("@")
        head = local[:2] if len(local) >= 2 else local[:1]
        return f"{head}{'*' * max(1, len(local) - len(head))}@{domain}"
    return PII_EMAIL_RE.sub(repl, value)


def _mask_phone(value: str) -> str:
    def repl(match: re.Match) -> str:
        cand = match.group()
        if PII_DATE_RE.search(cand) or PII_PHONE_NOT_RE.fullmatch(cand.strip()):
            return cand
        return _mask_tail(cand, 4)
    return PII_PHONE_RE.sub(repl, value)


def _mask_ssn(value: str) -> str:
    return PII_SSN_RE.sub(lambda m: f"XXX-XX-{m.group(3)}", value)


def _mask_credit_card(value: str) -> str:
    def repl(match: re.Match) -> str:
        digits = re.sub(r"\D", "", match.group())
        if 13 <= len(digits) <= 19 and digits[0] in "23456" and _luhn_ok(digits):
            return _mask_tail(match.group(), 4)
        return match.group()
    return PII_CC_RE.sub(repl, value)


def _mask_iban(value: str) -> str:
    def repl(match: re.Match) -> str:
        s = match.group()
        if _iban_ok(s) and len(s) > 8:
            return s[:4] + "X" * (len(s) - 8) + s[-4:]
        return s
    return PII_IBAN_RE.sub(repl, value.replace(" ", ""))


def _mask_ip(value: str) -> str:
    def repl4(match: re.Match) -> str:
        parts = match.group().split(".")
        if all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
            return f"{parts[0]}.{parts[1]}.x.x"
        return match.group()
    def repl6(match: re.Match) -> str:
        cand = match.group()
        try:
            ipaddress.ip_address(cand)
        except ValueError:
            return cand
        return cand.split(":")[0] + ":xxxx:…"
    return PII_IPV6_RE.sub(repl6, PII_IPV4_RE.sub(repl4, value))


def _mask_mac(value: str) -> str:
    def repl(match: re.Match) -> str:
        s = match.group()
        sep = ":" if ":" in s else "-"
        return sep.join(s.split(sep)[:3] + ["XX", "XX", "XX"])
    return PII_MAC_RE.sub(repl, value)


def _mask_nino(value: str) -> str:
    return PII_NINO_RE.sub(lambda m: re.sub(r"\d", "X", m.group()), value)


def _mask_address(value: str) -> str:
    return PII_ADDRESS_RE.sub(
        lambda m: re.sub(r"^\d{1,6}[A-Za-z]?", "XXX", m.group(), count=1), value)


def _mask_geo(value: str) -> str:
    def repl(match: re.Match) -> str:
        return f"{match.group(1).split('.')[0]}.x, {match.group(2).split('.')[0]}.x"
    return PII_GEO_RE.sub(repl, value)


def _mask_dob(value: str) -> str:
    """Reveal only the year; mask month and day."""
    def repl(match: re.Match) -> str:
        s = match.group()
        year = re.search(r"\d{4}", s)
        masked = re.sub(r"\d", "X", s)
        if year:
            start = year.start()
            masked = masked[:start] + year.group() + masked[start + 4:]
        return masked
    return PII_DATE_RE.sub(repl, value)


def _mask_person_name(value: str) -> str:
    return re.sub(r"[^\W\d_]+",
                  lambda m: m.group()[0] + "*" * (len(m.group()) - 1) if len(m.group()) > 1
                  else m.group(), value)


PII_MASKERS: dict[str, Any] = {
    "email": _mask_email, "phone": _mask_phone, "ssn": _mask_ssn,
    "credit_card": _mask_credit_card, "iban": _mask_iban, "ip": _mask_ip,
    "mac": _mask_mac, "nino": _mask_nino, "address": _mask_address, "geo": _mask_geo,
    "dob": _mask_dob, "passport": lambda v: _mask_tail(v, 4),
    "drivers_license": lambda v: _mask_tail(v, 4), "name": _mask_person_name,
}


def mask_pii_value(value: Any, kinds: set[str]) -> Any:
    """Return `value` with each kind in `kinds` that it matches masked in place; kinds are
    applied in registry order so a cell matching two kinds gets both masked."""
    if value in (None, ""):
        return value
    text = str(value)
    masked = text
    for kind in PII_KINDS:
        if kind in kinds:
            detector = PII_DETECTORS[kind]["value"]
            masker = PII_MASKERS.get(kind)
            if detector and masker and detector(masked):
                masked = masker(masked)
    return masked if masked != text else value  # unchanged -> keep original type


def mask_pii_rows(rows: list[list], col_kinds: list[set[str]]) -> list[list]:
    """Mask the PII cells of each row in place, leaving non-PII cells untouched (for
    --evidence --pii-raw, where every cell is kept but PII is redacted)."""
    masked = []
    for row in rows:
        masked.append([
            mask_pii_value(value, col_kinds[index]) if index < len(col_kinds) else value
            for index, value in enumerate(row)])
    return masked


# ============================================================ output helpers
def write_csv(path: str, columns: list, rows: list[list]) -> str:
    """Write columns + rows to a UTF-8 CSV, creating parent directories as needed."""
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow([str(c).replace("\n", " ") for c in columns])
        for row in rows:
            writer.writerow(["" if v is None else v for v in row])
    return path


def format_table(columns: list, rows: list[list], max_col: int = 60,
                 indent: str = "") -> str:
    """Render columns + rows as an aligned, monospaced ASCII table.

    Cells are stringified (None -> ""), newlines flattened, and each column is
    capped at `max_col` chars with an ellipsis so one wide value can't blow up
    the layout. Returns the whole block as a single string (no trailing newline)."""
    headers = [str(c) for c in columns]

    def cell(value: Any) -> str:
        text = "" if value is None else str(value).replace("\n", " ").replace("\r", "")
        return text if len(text) <= max_col else text[: max_col - 1] + "…"

    body = [[cell(row[i] if i < len(row) else "") for i in range(len(headers))]
            for row in rows]
    widths = [len(h) for h in headers]
    for row in body:
        for i, text in enumerate(row):
            widths[i] = max(widths[i], len(text))

    def line(cells: list[str]) -> str:
        return indent + " | ".join(text.ljust(widths[i]) for i, text in enumerate(cells))

    rule = indent + "-+-".join("-" * width for width in widths)
    out = [line(headers), rule]
    out += [line(row) for row in body]
    return "\n".join(out)


def print_table(columns: list, rows: list[list], indent: str = "   ") -> None:
    """Print an aligned table, or a terse note when there is nothing to tabulate."""
    if not columns:
        print(indent + "(no columns)")
        return
    print(format_table(columns, rows, indent=indent))


def print_rows(rows: list[list], columns: list, limit: int, omit_nulls: bool = False,
               fmt: str = "text") -> None:
    """Print up to `limit` rows, then a '... N more' line if truncated. Pass
    limit >= len(rows) (e.g. via --all) to print everything.

    fmt: 'text'/'json' print one JSON object per row (the default wire view);
    'table' prints an aligned ASCII table. With `omit_nulls`, null/empty fields
    are dropped from JSON objects (and shown blank in table cells)."""
    shown = rows[:limit]
    if fmt == "table":
        if omit_nulls:
            shown = [["" if value in (None, "") else value for value in row] for row in shown]
        print_table(columns, shown)
    else:
        for row in shown:
            obj = dict(zip(columns, row))
            if omit_nulls:
                obj = {key: value for key, value in obj.items() if value not in (None, "")}
            print("   " + json.dumps(obj, ensure_ascii=False, default=str))
    if len(rows) > limit:
        print(f"   ... {len(rows) - limit} more")


# ============================================================ commands (URL)
def _emit_fields(fields: list[tuple[str, Any]], fmt: str) -> None:
    """Render an ordered list of (label, value) pairs as text, a 2-col table, or JSON."""
    if fmt == "json":
        print(json.dumps({label: value for label, value in fields},
                         indent=2, ensure_ascii=False, default=str))
    elif fmt == "table":
        print(format_table(["field", "value"],
                           [[label, value] for label, value in fields], max_col=120))
    else:
        width = max((len(label) for label, _ in fields), default=0)
        for label, value in fields:
            print(f"{label.ljust(width)} : {value}")


def cmd_decode(args: argparse.Namespace) -> None:
    """decode: show the resource key / tenant id from the r= value, no network."""
    decoded = decode_resource_param(args.value or args.key)
    fmt = getattr(args, "format", "text")
    fields = [("resource key (k)", decoded.get("k")), ("tenant id (t)", decoded.get("t"))]
    fields += [(f"other ({key})", value) for key, value in decoded.items()
               if key not in ("k", "t")]
    _emit_fields(fields, fmt)
    if fmt == "text":
        print(f"\nX-PowerBI-ResourceKey: {decoded.get('k')}")


def cmd_info(args: argparse.Namespace) -> None:
    """info: bootstrap and print the resolved ids, cluster and counts."""
    context = report_context_from_args(args)
    fields: list[tuple[str, Any]] = [
        ("resource key", context.resource_key),
        ("tenant id", context.tenant_id),
        ("cluster", context.cluster),
        ("report id", context.report_id),
        ("model id", context.model_id),
        ("dataset id", context.dataset_id),
        ("tables", len(context.tables)),
        ("visuals", len(context.visuals)),
        ("visuals w/ query", sum(1 for v in context.visuals if v.get("queries"))),
    ]
    if not context.tables:
        entities = entities_in_visuals(context)
        fields.append(("entities in visuals", ", ".join(entities) if entities else "(none)"))
    _emit_fields(fields, getattr(args, "format", "text"))


def cmd_schema(args: argparse.Namespace) -> None:
    """schema: list every table and column; falls back to visual-referenced columns."""
    context = report_context_from_args(args)
    fmt = getattr(args, "format", "text")

    if context.tables:
        # (table, column, type) triples, honouring --max-cols per table.
        triples: list[list] = []
        for table in context.tables:
            columns = table.get("columns") or []
            for column in columns[: args.max_cols]:
                triples.append([table["name"], column["name"], column.get("type")])
        if fmt == "json":
            print(json.dumps(
                {"model": context.model_id, "dataset": context.dataset_id,
                 "tables": [{"name": t["name"],
                             "columns": [{"name": c["name"], "type": c.get("type")}
                                         for c in (t.get("columns") or [])]}
                            for t in context.tables]},
                indent=2, ensure_ascii=False, default=str))
            return
        if fmt == "table":
            print_table(["table", "column", "type"], triples)
            return
        print(f"model {context.model_id}  dataset {context.dataset_id}  "
              f"({len(context.tables)} tables)\n")
        for table in context.tables:
            columns = table.get("columns") or []
            print(f"  {table['name']}  [{len(columns)} cols]")
            for column in columns[: args.max_cols]:
                print(f"      {column['name']} : {column.get('type')}")
            if len(columns) > args.max_cols:
                print(f"      ... {len(columns) - args.max_cols} more")
        if not args.only:
            print("\nTip: `query --entity <table> --columns '*'` projects every column of a table.")
        return

    # No schema payload: show the columns the report's own visuals reference instead.
    entities = entities_in_visuals(context)
    if fmt in ("table", "json"):
        pairs = [[entity, column]
                 for entity in entities
                 for column in entity_columns_from_visuals(context, entity)[: args.max_cols]]
        if fmt == "json":
            print(json.dumps({"schema": None, "source": "visuals",
                              "columns": [{"entity": e, "column": c} for e, c in pairs]},
                             indent=2, ensure_ascii=False, default=str))
        else:
            print_table(["entity", "column (from visuals)"], pairs)
        return

    print("[!] the payload carried no inline table schema; "
          "showing columns referenced by the report's own visuals.\n")
    if entities:
        for entity in entities:
            columns = entity_columns_from_visuals(context, entity)
            print(f"  {entity}  [{len(columns)} cols seen in visuals]")
            for column in columns[: args.max_cols]:
                print(f"      {column}")
            if len(columns) > args.max_cols:
                print(f"      ... {len(columns) - args.max_cols} more")
        print(f"\nTip: `query --entity '{entities[0]}' --columns '*'` runs every column seen above.")
        print("     These are only the columns visuals use; pass --columns X,Y for others.")
    else:
        print("    No entities found either. Run `structure --raw` to dump the payload layout,")
        print("    or re-run with --save-raw DIR and inspect the body.")


# ---- structure: a report topology tree (default) + a raw payload diagnostic (--raw) ----
BOX = {"top_left": "╭", "top_right": "╮", "bottom_left": "╰",
       "bottom_right": "╯", "horizontal": "─", "vertical": "│",
       "tee": "├", "corner": "╰", "page": "▸"}


def _print_banner(title: str) -> None:
    inner = f" {title} "
    bar = BOX["horizontal"] * len(inner)
    print(f"{BOX['top_left']}{bar}{BOX['top_right']}")
    print(f"{BOX['vertical']}{inner}{BOX['vertical']}")
    print(f"{BOX['bottom_left']}{bar}{BOX['bottom_right']}")


def _truncate(text: Any, width: int) -> str:
    text = str(text)
    return text if len(text) <= width else text[: width - 1] + "…"


def _print_topology(context: ReportContext, as_json: bool = False) -> None:
    """report -> pages -> visuals, laid out as an aligned tree (or JSON with --json)."""
    sections = context.sections or []

    if as_json:
        print(json.dumps({
            "report": context.report_id, "model": context.model_id,
            "dataset": context.dataset_id, "cluster": context.cluster,
            "tables": [t["name"] for t in context.tables],
            "pages": sections,
        }, indent=2, ensure_ascii=False))
        return

    _print_banner("Power BI report structure")
    print(f"  report   {context.report_id}")
    print(f"  model    {context.model_id}")
    print(f"  dataset  {context.dataset_id}")
    print(f"  cluster  {context.cluster}")

    total_visuals = sum(len(s["visuals"]) for s in sections)
    visuals_with_data = sum(1 for s in sections for v in s["visuals"] if v["has_query"])
    print(f"\n  {len(sections)} page(s)  ·  {total_visuals} visual(s) "
          f"({visuals_with_data} with data)  ·  {len(context.tables)} table(s)")

    # map stable container id -> flat visual index, so each row shows its `--visual N`
    index_by_container_id = {v.get("id"): v["index"]
                             for v in context.visuals if v.get("id") is not None}
    # column-alignment width across every visual on every page
    all_titles = [v["title"] for s in sections for v in s["visuals"]] or ["visual"]
    title_width = min(max(len(t) for t in all_titles), 20)

    for section in sections:
        visuals = section["visuals"]
        non_data_note = f"  (+{section['empty']} non-data)" if section["empty"] else ""
        print(f"\n  {BOX['page']} [{section['order']}] {section['display']}")
        print(f"     page={section['name']}   {len(visuals)} visual(s){non_data_note}")
        if not visuals:
            print(f"     {BOX['corner']}─ (no visuals)")
            continue
        for position, visual in enumerate(visuals):
            branch = BOX["corner"] if position == len(visuals) - 1 else BOX["tee"]
            flat_index = index_by_container_id.get(visual["id"])
            label = f"v{flat_index}" if flat_index is not None else "--"
            title = _truncate(visual["title"], title_width).ljust(title_width)
            entity_text = _truncate(", ".join(visual["entities"]) or "—", 34).ljust(34)
            unit = "col" if visual["ncols"] == 1 else "cols"
            tail = f"{visual['ncols']} {unit}" if visual["has_query"] else "(no query)"
            print(f"     {branch}─ {label:<4} {title}  {entity_text}  {tail}")

    print(f"\n  legend  vN = visual index for `query --visual N`"
          f"   ·   `structure --raw` dumps the raw payload layout")


def _print_payload_layout(payload: Any, max_depth: int) -> None:
    """Diagnostic view: the raw modelsAndExploration layout + a query-object scan.
    Use this when the topology/extractor comes up empty, to see the real payload shape."""
    print("modelsAndExploration layout (keys / types / sizes):\n")

    def walk(node: Any, depth: int = 0) -> None:
        indent = "  " * depth
        if depth > max_depth:
            return
        if isinstance(node, dict):
            for key, value in node.items():
                if isinstance(value, (list, dict)):
                    summary = f" ({len(value)})"
                elif isinstance(value, str):
                    summary = f" {value[:40]!r}"
                else:
                    summary = f" {value!r}"
                print(f"{indent}{key}: {type(value).__name__}{summary}")
                walk(value, depth + 1)
        elif isinstance(node, list):
            if node:
                walk(node[0], depth + 1)
            else:
                print(f"{indent}(empty list)")

    walk(payload)

    query_paths = []

    def scan(node: Any, path: str = "") -> None:
        if isinstance(node, str):
            if node.strip()[:1] in ("{", "["):
                try:
                    scan(json.loads(node), path + " <json-string>")
                except Exception:
                    return
        elif isinstance(node, dict):
            if ci_field(node, "From") is not None and ci_field(node, "Select") is not None:
                query_paths.append(path or ".")
                return
            for key, value in node.items():
                scan(value, f"{path}.{key}" if path else str(key))
        elif isinstance(node, list):
            for i, value in enumerate(node):
                scan(value, f"{path}[{i}]")

    scan(payload)
    print(f"\nquery objects (From+Select) found: {len(query_paths)}")
    for path in query_paths[:20]:
        print(f"    {path}")
    if not query_paths:
        print("    none - inspect the tree above to adapt the extractor.")


def _structure_rows(context: ReportContext) -> list[list]:
    """Flatten pages->visuals into one row per visual for the table view."""
    index_by_container_id = {v.get("id"): v["index"]
                             for v in context.visuals if v.get("id") is not None}
    rows: list[list] = []
    for section in (context.sections or []):
        for visual in section["visuals"]:
            flat_index = index_by_container_id.get(visual["id"])
            rows.append([
                section["order"], section["display"],
                flat_index if flat_index is not None else "",
                visual["title"], ", ".join(visual["entities"]) or "—",
                visual["ncols"] if visual["has_query"] else 0,
                "yes" if visual["has_query"] else "no",
            ])
    return rows


def cmd_structure(args: argparse.Namespace) -> None:
    """structure: report->page->visual tree; --raw dumps the payload layout; --json/--format emit it."""
    context = report_context_from_args(args)
    fmt = getattr(args, "format", "text")
    if args.raw:
        if context.raw_payload is None:
            raise SystemExit("[x] cached bootstrap has no raw payload; re-run with --no-cache")
        _print_payload_layout(context.raw_payload, args.depth)
        return
    if fmt == "table":
        print_table(["page", "page name", "visual", "title", "entities", "cols", "has_query"],
                    _structure_rows(context))
        return
    _print_topology(context, as_json=args.json or fmt == "json")


def cmd_visuals(args: argparse.Namespace) -> None:
    """visuals: list each visual and the entities/columns its query projects."""
    context = report_context_from_args(args)
    fmt = getattr(args, "format", "text")
    if not context.visuals:
        if fmt == "json":
            print("[]")
        else:
            print("[!] no visual containers in the exploration payload")
        return

    if fmt in ("table", "json"):
        records = []
        for visual in context.visuals:
            queries = visual.get("queries") or []
            entities: list[str] = []
            selects = 0
            for query in queries:
                ents, column_names = summarize_query(query)
                entities += [e for e in ents if e not in entities]
                selects += len(column_names)
            records.append({"visual": visual["index"],
                            "title": visual.get("title") or "visual",
                            "id": visual.get("id"),
                            "queries": len(queries),
                            "entities": ", ".join(entities),
                            "selects": selects})
        if fmt == "json":
            print(json.dumps(records, indent=2, ensure_ascii=False, default=str))
        else:
            print_table(["visual", "title", "id", "queries", "entities", "selects"],
                        [[r["visual"], r["title"], r["id"], r["queries"],
                          r["entities"], r["selects"]] for r in records])
        return

    without_query = 0
    for visual in context.visuals:
        queries = visual.get("queries") or []
        print(f"[{visual['index']}] {visual.get('title') or 'visual'}  id={visual.get('id')}")
        if not queries:
            without_query += 1
            raw = visual.get("raw_query")
            snippet = raw if isinstance(raw, str) else json.dumps(raw)
            print(f"     no From/Select query found (raw begins: {(snippet or '')[:200]!r})")
            continue
        for position, query in enumerate(queries):
            entities, column_names = summarize_query(query)
            print(f"     query {position}: entities: {', '.join(entities) or '(none)'}   "
                  f"selects: {len(column_names)}")
            if column_names:
                print(f"        columns: {', '.join(map(str, column_names))[:400]}")
    if without_query:
        print(f"\n[!] {without_query}/{len(context.visuals)} visuals had no parsable query object. "
              "Run `structure --raw` to see the real shape.")


def _run_query_source(context: ReportContext, args: argparse.Namespace,
                      show_request: bool, save_request: str | None,
                      save_response: str | None = None) -> tuple[list[str], list[list]]:
    """Resolve the query source (--query-file / --visual N / --entity) and return rows."""
    if args.query_file:
        # Send a raw JSON body verbatim (e.g. one saved by --save-request). No pagination.
        with open(args.query_file, "rb") as handle:
            raw = handle.read()
        url = f"{context.cluster}/public/reports/querydata?synchronous=true"
        headers = {"X-PowerBI-ResourceKey": context.resource_key,
                   "Content-Type": "application/json;charset=UTF-8"}
        if show_request:
            print_request("POST", url, headers, raw, label="querydata (query-file)")
        if save_request:
            write_request_record(save_request, "query_file", "POST", url, headers, raw)
        status, response_headers, text = http_request(
            "POST", url, headers={"X-PowerBI-ResourceKey": context.resource_key},
            body=raw, raw_body=True)
        if save_response:
            write_response_record(save_response, "query_file", status, text)
        response = parse_json_lenient(text)
        if status != 200 or response is None:
            raise SystemExit(
                f"[x] querydata HTTP {status}, content-type={content_type(response_headers) or 'none'}, "
                f"{len(text)} bytes\n    {text.strip()[:500]}")
        return rows_from_response(response)

    if args.visual is not None:
        # Re-run a specific visual's own query (keeps its binding via execute_query()).
        visual = next((v for v in context.visuals if v["index"] == args.visual), None)
        if not visual:
            raise SystemExit(f"[x] no visual {args.visual}; try `visuals` to list them")
        if not visual.get("query"):
            raise SystemExit(f"[x] visual {args.visual} has no parsable query; try `structure --raw`")
        return execute_query(context, visual["query"], count=args.count,
                             show_request=show_request, save_request=save_request,
                             save_response=save_response,
                             request_name=f"visual_{args.visual}")

    # Build a query for an entity + columns. Columns come from the schema if present,
    # else from the entity's own visuals; explicit --columns are trusted either way.
    if not args.entity:
        raise SystemExit("[x] give --entity (and --columns), or --visual N, or --query-file F")
    known_columns, source = resolve_entity_columns(context, args.entity)
    explicit = args.columns not in ("*", "all") and args.columns.strip()

    if not known_columns and not explicit:
        known_tables = [t["name"] for t in context.tables]
        hint = f"\n    Tables in payload: {', '.join(known_tables)}" if known_tables else ""
        entities = entities_in_visuals(context)
        if entities:
            hint += f"\n    Entities in visuals: {', '.join(entities)}"
        raise SystemExit(
            f"[x] no columns for '{args.entity}' in the schema payload or any visual.{hint}\n"
            "    Name the columns explicitly: --columns Col1,Col2")

    if explicit:
        chosen = [c.strip() for c in args.columns.split(",") if c.strip()]
        if known_columns:
            missing = [c for c in chosen if c not in known_columns]
            if missing:
                raise SystemExit(
                    f"[x] unknown column(s) {missing}. Available ({source}): {', '.join(known_columns)}")
        else:
            print(f"[!] '{args.entity}' not in schema or visuals; trusting the columns supplied")
    else:
        chosen = known_columns
        if source == "visuals":
            print(f"[!] '{args.entity}' not in schema payload; using the "
                  f"{len(known_columns)} column(s) its visuals reference")

    query, _ = build_query(args.entity, chosen, count=args.count)
    row_cap = "all rows" if args.count <= 0 else f"up to {args.count} row(s)"
    print(f"[*] {args.entity}: {len(chosen)} column(s), {row_cap}")
    return execute_query(context, query, count=args.count,
                         show_request=show_request, save_request=save_request,
                         save_response=save_response,
                         request_name=f"table_{args.entity}")


def cmd_query(args: argparse.Namespace) -> None:
    """query: run one query and print/write the rows. Source is one of --query-file,
    --visual N, or --entity (+--columns)."""
    # --pii is the extraction mode (restrict to PII columns, drop non-PII rows). --evidence
    # is a redaction modifier over the FULL result (mask PII in place, keep every row/column);
    # it only narrows the output when combined with --pii. Both need the kind scan.
    evidence = getattr(args, "evidence", False)
    pii_extract = getattr(args, "pii", False)
    # Validate --pii-kinds before any network round-trip so a typo fails fast.
    pii_kinds = (_resolve_pii_kinds(getattr(args, "pii_kinds", None))
                 if (pii_extract or evidence) else None)

    context = report_context_from_args(args)
    show_request = getattr(args, "show_request", False)
    save_request = getattr(args, "save_request", None)
    save_response = getattr(args, "save_response", None)

    columns, rows = _run_query_source(context, args, show_request, save_request, save_response)

    if not columns:
        raise SystemExit("[x] response carried no rows")

    if pii_extract:
        kinds = pii_kinds
        findings = detect_pii_columns(columns, rows, threshold=args.pii_threshold,
                                      min_matches=args.pii_min_matches, kinds=kinds)
        if not findings:
            bar = (f">= {args.pii_threshold:.0%} and " if args.pii_threshold > 0 else "")
            print(f"[+] PII scan ({', '.join(kinds)}) over {len(columns)} column(s), "
                  f"{len(rows)} row(s) sampled: no column had {bar}"
                  f">= {args.pii_min_matches} matching value(s) "
                  "(sample more with --count, or widen --pii-kinds).")
            return
        # One column can carry several kinds; record them, in first-seen order.
        all_flagged: list[int] = []
        kinds_by_index: dict[int, set[str]] = {}
        for finding in findings:
            if finding["index"] not in all_flagged:
                all_flagged.append(finding["index"])
            kinds_by_index.setdefault(finding["index"], set()).add(finding["kind"])

        # The owner's name column is context (attached to each PII row), never a subject
        # that keeps a row on its own - so a staff listing isn't retained just for having
        # names. Unless --pii-no-name, or names are the only PII found (then they stand in).
        name_set = set() if getattr(args, "pii_no_name", False) else set(find_name_columns(columns))
        subject = [i for i in all_flagged if i not in name_set]
        if subject:
            context = [i for i in find_name_columns(columns) if i in name_set]
        else:                                  # only names matched -> show them as the result
            subject, context = all_flagged, []

        print(f"[+] PII scan ({', '.join(kinds)}) over {len(columns)} column(s), "
              f"{len(rows)} row(s) sampled:")
        for i in subject:
            best = next(f for f in findings if f["index"] == i)
            kinds_str = "+".join(sorted(kinds_by_index[i]))
            print(f"    {kinds_str:<16} {columns[i]}  "
                  f"[{best['matches']}/{best['total']} = {best['rate']:.0%}]")
        for i in context:
            print(f"    {'name (owner)':<16} {columns[i]}  [context column]")

        order = context + subject            # name first, then the PII columns
        columns, rows = project_columns(columns, rows, order)
        col_kinds = [(kinds_by_index.get(i) or {"name"}) for i in order]
        context_cols = set(range(len(context)))   # projected positions of the name columns
        print(f"[+] {len(subject)} column(s) carry PII"
              + (f" + {len(context)} name column(s)" if context else "")
              + (" (evidence: masked)" if evidence else ""))

        if not getattr(args, "pii_raw", False):
            # Show only the cells that are themselves valid PII; drop rows with no subject PII.
            rows, kept_cells, blanked = filter_pii_values(
                rows, col_kinds, drop_empty_rows=True, mask=evidence, context_cols=context_cols)
            print(f"[+] value filter: {kept_cells} PII value(s) "
                  f"{'masked' if evidence else 'kept'}, {blanked} non-PII cell(s) blanked "
                  f"(codes/placeholders); {len(rows)} row(s) with PII "
                  "(--pii-raw keeps every cell)")
        elif evidence:
            # Keep every cell (--pii-raw) but still redact the PII ones.
            rows = mask_pii_rows(rows, col_kinds)
            print("[+] evidence: PII values masked in place (every cell kept)")

    elif evidence:
        # Redact-everything mode: keep ALL columns and ALL rows, mask any PII in place.
        findings = detect_pii_columns(columns, rows, threshold=args.pii_threshold,
                                      min_matches=args.pii_min_matches, kinds=pii_kinds)
        col_kinds_full: list[set[str]] = [set() for _ in columns]
        for finding in findings:
            col_kinds_full[finding["index"]].add(finding["kind"])
        rows = mask_pii_rows(rows, col_kinds_full)
        masked_cols = sum(1 for kinds in col_kinds_full if kinds)
        print(f"[+] evidence: masked PII in {masked_cols}/{len(columns)} column(s); "
              f"all {len(columns)} column(s) and {len(rows)} row(s) kept")

    if getattr(args, "drop_coded_rows", False):
        before = len(rows)
        rows = [row for row in rows if row_has_real_value(row)]
        print(f"[+] --drop-coded-rows: dropped {before - len(rows)} row(s) of only "
              f"unresolved integer codes; {len(rows)} row(s) with real data")

    no_nulls = getattr(args, "no_nulls", False)
    if no_nulls:
        before = len(columns)
        columns, rows = drop_null_columns(columns, rows)
        if len(columns) < before:
            print(f"[+] --no-nulls: dropped {before - len(columns)} all-null column(s)")

    print(f"[+] {len(rows)} row(s), {len(columns)} column(s): {', '.join(map(str, columns))[:200]}")
    limit = len(rows) if getattr(args, "all", False) else args.preview
    print_rows(rows, columns, limit, omit_nulls=no_nulls, fmt=getattr(args, "format", "text"))
    if args.count and args.count > 0 and len(rows) >= args.count:
        print(f"[!] stopped at the --count {args.count} cap; more rows may exist. "
              "Use --count 0 to fetch every row.")
    if args.out:
        print(f"[+] wrote {write_csv(args.out, columns, rows)}")


def cmd_dump(args: argparse.Namespace) -> None:
    """dump: run every visual's query (or one whole --entity) to one CSV each."""
    context = report_context_from_args(args)
    show_request = getattr(args, "show_request", False)
    save_request = getattr(args, "save_request", None)
    save_response = getattr(args, "save_response", None)
    out_dir = args.out or "pbi_dump"

    # Build the list of (filename, query) targets to run.
    targets: list[tuple[str, dict]] = []
    if args.entity:
        columns, source = resolve_entity_columns(context, args.entity)
        if not columns:
            raise SystemExit(
                f"[x] no columns for '{args.entity}' in the schema payload or any visual.\n"
                "    Run `schema`/`visuals`, or query it with explicit --columns.")
        if source == "visuals":
            print(f"[!] '{args.entity}' not in schema; using {len(columns)} column(s) from its visuals")
        query, _ = build_query(args.entity, columns, count=args.count)
        targets.append((f"table_{args.entity}", query))
    else:
        for visual in context.visuals:
            if not visual.get("query"):
                continue
            safe_title = re.sub(r"[^A-Za-z0-9_-]", "", str(visual.get("title") or "v"))
            targets.append((f"visual_{visual['index']:03d}_{safe_title}", visual["query"]))

    if not targets:
        raise SystemExit("[x] nothing to dump (no visuals; try --entity T)")

    fmt = getattr(args, "format", "text")
    total_rows = 0
    seen_queries: set[str] = set()  # skip visuals whose query is byte-identical to one dumped
    written: list[dict] = []        # per-file summary for --format table/json
    for name, query in targets:
        signature = json.dumps(query, sort_keys=True)
        if signature in seen_queries:
            continue
        seen_queries.add(signature)
        print(f"[*] {name}")
        try:
            columns, rows = execute_query(context, query, count=args.count,
                                          show_request=show_request, save_request=save_request,
                                          save_response=save_response, request_name=name)
        except SystemExit as err:
            print(f"    [!] {err}")
            continue
        if not columns:
            print("    [!] no rows")
            continue
        path = write_csv(os.path.join(out_dir, name + ".csv"), columns, rows)
        print(f"    {len(rows)} row(s), {len(columns)} col(s) -> {path}")
        written.append({"name": name, "rows": len(rows), "cols": len(columns), "path": path})
        total_rows += len(rows)
        time.sleep(args.delay)  # be gentle; avoid hammering the data plane
    print(f"\n[+] {total_rows} row(s) across {len(seen_queries)} queries -> {out_dir}/")
    if fmt == "json":
        print(json.dumps(written, indent=2, ensure_ascii=False, default=str))
    elif fmt == "table" and written:
        print()
        print_table(["name", "rows", "cols", "path"],
                    [[w["name"], w["rows"], w["cols"], w["path"]] for w in written])


# ============================================================ discover
def _gather_candidates(args: argparse.Namespace) -> list[tuple[str, str]]:
    """(token_or_url, source) candidates from positionals, --from-file, --from-url, --stdin."""
    candidates: list[tuple[str, str]] = []
    for url in (args.urls or []):
        candidates.append((url, "arg"))
    if args.from_file:
        with open(args.from_file, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if line and not line.startswith("#"):
                    candidates.append((line, args.from_file))
    if args.from_url:
        log_progress(f"[*] GET {args.from_url}")
        status, _, html = http_request("GET", args.from_url, headers={"Accept": "text/html,*/*"})
        if status != 200:
            log_warning(f"[!] {args.from_url} returned HTTP {status}")
        links = [link.rstrip(".,);") for link in VIEW_LINK_RE.findall(html)]
        candidates.extend((link, args.from_url) for link in links)
        log_progress(f"[*] {len(links)} publish-to-web link(s) scraped")
    if args.stdin:
        for line in sys.stdin:
            line = line.strip()
            if line and not line.startswith("#"):
                candidates.append((line, "stdin"))
    return candidates


def cmd_discover(args: argparse.Namespace) -> None:
    """discover: group/validate publish-to-web resource keys by tenant.

    There is no API that lists a tenant's resource keys, and the keys are unguessable, so
    this does NOT enumerate them. It takes candidate view URLs (OSINT: search dorks like
    `site:app.powerbi.com/view <org>`, crawled pages, shared links), decodes each to its
    resource key + tenant id, filters to --tenant when given, and optionally validates
    each live report against the data plane."""
    candidates = _gather_candidates(args)
    if not candidates:
        raise SystemExit(
            "[x] no candidates - pass view URLs, --from-file F, --from-url U, or --stdin")

    # Decode each candidate, dedup by resource key, group by tenant id.
    by_tenant: dict[str, list[dict]] = {}
    seen_keys: set[str] = set()
    undecodable = 0
    for token, source in candidates:
        try:
            decoded = decode_resource_param(token)
        except SystemExit:
            undecodable += 1  # secure (AAD) embed or junk - no offline key
            log_debug(f"undecodable (secure embed or junk): {token[:60]}")
            continue
        key = decoded.get("k")
        if not key or key in seen_keys:
            continue
        seen_keys.add(key)
        tenant = decoded.get("t") or "(no tenant id)"
        view_url = token if token.strip().startswith("http") else None
        by_tenant.setdefault(tenant, []).append(
            {"key": key, "tenant": tenant, "source": source, "url": view_url})

    target_tenant = (args.tenant or "").lower()
    if target_tenant:
        by_tenant = {t: e for t, e in by_tenant.items() if t.lower() == target_tenant}
        if not by_tenant:
            print(f"[!] no resource keys with tenant {args.tenant} among "
                  f"{len(seen_keys)} decoded key(s)")
            return

    # Optional: confirm each key is live and summarise what it exposes.
    if args.validate:
        for entries in by_tenant.values():
            for entry in entries:
                if not entry["url"] and not args.cluster:
                    entry["status"] = "skipped (bare key; needs the view URL or --cluster)"
                    continue
                try:
                    context = build_report_context(
                        entry["url"] or entry["key"], cluster_override=args.cluster,
                        use_cache=not args.no_cache,
                        resource_key=None if entry["url"] else entry["key"])
                    entry["status"] = (f"live: report {context.report_id}, "
                                       f"{len(context.tables)} table(s), "
                                       f"{len(context.visuals)} visual(s)")
                except SystemExit as err:
                    entry["status"] = "dead: " + str(err).replace("\n", " ")[:120]

    fmt = getattr(args, "format", "text")
    if args.json or fmt == "json":
        print(json.dumps(by_tenant, indent=2, ensure_ascii=False))
        return

    if fmt == "table":
        rows = [[entry["tenant"], entry["key"], entry.get("status", ""), entry.get("url") or ""]
                for tenant in sorted(by_tenant) for entry in by_tenant[tenant]]
        print_table(["tenant", "resource_key", "status", "url"], rows, indent="")
        skipped = f"; {undecodable} undecodable (secure embeds/junk)" if undecodable else ""
        print(f"\n[+] {len(seen_keys)} key(s) across {len(by_tenant)} tenant(s){skipped}")
        if args.out:
            csv_rows = [[e["tenant"], e["key"], e.get("status", ""), e.get("url") or "", e["source"]]
                        for entries in by_tenant.values() for e in entries]
            write_csv(args.out, ["tenant", "resource_key", "status", "url", "source"], csv_rows)
            print(f"[+] wrote {args.out}")
        return

    for tenant in sorted(by_tenant):
        entries = by_tenant[tenant]
        print(f"\ntenant {tenant}  ({len(entries)} key(s))")
        for entry in entries:
            line = f"  {entry['key']}"
            if args.validate:
                line += f"   {entry.get('status', '')}"
            print(line)
            if DEBUG:
                print(f"        source: {entry['source']}" + (f"  {entry['url']}" if entry['url'] else ""))
    skipped = f"; {undecodable} undecodable (secure embeds/junk)" if undecodable else ""
    print(f"\n[+] {len(seen_keys)} key(s) across {len(by_tenant)} tenant(s){skipped}")

    if args.out:
        rows = [[e["tenant"], e["key"], e.get("status", ""), e.get("url") or "", e["source"]]
                for entries in by_tenant.values() for e in entries]
        write_csv(args.out, ["tenant", "resource_key", "status", "url", "source"], rows)
        print(f"[+] wrote {args.out}")


# ============================================================ tenant (admin API)
# The anonymous data plane offers no way to list a tenant's publish-to-web reports or
# their resource keys. The authenticated Power BI Admin REST API does: this is the
# supported, authorized route for an assessor who holds (or is given) an admin token.
def _resource_keys_in(artifact: dict) -> list[tuple[str, Optional[str]]]:
    """(resource_key, tenant_id) pairs found in any view URL inside an admin-API artifact.

    The publishedToWeb list does not guarantee a view URL per item and its exact field
    names vary, so scan the whole serialized object and decode every r= token present."""
    pairs, seen = [], set()
    for token in R_TOKEN_RE.findall(json.dumps(artifact)):
        try:
            decoded = decode_resource_param(urllib.parse.unquote(token))
        except SystemExit:
            continue  # secure embed or junk
        key = decoded.get("k")
        if key and key not in seen:
            seen.add(key)
            pairs.append((key, decoded.get("t")))
    return pairs


def fetch_published_to_web(api_base: str, token: str) -> list[dict]:
    """Page the Power BI Admin REST 'widelySharedArtifacts/publishedToWeb' list.
    Requires a bearer token for a Fabric/Power BI admin (or Tenant.Read.All)."""
    url = f"{api_base}/v1.0/myorg/admin/widelySharedArtifacts/publishedToWeb"
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    artifacts: list[dict] = []
    seen_pages: set[str] = set()
    while url and url not in seen_pages:
        seen_pages.add(url)
        log_progress(f"[*] GET {url}")
        status, _, text = http_request("GET", url, headers=headers)
        if status in (401, 403):
            raise SystemExit(f"[x] admin API HTTP {status}: the token lacks Power BI admin "
                             "scope (needs a Fabric/Power BI admin or Tenant.Read.All).")
        if status != 200:
            raise SystemExit(f"[x] admin API HTTP {status}\n    {text.strip()[:400]}")
        payload = parse_json_lenient(text) or {}
        artifacts.extend(payload.get("PublishedToWebArtifacts")
                         or payload.get("publishedToWebArtifacts")
                         or payload.get("value") or [])
        url = payload.get("continuationUri") or payload.get("ContinuationUri")
    return artifacts


def cmd_tenant(args: argparse.Namespace) -> None:
    """tenant: enumerate the tenant's publish-to-web reports via the authenticated admin API.

    This is the only way to list a tenant's publish-to-web artifacts - the anonymous data
    plane exposes no such listing. A resource key is shown when the admin response carries
    the report's view URL; otherwise the item is flagged (retrieve its embed code to get
    the key)."""
    api_base = (args.api_base or POWERBI_API_BASES[args.cloud]).rstrip("/")
    artifacts = fetch_published_to_web(api_base, args.token)
    log_progress(f"[*] {len(artifacts)} publish-to-web artifact(s) returned")

    if args.raw:
        print(json.dumps(artifacts, indent=2, ensure_ascii=False))
        return

    rows = []
    want_tenant = (args.tenant or "").lower()
    for artifact in artifacts:
        name = (artifact.get("displayName") or artifact.get("name")
                or artifact.get("artifactId") or "")
        report_id = artifact.get("reportId") or artifact.get("artifactId") or ""
        keys = _resource_keys_in(artifact) or [("", artifact.get("tenantId"))]
        for key, tenant in keys:
            if want_tenant and (tenant or "").lower() != want_tenant:
                continue
            rows.append([name, report_id, key, tenant or "", artifact.get("webUrl") or ""])

    fmt = getattr(args, "format", "text")
    cols = ["name", "reportId", "resourceKey", "tenantId", "webUrl"]
    if fmt == "json":
        print(json.dumps([dict(zip(cols, r)) for r in rows],
                         indent=2, ensure_ascii=False, default=str))
        if args.out:
            write_csv(args.out, cols, rows)
            print(f"[+] wrote {args.out}")
        return

    scope = f" in tenant {args.tenant}" if args.tenant else ""
    print(f"[+] {len(rows)} publish-to-web report(s){scope}")
    if fmt == "table":
        print_table(cols, [[name, report_id, key or "(not in admin list)", tenant, url]
                           for name, report_id, key, tenant, url in rows], indent="")
    else:
        for name, report_id, key, _tenant, _url in rows:
            display = (name or "(unnamed)")[:42]
            print(f"  {display:42}  key={key or '(not in admin list)'}  report={report_id}")
    missing = sum(1 for r in rows if not r[2])
    if missing:
        print(f"\n[!] {missing} report(s) had no view URL in the admin response, so no "
              "resource key could be read. Retrieve the embed code for those to get the key.")
    if args.out:
        write_csv(args.out, ["name", "reportId", "resourceKey", "tenantId", "webUrl"], rows)
        print(f"[+] wrote {args.out}")


# ============================================================ commands (HAR fallback)
# When the viewer page or payload has changed shape, a HAR captured from a real browser
# session still contains the exact requests/responses; these commands reuse them.
def load_har(path: str) -> dict:
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return json.load(handle)


def _har_entries(har: dict) -> list:
    return ((har.get("log") or {}).get("entries") or [])


def querydata_entries(har: dict) -> list:
    """HAR entries that are POSTs to the querydata endpoint."""
    return [
        entry for entry in _har_entries(har)
        if (entry.get("request") or {}).get("method") == "POST"
        and "/public/reports/querydata" in ((entry.get("request") or {}).get("url") or "")
    ]


def models_entries(har: dict) -> list:
    """HAR entries that hit modelsAndExploration."""
    return [
        entry for entry in _har_entries(har)
        if "modelsAndExploration" in ((entry.get("request") or {}).get("url") or "")
    ]


def cmd_replay(args: argparse.Namespace) -> None:
    """replay: resend each captured querydata request and decode the rows."""
    har = load_har(args.har)
    entries = querydata_entries(har)
    if not entries:
        raise SystemExit("[x] no POST .../public/reports/querydata entries in that HAR")
    print(f"[*] {len(entries)} querydata request(s) in HAR")
    total_rows = 0
    for position, entry in enumerate(entries, 1):
        request = entry.get("request") or {}
        headers = {}
        for header in request.get("headers") or []:
            name = header.get("name", "")
            if name.lower() in ("host", "content-length", "connection", "accept-encoding"):
                continue  # hop-by-hop / recomputed headers
            if args.no_cookie and name.lower() in ("cookie", "authorization"):
                continue
            headers[name] = header.get("value", "")
        body = (request.get("postData") or {}).get("text")
        if getattr(args, "show_request", False):
            print_request("POST", request.get("url"), headers, body, label=f"querydata (HAR {position})")
        if getattr(args, "save_request", None):
            write_request_record(args.save_request, f"har_{position:03d}", "POST",
                                 request.get("url"), headers, body)
        print(f"\n[{position}/{len(entries)}] POST {request.get('url')}")
        status, _, text = http_request("POST", request.get("url"), headers=headers,
                                       body=body, raw_body=True)
        print(f"    -> HTTP {status} ({len(text)} bytes)")
        if status != 200:
            print("       " + text.strip()[:300])
            continue
        columns, rows = rows_from_response(json.loads(text))
        print(f"    -> {len(rows)} row(s): {', '.join(map(str, columns))[:160]}")
        print_rows(rows, columns, len(rows) if getattr(args, "all", False) else args.preview,
                   fmt=getattr(args, "format", "text"))
        if args.out:
            print(f"       wrote {write_csv(os.path.join(args.out, f'visual_{position:03d}.csv'), columns, rows)}")
        total_rows += len(rows)
    print(f"\n[+] total rows: {total_rows}")


def cmd_har_schema(args: argparse.Namespace) -> None:
    """har-schema: extract the table/column schema from a captured modelsAndExploration."""
    har = load_har(args.har)
    fmt = getattr(args, "format", "text")
    tables: list[dict] = []
    for entry in models_entries(har):
        text = ((entry.get("response") or {}).get("content") or {}).get("text") or ""
        try:
            payload = json.loads(text)
        except Exception:
            print("[!] modelsAndExploration body missing/unparsable in HAR")
            continue
        tables += extract_tables(payload)

    if fmt == "json":
        print(json.dumps(
            [{"name": t["name"],
              "columns": [{"name": c["name"], "type": c.get("type")}
                          for c in t["columns"][: args.max_cols]]}
             for t in tables], indent=2, ensure_ascii=False, default=str))
        return
    if fmt == "table":
        triples = [[t["name"], c["name"], c.get("type")]
                   for t in tables for c in t["columns"][: args.max_cols]]
        print_table(["table", "column", "type"], triples)
        return
    for table in tables:
        print(f"  {table['name']}  [{len(table['columns'])} cols]")
        for column in table["columns"][: args.max_cols]:
            print(f"      {column['name']} : {column.get('type')}")


# ============================================================ CLI
def build_parser() -> argparse.ArgumentParser:
    """Assemble the argparse command tree."""
    parser = argparse.ArgumentParser(description="Query a public Power BI report from its URL")
    subparsers = parser.add_subparsers(dest="cmd", required=True)

    # Verbosity switches shared by every sub-command, via a parent parser.
    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument("-v", "--verbose", action="store_true",
                        help="progress messages to stderr")
    shared.add_argument("-d", "--debug", action="store_true",
                        help="wire-level diagnostics + tracebacks on error (implies -v)")
    shared.add_argument("--proxy", metavar="URL",
                        help="route all HTTP(S) through this proxy, e.g. http://127.0.0.1:8080")
    shared.add_argument("--insecure", action="store_true",
                        help="skip TLS verification (for an intercepting proxy's self-signed cert)")
    shared.add_argument("--format", choices=("text", "table", "json"), default="text",
                        help="output format for every command: text (default human view), "
                             "table (aligned ASCII table), or json")

    def add_url_arguments(sub: argparse.ArgumentParser, cache: bool = True) -> None:
        """Options common to every command that bootstraps from a URL."""
        sub.add_argument("url", help="https://app.powerbi.com/view?r=... (or a bare r= key)")
        sub.add_argument("--cluster",
                         help="override cluster, e.g. https://wabi-west-europe-e-primary-api.analysis.windows.net")
        if cache:
            sub.add_argument("--no-cache", action="store_true", help="ignore cached bootstrap")
        sub.add_argument("--save-raw", metavar="DIR",
                         help="save every raw modelsAndExploration/conceptualschema body to DIR")
        sub.add_argument("--show-request", action="store_true",
                         help="echo the exact method/URL/headers/body of each request sent")
        sub.add_argument("--save-request", metavar="DIR",
                         help="write each request (method/url/headers/body) as JSON to DIR")
        sub.add_argument("--save-response", metavar="DIR",
                         help="write each querydata response body (raw DSR/ValueDicts) as JSON to DIR")
        sub.add_argument("--resource-key", metavar="KEY",
                         help="override the X-PowerBI-ResourceKey instead of the r= value")
        sub.add_argument("--model-id", metavar="ID",
                         help="override the modelId used in querydata/conceptualschema")

    sub = subparsers.add_parser("decode", parents=[shared], help="decode the r= key (no network)")
    sub.add_argument("value", nargs="?", help="view URL, query string, or bare r= key")
    sub.add_argument("--key")
    sub.set_defaults(fn=cmd_decode)

    sub = subparsers.add_parser("info", parents=[shared], help="bootstrap and print ids/cluster")
    add_url_arguments(sub)
    sub.set_defaults(fn=cmd_info)

    sub = subparsers.add_parser("schema", parents=[shared], help="tables and columns in the model")
    add_url_arguments(sub)
    sub.add_argument("--max-cols", type=int, default=60)
    sub.add_argument("--only", action="store_true", help="omit the trailing tip line")
    sub.set_defaults(fn=cmd_schema)

    sub = subparsers.add_parser("visuals", parents=[shared], help="each visual and its query")
    add_url_arguments(sub)
    sub.set_defaults(fn=cmd_visuals)

    sub = subparsers.add_parser("structure", parents=[shared], help="report -> pages -> visuals tree")
    add_url_arguments(sub)
    sub.add_argument("--raw", action="store_true", help="dump the raw payload layout instead of the tree")
    sub.add_argument("--json", action="store_true", help="emit the page/visual tree as JSON")
    sub.add_argument("--depth", type=int, default=3, help="max nesting depth for --raw")
    sub.set_defaults(fn=cmd_structure)

    sub = subparsers.add_parser("query", parents=[shared], help="build + run a query")
    add_url_arguments(sub)
    sub.add_argument("--entity", "--table", dest="entity")
    sub.add_argument("--columns", default="*", help="comma list, or '*' for every column")
    sub.add_argument("--visual", type=int, help="run this visual's own query instead")
    sub.add_argument("--query-file", help="send a raw JSON body verbatim")
    sub.add_argument("--count", type=int, default=1000, help="max rows to fetch; 0 = every row (paginates)")
    sub.add_argument("--preview", type=int, default=5, help="rows to print (ignored with --all)")
    sub.add_argument("--all", action="store_true", help="print every fetched row, no preview truncation")
    sub.add_argument("--out", help="write all rows to this CSV")
    sub.add_argument("--pii", action="store_true",
                     help="scan fetched values and keep only columns carrying PII "
                          "(samples --count rows; pair with --columns '*' to scan the whole entity)")
    sub.add_argument("--pii-kinds", metavar="LIST", default="all",
                     help="comma list of kinds to scan, or 'all' (default). Choices: "
                          + ", ".join(PII_KINDS))
    sub.add_argument("--pii-threshold", type=float, default=0.0, metavar="FRAC",
                     help="optional: require this share of a column's non-empty values to "
                          "match before keeping it (default 0.0 = keep any column with PII)")
    sub.add_argument("--pii-min-matches", type=int, default=1, metavar="N",
                     help="min absolute matching values to keep a column (default 1)")
    sub.add_argument("--pii-raw", action="store_true",
                     help="keep every cell of the flagged columns instead of blanking the "
                          "non-PII values (codes/placeholders) and dropping empty rows")
    sub.add_argument("--evidence", action="store_true",
                     help="redact PII in place for reports, keeping every row/column (SSN -> "
                          "XXX-XX-1234, email -> jo***@domain, phone -> XXX-XXX-6604). Combine "
                          "with --pii to also restrict to PII columns")
    sub.add_argument("--pii-no-name", action="store_true",
                     help="do not attach the entity's name column to each PII row")
    sub.add_argument("--no-nulls", action="store_true",
                     help="drop all-null columns and omit null/empty fields from the output rows")
    sub.add_argument("--drop-coded-rows", action="store_true",
                     help="drop rows whose every value is a bare integer (unresolved Power BI "
                          "dictionary code) - i.e. keep only rows with at least one real value")
    sub.set_defaults(fn=cmd_query)

    sub = subparsers.add_parser("dump", parents=[shared], help="run every visual's query to CSV")
    add_url_arguments(sub)
    sub.add_argument("--entity", "--table", dest="entity", help="dump a whole table instead of visuals")
    sub.add_argument("--count", type=int, default=1000, help="max rows per query; 0 = every row")
    sub.add_argument("--out", help="output directory (default: pbi_dump)")
    sub.add_argument("--delay", type=float, default=0.5, help="seconds to sleep between queries")
    sub.set_defaults(fn=cmd_dump)

    sub = subparsers.add_parser("discover", parents=[shared],
                                help="group/validate candidate resource keys by tenant")
    sub.add_argument("urls", nargs="*", help="view URLs or bare r= keys")
    sub.add_argument("--from-file", metavar="F", help="read URLs/keys, one per line (# comments ok)")
    sub.add_argument("--from-url", metavar="U", help="fetch U and scrape app.powerbi(gov) /view?r= links")
    sub.add_argument("--stdin", action="store_true", help="also read URLs/keys from stdin")
    sub.add_argument("--tenant", metavar="ID", help="keep only keys whose decoded tenant id matches")
    sub.add_argument("--validate", action="store_true", help="bootstrap each key to confirm it is live")
    sub.add_argument("--cluster", help="cluster host for validating bare keys")
    sub.add_argument("--no-cache", action="store_true", help="ignore cached bootstrap during --validate")
    sub.add_argument("--json", action="store_true", help="emit grouped results as JSON")
    sub.add_argument("--out", metavar="FILE", help="write results to CSV")
    sub.set_defaults(fn=cmd_discover)

    sub = subparsers.add_parser("tenant", parents=[shared],
                                help="list the tenant's publish-to-web reports (needs an admin token)")
    sub.add_argument("--token", required=True, metavar="BEARER",
                     help="AAD bearer token for a Fabric/Power BI admin (Tenant.Read.All)")
    sub.add_argument("--cloud", choices=list(POWERBI_API_BASES), default="commercial",
                     help="national cloud (default: commercial)")
    sub.add_argument("--api-base", metavar="URL", help="override the Power BI API base URL")
    sub.add_argument("--tenant", metavar="ID", help="keep only reports whose decoded tenant id matches")
    sub.add_argument("--raw", action="store_true", help="print the raw admin-API JSON")
    sub.add_argument("--out", metavar="FILE", help="write results to CSV")
    sub.set_defaults(fn=cmd_tenant)

    sub = subparsers.add_parser("replay", parents=[shared], help="replay querydata requests from a HAR")
    sub.add_argument("--har", required=True)
    sub.add_argument("--no-cookie", action="store_true", help="strip Cookie/Authorization headers")
    sub.add_argument("--preview", type=int, default=3)
    sub.add_argument("--all", action="store_true", help="print every row, no preview truncation")
    sub.add_argument("--out", help="output directory for per-request CSVs")
    sub.add_argument("--show-request", action="store_true", help="echo each replayed request")
    sub.add_argument("--save-request", metavar="DIR", help="write each replayed request as JSON to DIR")
    sub.set_defaults(fn=cmd_replay)

    sub = subparsers.add_parser("har-schema", parents=[shared], help="schema from a captured HAR")
    sub.add_argument("--har", required=True)
    sub.add_argument("--max-cols", type=int, default=60)
    sub.set_defaults(fn=cmd_har_schema)

    return parser


def main() -> None:
    args = build_parser().parse_args()

    # Latch the global switches before any command runs.
    global VERBOSE, DEBUG, PROXY, INSECURE
    VERBOSE = bool(getattr(args, "verbose", False))
    DEBUG = bool(getattr(args, "debug", False))
    PROXY = getattr(args, "proxy", None)
    INSECURE = bool(getattr(args, "insecure", False))

    try:
        args.fn(args)
    except SystemExit:
        raise  # our own "[x] ..." messages (and argparse) carry their own exit code
    except KeyboardInterrupt:
        raise SystemExit("\n[x] interrupted")
    except Exception as err:  # unexpected: terse by default, full traceback under --debug
        if DEBUG:
            raise
        raise SystemExit(f"[x] {type(err).__name__}: {err}")


if __name__ == "__main__":
    main()
