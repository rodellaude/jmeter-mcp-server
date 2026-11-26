"""Parser for Fiddler .saz (Session Archive Zip) files."""

from __future__ import annotations

import gzip
import io
import re
import xml.etree.ElementTree as ET
import zipfile
import zlib
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple, Union
from urllib.parse import parse_qsl, urlsplit

from saz.models import SazArchiveSummary, SazSession, TransactionGroup

# Passive embedded static asset extensions (excluded by default UNLESS state-bearing or top-level)
PASSIVE_STATIC_EXTENSIONS = frozenset({
    ".css", ".js", ".mjs", ".map",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp", ".avif",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".webm", ".mp3", ".wav",
})

# Common browser background/telemetry noise hosts skipped when filtering
DEFAULT_NOISE_HOST_SUFFIXES = (
    "google-analytics.com",
    "googletagmanager.com",
    "doubleclick.net",
    "clarity.ms",
    "hotjar.com",
    "ApplicationInsights.azure.com".lower(),
    "browser.events.data.msn.com",
    "content-autofill.googleapis.com",
    "optimizationguide-pa.googleapis.com",
    "safebrowsing.googleapis.com",
    "update.googleapis.com",
)

# Default empty Fiddler comment markers that do NOT represent a user comment
EMPTY_COMMENT_MARKERS = {"", "[*]", "#"}

_RAW_ENTRY_RE = re.compile(r"(?:^|.*/)raw/(\d+)_([csm])\.(txt|xml)$", re.IGNORECASE)


def _decode_chunked(body: bytes) -> bytes:
    """Decode HTTP/1.1 Transfer-Encoding: chunked bytes; falls back cleanly if already unchunked."""
    out = bytearray()
    pos = 0
    n = len(body)
    try:
        while pos < n:
            line_end = body.find(b"\r\n", pos)
            if line_end == -1:
                return body
            size_str = body[pos:line_end].split(b";", 1)[0].strip()
            if not size_str:
                pos = line_end + 2
                continue
            chunk_size = int(size_str, 16)
            pos = line_end + 2
            if chunk_size == 0:
                break
            if pos + chunk_size > n:
                out.extend(body[pos:])
                break
            out.extend(body[pos : pos + chunk_size])
            pos += chunk_size
            if body[pos : pos + 2] == b"\r\n":
                pos += 2
        return bytes(out)
    except ValueError:
        return body


def _decompress_body(body: bytes, content_encoding: str) -> bytes:
    enc = (content_encoding or "").lower().strip()
    if not body or not enc or enc == "identity":
        return body
    try:
        if "gzip" in enc or "x-gzip" in enc:
            return gzip.decompress(body)
        if "deflate" in enc:
            try:
                return zlib.decompress(body)
            except zlib.error:
                return zlib.decompress(body, -zlib.MAX_WBITS)
    except Exception:
        return body
    return body


def _split_http_message(raw: bytes) -> Tuple[str, Dict[str, str], List[Tuple[str, str]], bytes]:
    """Split a raw HTTP request or response into (start_line, headers_dict, raw_header_pairs, body_bytes)."""
    sep = b"\r\n\r\n"
    idx = raw.find(sep)
    sep_len = 4
    if idx == -1:
        idx = raw.find(b"\n\n")
        sep_len = 2
    if idx == -1:
        header_bytes, body_bytes = raw, b""
    else:
        header_bytes, body_bytes = raw[:idx], raw[idx + sep_len :]

    header_text = header_bytes.decode("utf-8", errors="replace")
    lines = header_text.splitlines()
    if not lines:
        return "", {}, [], body_bytes

    start_line = lines[0].strip()
    headers: Dict[str, str] = {}
    pairs: List[Tuple[str, str]] = []
    for line in lines[1:]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k_clean = k.strip()
        v_clean = v.strip()
        pairs.append((k_clean, v_clean))
        # Preserve multiple Set-Cookie headers separated by newline if repeated
        existing_key = next((ek for ek in headers if ek.lower() == k_clean.lower()), None)
        if existing_key is not None and k_clean.lower() == "set-cookie":
            headers[existing_key] = f"{headers[existing_key]}\n{v_clean}"
        elif existing_key is not None:
            headers[existing_key] = v_clean
        else:
            headers[k_clean] = v_clean
    return start_line, headers, pairs, body_bytes


def _get_header(headers: Dict[str, str], name: str, default: str = "") -> str:
    target = name.lower()
    for k, v in headers.items():
        if k.lower() == target:
            return v
    return default


def _is_text_like(content_type: str) -> bool:
    ct = (content_type or "").lower()
    if not ct:
        return True
    return any(
        token in ct
        for token in ("text/", "json", "xml", "javascript", "ecmascript", "urlencoded", "graphql", "html", "svg")
    )


def _parse_iso_dt(value: Optional[str]) -> Optional[datetime]:
    if not value or value.startswith("0001-01-01"):
        return None
    cleaned = value.strip()
    # Python 3.10 fromisoformat doesn't like 7 fractional digits or trailing Z in all forms
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})\.(\d+)(.*)$", cleaned)
    if m:
        frac = m.group(2)[:6].ljust(6, "0")
        cleaned = f"{m.group(1)}.{frac}{m.group(3)}"
    try:
        return datetime.fromisoformat(cleaned)
    except ValueError:
        return None


def _parse_metadata_xml(xml_bytes: bytes) -> Tuple[Optional[str], Optional[datetime], Optional[datetime], Dict[str, str]]:
    """Return (comment, client_begin_request, client_done_response, flags_dict) from NNN_m.xml."""
    if not xml_bytes:
        return None, None, None, {}
    try:
        text = xml_bytes.decode("utf-8-sig", errors="replace")
        root = ET.fromstring(text)
    except ET.ParseError:
        return None, None, None, {}

    timers = root.find("SessionTimers")
    begin_dt = None
    done_dt = None
    if timers is not None:
        begin_dt = _parse_iso_dt(timers.attrib.get("ClientBeginRequest") or timers.attrib.get("ClientConnected"))
        done_dt = _parse_iso_dt(timers.attrib.get("ClientDoneResponse") or timers.attrib.get("ServerDoneResponse"))

    flags: Dict[str, str] = {}
    flags_el = root.find("SessionFlags")
    if flags_el is not None:
        for flag in flags_el.findall("SessionFlag"):
            n = flag.attrib.get("N", "")
            v = flag.attrib.get("V", "")
            if n:
                flags[n] = v

    raw_comment = (flags.get("ui-comments") or "").strip()
    comment = None if raw_comment in EMPTY_COMMENT_MARKERS else raw_comment
    return comment, begin_dt, done_dt, flags


def _classify_static_asset(path: str, req_headers: Dict[str, str], resp_headers: Dict[str, str], response_content_type: str) -> Tuple[bool, Optional[str]]:
    """Determine if a request is a passive embedded static asset, or if it MUST be kept.

    Returns:
        (is_passive_static_to_skip, kept_reason_if_not_skipped)
    """
    lower_path = (path or "").lower()
    ext = Path(lower_path).suffix

    # Check if extension looks like a passive static asset
    is_static_ext = ext in PASSIVE_STATIC_EXTENSIONS
    ct = (response_content_type or "").lower()
    is_static_ct = any(ct.startswith(prefix) for prefix in ("image/", "font/", "audio/", "video/")) or "text/css" in ct

    if not (is_static_ext or is_static_ct):
        return False, None

    # Exception 1: Response sets cookies (state-bearing request, e.g., auth/csrf pixel or config script)
    if _get_header(resp_headers, "Set-Cookie"):
        return False, "sets_cookie"

    # Exception 2: Top-level browser navigation (not an embedded subresource)
    sec_dest = _get_header(req_headers, "Sec-Fetch-Dest").lower()
    if sec_dest == "document":
        return False, "top_level_document"

    return True, None


def parse_saz(
    saz_path: Union[str, Path],
    include_hosts: Optional[Sequence[str]] = None,
    exclude_hosts: Optional[Sequence[str]] = None,
    exclude_static: bool = True,
    exclude_noise_hosts: bool = True,
    ignore_options: bool = True,
) -> Tuple[List[SazSession], Dict[str, int]]:
    """Parse a Fiddler .saz archive into ordered SazSession objects.

    Args:
        saz_path: Path to the .saz file.
        include_hosts: Optional allowlist of hostnames (case-insensitive; supports suffix match like '.ecan.govt.nz').
        exclude_hosts: Optional blocklist of hostnames.
        exclude_static: Exclude passive embedded static assets unless state-bearing or top-level (default: True).
        exclude_noise_hosts: Exclude known browser telemetry/analytics domains unless explicitly in include_hosts.
        ignore_options: Skip CORS preflight OPTIONS requests (default: True).

    Returns:
        (sessions, stats_dict)
    """
    path = Path(saz_path)
    if not path.exists():
        raise FileNotFoundError(f"SAZ file not found: {saz_path}")
    if not zipfile.is_zipfile(path):
        raise ValueError(f"Invalid .saz file (not a valid ZIP archive): {saz_path}")

    stats = {
        "total_raw_sessions": 0,
        "connect_tunnels_skipped": 0,
        "options_skipped": 0,
        "host_filtered": 0,
        "static_assets_skipped": 0,
        "static_assets_kept": 0,
    }

    include_norm = [h.lower().strip() for h in (include_hosts or []) if h and h.strip()]
    exclude_norm = [h.lower().strip() for h in (exclude_hosts or []) if h and h.strip()]

    def _host_matches(host: str, patterns: List[str]) -> bool:
        h = host.lower()
        for pat in patterns:
            p = pat.lstrip("*.")
            if h == pat or h == p or h.endswith("." + p):
                return True
        return False

    grouped_entries: Dict[str, Dict[str, str]] = {}
    with zipfile.ZipFile(path, "r") as zf:
        for info in zf.infolist():
            if info.flag_bits & 0x1:
                raise ValueError(
                    "This .saz archive is password-encrypted. Please re-save it in Fiddler without password protection."
                )
            m = _RAW_ENTRY_RE.match(info.filename.replace("\\", "/"))
            if not m:
                continue
            sid, kind, _ = m.group(1), m.group(2).lower(), m.group(3).lower()
            grouped_entries.setdefault(sid, {})[kind] = info.filename

        ordered_ids = sorted(grouped_entries.keys(), key=lambda s: (int(s), s))
        stats["total_raw_sessions"] = len(ordered_ids)

        raw_candidates: List[SazSession] = []
        for idx, sid in enumerate(ordered_ids, start=1):
            files = grouped_entries[sid]
            if "c" not in files:
                continue

            req_raw = zf.read(files["c"])
            resp_raw = zf.read(files["s"]) if "s" in files else b""
            meta_raw = zf.read(files["m"]) if "m" in files else b""

            req_line, req_headers, _, req_body_bytes = _split_http_message(req_raw)
            if not req_line:
                continue
            parts = req_line.split()
            if len(parts) < 2:
                continue
            method = parts[0].upper()
            raw_target = parts[1]

            if method == "CONNECT":
                stats["connect_tunnels_skipped"] += 1
                continue
            if ignore_options and method == "OPTIONS":
                stats["options_skipped"] += 1
                continue

            comment, begin_dt, done_dt, flags = _parse_metadata_xml(meta_raw)

            # Reconstruct full URL if request line only had a relative path
            if raw_target.startswith(("http://", "https://")):
                full_url = raw_target
            else:
                host_hdr = _get_header(req_headers, "Host", "localhost")
                scheme_guess = flags.get("x-securepipe") and "https" or "https"
                if ":80" in host_hdr and not flags.get("x-securepipe"):
                    scheme_guess = "http"
                path_part = raw_target if raw_target.startswith("/") else f"/{raw_target}"
                full_url = f"{scheme_guess}://{host_hdr}{path_part}"

            parsed = urlsplit(full_url)
            scheme = (parsed.scheme or "https").lower()
            host = (parsed.hostname or _get_header(req_headers, "Host").split(":")[0] or "").lower()
            port = parsed.port
            url_path = parsed.path or "/"
            query_params = parse_qsl(parsed.query, keep_blank_values=True)

            # Host filtering
            if include_norm and not _host_matches(host, include_norm):
                stats["host_filtered"] += 1
                continue
            if exclude_norm and _host_matches(host, exclude_norm):
                stats["host_filtered"] += 1
                continue
            if exclude_noise_hosts and not include_norm:
                if any(host == suf or host.endswith("." + suf) for suf in DEFAULT_NOISE_HOST_SUFFIXES):
                    stats["host_filtered"] += 1
                    continue

            # Parse response
            resp_line, resp_headers, _, resp_body_bytes = _split_http_message(resp_raw)
            status_code = 0
            reason = ""
            if resp_line.startswith("HTTP/"):
                rparts = resp_line.split(None, 2)
                if len(rparts) >= 2 and rparts[1].isdigit():
                    status_code = int(rparts[1])
                if len(rparts) >= 3:
                    reason = rparts[2]

            if "chunked" in _get_header(resp_headers, "Transfer-Encoding").lower():
                resp_body_bytes = _decode_chunked(resp_body_bytes)
            resp_body_bytes = _decompress_body(resp_body_bytes, _get_header(resp_headers, "Content-Encoding"))

            req_ct = _get_header(req_headers, "Content-Type")
            resp_ct = _get_header(resp_headers, "Content-Type")

            req_body_text = req_body_bytes.decode("utf-8", errors="replace") if req_body_bytes and _is_text_like(req_ct) else ""
            resp_body_text = resp_body_bytes.decode("utf-8", errors="replace") if resp_body_bytes and _is_text_like(resp_ct) else ""

            duration_ms = None
            if begin_dt and done_dt:
                delta = (done_dt - begin_dt).total_seconds() * 1000.0
                duration_ms = max(0.0, delta)

            is_passive_static, kept_reason = _classify_static_asset(url_path, req_headers, resp_headers, resp_ct)
            if kept_reason:
                stats["static_assets_kept"] += 1

            session = SazSession(
                session_id=sid,
                index=idx,
                method=method,
                url=full_url,
                scheme=scheme,
                host=host,
                port=port,
                path=url_path,
                query_params=query_params,
                request_headers=req_headers,
                request_body=req_body_text,
                content_type=req_ct,
                status_code=status_code,
                reason_phrase=reason,
                response_headers=resp_headers,
                response_body=resp_body_text,
                response_content_type=resp_ct,
                comment=comment,
                client_begin_request=begin_dt,
                client_done_response=done_dt,
                duration_ms=duration_ms,
                has_set_cookie=bool(_get_header(resp_headers, "Set-Cookie")),
                is_static_asset=is_passive_static,
                kept_static_reason=kept_reason,
            )
            raw_candidates.append(session)

    if not exclude_static:
        return raw_candidates, stats

    # Protect comment groups that ONLY contain static assets (so an explicit user-commented asset step isn't emptied)
    comment_non_static_counts: Counter = Counter()
    for s in raw_candidates:
        if s.comment and not s.is_static_asset:
            comment_non_static_counts[s.comment] += 1

    filtered: List[SazSession] = []
    for s in raw_candidates:
        if s.is_static_asset:
            if s.comment and comment_non_static_counts[s.comment] == 0:
                s.is_static_asset = False
                s.kept_static_reason = "only_request_in_comment_group"
                stats["static_assets_kept"] += 1
                filtered.append(s)
            else:
                stats["static_assets_skipped"] += 1
        else:
            filtered.append(s)

    return filtered, stats


def group_sessions_into_transactions(
    sessions: Sequence[SazSession],
    grouping_mode: str = "tagged_only",
    include_uncommented: bool = False,
    max_think_time_ms: int = 30000,
) -> Tuple[List[TransactionGroup], int]:
    """Group parsed sessions into JMeter TransactionController groups based on Fiddler comments.

    Args:
        sessions: Ordered SazSession list.
        grouping_mode:
            - 'tagged_only' (default): Group consecutive/matching sessions that have explicit comments
              (matches highlighting all requests in Fiddler and pressing M). Uncommented sessions are
              skipped unless include_uncommented=True (or if NO sessions in the archive have comments).
            - 'carry_forward': A comment on one session starts a transaction that carries forward to
              subsequent uncommented sessions until the next comment appears.
            - 'single_transaction': Place all sessions into one transaction ('Recorded_Flow').
        include_uncommented: When grouping_mode='tagged_only', keep uncommented sessions under 'Ungrouped'.
        max_think_time_ms: Cap calculated inter-transaction think time (default: 30000 ms).

    Returns:
        (transaction_groups, uncommented_skipped_count)
    """
    if not sessions:
        return [], 0

    mode = (grouping_mode or "tagged_only").lower().strip()
    any_comments = any(bool(s.comment) for s in sessions)

    # Fallback gracefully if the .saz has zero comments at all
    if not any_comments or mode == "single_transaction":
        return [TransactionGroup(name="Recorded_Flow", sessions=list(sessions), think_time_before_ms=0)], 0

    groups: List[TransactionGroup] = []
    uncommented_skipped = 0

    if mode == "carry_forward":
        current_name: Optional[str] = None
        for s in sessions:
            if s.comment:
                current_name = s.comment
            if current_name is None:
                if include_uncommented:
                    current_name = "Ungrouped"
                else:
                    uncommented_skipped += 1
                    continue
            if not groups or groups[-1].name != current_name:
                groups.append(TransactionGroup(name=current_name, sessions=[s]))
            else:
                groups[-1].sessions.append(s)
    else:
        # Default: tagged_only (highlight-all-and-comment workflow)
        # Merge contiguous runs of the same comment; if the same comment name is reused much later
        # after another transaction, suffix it (_2, _3) only if separated, OR merge contiguous blocks.
        seen_counts: Counter = Counter()
        for s in sessions:
            label = s.comment
            if not label:
                if include_uncommented:
                    label = "Ungrouped"
                else:
                    uncommented_skipped += 1
                    continue

            if groups and groups[-1].name == label:
                groups[-1].sessions.append(s)
            elif groups and getattr(groups[-1], "_raw_label", groups[-1].name) == label:
                groups[-1].sessions.append(s)
            else:
                seen_counts[label] += 1
                unique_name = label if seen_counts[label] == 1 else f"{label}_{seen_counts[label]}"
                grp = TransactionGroup(name=unique_name, sessions=[s])
                setattr(grp, "_raw_label", label)
                groups.append(grp)

    # Compute realistic inter-transaction think times from Fiddler timestamps
    prev_end: Optional[datetime] = None
    for idx, grp in enumerate(groups):
        first_start = next((s.client_begin_request for s in grp.sessions if s.client_begin_request), None)
        last_end = None
        for s in reversed(grp.sessions):
            if s.client_done_response or s.client_begin_request:
                last_end = s.client_done_response or s.client_begin_request
                break

        if idx > 0 and prev_end and first_start:
            gap_ms = int((first_start - prev_end).total_seconds() * 1000)
            if gap_ms > 100:
                grp.think_time_before_ms = min(gap_ms, max_think_time_ms)
        if last_end:
            prev_end = last_end

    return groups, uncommented_skipped


def summarize_saz(
    saz_path: Union[str, Path],
    include_hosts: Optional[Sequence[str]] = None,
    exclude_hosts: Optional[Sequence[str]] = None,
    exclude_static: bool = True,
    grouping_mode: str = "tagged_only",
    include_uncommented: bool = False,
) -> SazArchiveSummary:
    """Parse and summarize a .saz archive including hosts, status codes, and comment TransactionGroups."""
    sessions, stats = parse_saz(
        saz_path,
        include_hosts=include_hosts,
        exclude_hosts=exclude_hosts,
        exclude_static=exclude_static,
    )
    groups, uncommented_skipped = group_sessions_into_transactions(
        sessions,
        grouping_mode=grouping_mode,
        include_uncommented=include_uncommented,
    )
    kept_in_groups = sum(len(g.sessions) for g in groups)
    hosts_counter = Counter(s.host for g in groups for s in g.sessions)
    status_counter = Counter(s.status_code for g in groups for s in g.sessions)

    return SazArchiveSummary(
        saz_path=str(Path(saz_path).resolve()),
        total_raw_sessions=stats["total_raw_sessions"],
        connect_tunnels_skipped=stats["connect_tunnels_skipped"],
        static_assets_skipped=stats["static_assets_skipped"],
        static_assets_kept=stats["static_assets_kept"],
        uncommented_skipped=uncommented_skipped,
        kept_sessions=kept_in_groups,
        hosts=dict(hosts_counter.most_common()),
        status_codes=dict(sorted(status_counter.items())),
        transactions=groups,
    )
