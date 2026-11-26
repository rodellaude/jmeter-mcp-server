"""Dynamic correlation discovery engine across Fiddler .saz sessions."""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import parse_qsl, unquote

from saz.models import CorrelationCandidate, SazSession

# Trivial/static values that should never be flagged as dynamic correlations
_IGNORED_VALUES = frozenset({
    "true", "false", "null", "none", "undefined", "application/json",
    "utf-8", "en-us", "gzip", "keep-alive", "same-origin", "cors",
    "navigate", "empty", "document", "https", "http", "localhost",
})

# Key name patterns strongly indicative of dynamic correlation values
_DYNAMIC_KEY_RE = re.compile(
    r"(token|csrf|xsrf|viewstate|eventvalidation|nonce|session|sessid|auth|bearer|"
    r"state|code|ticket|guid|uuid|correlation|requestverification|(?<![a-z])id$|_id$|Id$)",
    re.IGNORECASE,
)

# Hidden HTML input extraction: <input ... name="X" ... value="Y"> or value="Y" ... name="X"
_HIDDEN_INPUT_NAME_FIRST_RE = re.compile(
    r'<input\b[^>]*?\bname=["\']([^"\']+)["\'][^>]*?\bvalue=["\']([^"\']+)["\'][^>]*?>',
    re.IGNORECASE,
)
_HIDDEN_INPUT_VALUE_FIRST_RE = re.compile(
    r'<input\b[^>]*?\bvalue=["\']([^"\']+)["\'][^>]*?\bname=["\']([^"\']+)["\'][^>]*?>',
    re.IGNORECASE,
)
_META_CSRF_RE = re.compile(
    r'<meta\b[^>]*?\bname=["\']([^"\']*(?:csrf|token)[^"\']*)["\'][^>]*?\bcontent=["\']([^"\']+)["\'][^>]*?>',
    re.IGNORECASE,
)
_UUID_OR_HIGH_ENTROPY_RE = re.compile(
    r"^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[A-Za-z0-9_\-\.~+/=]{16,})$",
    re.IGNORECASE,
)


def _sanitize_var_name(raw_name: str, used: Set[str]) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", raw_name).strip("_")
    if not cleaned:
        cleaned = "corr_var"
    if cleaned[0].isdigit():
        cleaned = f"v_{cleaned}"
    cleaned = f"corr_{cleaned}" if not cleaned.startswith("corr_") else cleaned
    base = cleaned
    counter = 2
    while cleaned in used:
        cleaned = f"{base}_{counter}"
        counter += 1
    used.add(cleaned)
    return cleaned


def _is_candidate_value(key: str, val: str) -> bool:
    if not val or len(val) < 6 or len(val) > 2048:
        return False
    if val.lower() in _IGNORED_VALUES:
        return False
    if " " in val and not val.lower().startswith("bearer "):
        return False
    if val.startswith(("http://", "https://", "/")):
        return False
    if _DYNAMIC_KEY_RE.search(key):
        return True
    if _UUID_OR_HIGH_ENTROPY_RE.match(val) and any(c.isdigit() for c in val) and any(c.isalpha() for c in val):
        return True
    return False


def _walk_json(obj: Any, path: str = "$") -> List[Tuple[str, str, str]]:
    """Yield (key_name, json_path, str_value) from a parsed JSON structure."""
    found: List[Tuple[str, str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            child_path = f"{path}.{k}" if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", str(k)) else f"{path}['{k}']"
            if isinstance(v, (str, int)) and not isinstance(v, bool):
                s_val = str(v).strip()
                if _is_candidate_value(str(k), s_val):
                    found.append((str(k), child_path, s_val))
            elif isinstance(v, (dict, list)):
                found.extend(_walk_json(v, child_path))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj[:25]):  # Cap array scan width for speed
            found.extend(_walk_json(item, f"{path}[{idx}]"))
    return found


def _extract_sources_from_response(session: SazSession) -> List[Dict[str, str]]:
    """Extract potential dynamic values produced by a server response."""
    sources: List[Dict[str, str]] = []

    # 1. Response headers (e.g. Location redirect tokens, custom X-* token headers; skip Set-Cookie since CookieManager handles cookies)
    for hdr_name, hdr_val in session.response_headers.items():
        h_low = hdr_name.lower()
        if h_low == "set-cookie":
            continue
        if h_low == "location":
            # Check query parameters in redirect Location header
            q_idx = hdr_val.find("?")
            if q_idx != -1:
                for qk, qv in parse_qsl(hdr_val[q_idx + 1 :]):
                    if _is_candidate_value(qk, qv):
                        escaped_k = re.escape(qk)
                        sources.append({
                            "key": qk,
                            "value": qv,
                            "source_location": "response_header",
                            "extractor_type": "regex",
                            "header_name": hdr_name,
                            "expression": rf"{escaped_k}=([^&\s\r\n]+)",
                            "left_boundary": "",
                            "right_boundary": "",
                        })
        elif _DYNAMIC_KEY_RE.search(hdr_name) and _is_candidate_value(hdr_name, hdr_val.strip()):
            escaped_h = re.escape(hdr_name)
            sources.append({
                "key": hdr_name,
                "value": hdr_val.strip(),
                "source_location": "response_header",
                "extractor_type": "regex",
                "header_name": hdr_name,
                "expression": rf"{escaped_h}:\s*([^\r\n]+)",
                "left_boundary": "",
                "right_boundary": "",
            })

    body = session.response_body or ""
    if not body:
        return sources

    ct = (session.response_content_type or "").lower()

    # 2. JSON response body
    if "json" in ct or body.lstrip().startswith(("{", "[")):
        try:
            parsed = json.loads(body)
            for k, json_path, val in _walk_json(parsed):
                sources.append({
                    "key": k,
                    "value": val,
                    "source_location": "json",
                    "extractor_type": "json",
                    "header_name": "",
                    "expression": json_path,
                    "left_boundary": "",
                    "right_boundary": "",
                })
        except Exception:
            pass

    # 3. HTML hidden inputs & meta CSRF tags
    if "html" in ct or "<input" in body.lower() or "<meta" in body.lower():
        seen_html: Set[Tuple[str, str]] = set()
        for m in _HIDDEN_INPUT_NAME_FIRST_RE.finditer(body):
            tag = m.group(0)
            if "hidden" not in tag.lower() and not _DYNAMIC_KEY_RE.search(m.group(1)):
                continue
            name, val = m.group(1), m.group(2)
            if _is_candidate_value(name, val) and (name, val) not in seen_html:
                seen_html.add((name, val))
                sources.append({
                    "key": name,
                    "value": val,
                    "source_location": "html_input",
                    "extractor_type": "regex",
                    "header_name": "",
                    "expression": rf'<input[^>]*?\bname=["\']{re.escape(name)}["\'][^>]*?\bvalue=["\']([^"\']+)["\']',
                    "left_boundary": f'name="{name}" value="',
                    "right_boundary": '"',
                })
        for m in _HIDDEN_INPUT_VALUE_FIRST_RE.finditer(body):
            tag = m.group(0)
            val, name = m.group(1), m.group(2)
            if "hidden" not in tag.lower() and not _DYNAMIC_KEY_RE.search(name):
                continue
            if _is_candidate_value(name, val) and (name, val) not in seen_html:
                seen_html.add((name, val))
                sources.append({
                    "key": name,
                    "value": val,
                    "source_location": "html_input",
                    "extractor_type": "regex",
                    "header_name": "",
                    "expression": rf'<input[^>]*?\bvalue=["\']([^"\']+)["\'][^>]*?\bname=["\']{re.escape(name)}["\']',
                    "left_boundary": "",
                    "right_boundary": "",
                })
        for m in _META_CSRF_RE.finditer(body):
            name, val = m.group(1), m.group(2)
            if _is_candidate_value(name, val) and (name, val) not in seen_html:
                seen_html.add((name, val))
                sources.append({
                    "key": name,
                    "value": val,
                    "source_location": "meta_csrf",
                    "extractor_type": "regex",
                    "header_name": "",
                    "expression": rf'<meta[^>]*?\bname=["\']{re.escape(name)}["\'][^>]*?\bcontent=["\']([^"\']+)["\']',
                    "left_boundary": "",
                    "right_boundary": "",
                })

    return sources


def _find_value_in_request(val: str, session: SazSession) -> List[Dict[str, str]]:
    """Return all locations in `session`'s request where `val` is sent (excluding Cookie/Referer)."""
    usages: List[Dict[str, str]] = []

    # 1. Request headers (skip Cookie and Referer — CookieManager handles cookies; Referer just echoes prior URLs)
    for hk, hv in session.request_headers.items():
        hl = hk.lower()
        if hl in ("cookie", "referer", "origin", "host", "user-agent", "accept", "accept-encoding", "accept-language"):
            continue
        if val in hv:
            usages.append({
                "session_id": session.session_id,
                "method": session.method,
                "url": session.url,
                "target_location": "request_header",
                "target_field": hk,
            })

    # 2. Query parameters
    for qk, qv in session.query_params:
        if val == qv or val in unquote(qv):
            usages.append({
                "session_id": session.session_id,
                "method": session.method,
                "url": session.url,
                "target_location": "query_param",
                "target_field": qk,
            })

    # 3. URL path segments (only for sufficiently distinct values >= 8 chars to avoid matching '/1/' etc.)
    if len(val) >= 8 and f"/{val}" in session.path:
        usages.append({
            "session_id": session.session_id,
            "method": session.method,
            "url": session.url,
            "target_location": "url_path",
            "target_field": "path",
        })

    # 4. Request body (form-urlencoded, JSON, multipart, raw)
    if session.request_body:
        ct = (session.content_type or "").lower()
        matched_specific = False
        if "urlencoded" in ct:
            for fk, fv in parse_qsl(session.request_body, keep_blank_values=True):
                if val == fv or val in unquote(fv):
                    usages.append({
                        "session_id": session.session_id,
                        "method": session.method,
                        "url": session.url,
                        "target_location": "form_field",
                        "target_field": fk,
                    })
                    matched_specific = True
        elif "json" in ct or session.request_body.lstrip().startswith(("{", "[")):
            if val in session.request_body:
                usages.append({
                    "session_id": session.session_id,
                    "method": session.method,
                    "url": session.url,
                    "target_location": "json_body",
                    "target_field": "body",
                })
                matched_specific = True

        if not matched_specific and (val in session.request_body or val in unquote(session.request_body)):
            usages.append({
                "session_id": session.session_id,
                "method": session.method,
                "url": session.url,
                "target_location": "raw_body",
                "target_field": "body",
            })

    return usages


def detect_correlations(sessions: Sequence[SazSession]) -> List[CorrelationCandidate]:
    """Scan ordered SazSessions to find dynamic values returned by a server response
    and subsequently sent in one or more later client requests."""
    if len(sessions) < 2:
        return []

    # Keep earliest authoritative source per distinct raw value
    earliest_source_by_value: Dict[str, Tuple[SazSession, Dict[str, str], int]] = {}
    for idx, sess in enumerate(sessions[:-1]):
        for src in _extract_sources_from_response(sess):
            val = src["value"]
            if val not in earliest_source_by_value:
                earliest_source_by_value[val] = (sess, src, idx)

    candidates: List[CorrelationCandidate] = []
    used_var_names: Set[str] = set()

    for val, (src_sess, src_info, src_idx) in earliest_source_by_value.items():
        # Skip if value ALREADY appeared in an earlier request before src_sess (meaning client already knew it / static config)
        already_sent_before = any(_find_value_in_request(val, earlier) for earlier in sessions[: src_idx + 1])
        if already_sent_before:
            continue

        usages: List[Dict[str, str]] = []
        for later_sess in sessions[src_idx + 1 :]:
            usages.extend(_find_value_in_request(val, later_sess))

        if not usages:
            continue

        var_name = _sanitize_var_name(src_info["key"], used_var_names)
        confidence = "high" if _DYNAMIC_KEY_RE.search(src_info["key"]) or len(val) >= 16 else "medium"
        candidates.append(
            CorrelationCandidate(
                variable_name=var_name,
                raw_value=val,
                source_session_id=src_sess.session_id,
                source_url=src_sess.url,
                source_location=src_info["source_location"],
                extractor_type=src_info["extractor_type"],
                expression=src_info["expression"],
                left_boundary=src_info["left_boundary"],
                right_boundary=src_info["right_boundary"],
                header_name=src_info["header_name"],
                target_usages=usages,
                confidence=confidence,
            )
        )

    # Sort high confidence first, then by source session order
    candidates.sort(key=lambda c: (0 if c.confidence == "high" else 1, int(c.source_session_id)))
    return candidates
