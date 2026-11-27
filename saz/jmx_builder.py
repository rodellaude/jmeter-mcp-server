"""JMeter 5.6+ .jmx generator, inspector, and SAZ-driven script enhancer."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union
from urllib.parse import parse_qsl, urlencode

from saz.correlator import detect_correlations
from saz.models import CorrelationCandidate, SazSession, TransactionGroup
from saz.parser import group_sessions_into_transactions, parse_saz

# Hop-by-hop or JMeter-managed request headers that should NOT be duplicated in HeaderManager
_SKIP_REQUEST_HEADERS = frozenset({
    "host",
    "content-length",
    "connection",
    "proxy-connection",
    "keep-alive",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "cookie",  # Managed dynamically by JMeter's HTTP Cookie Manager
    "accept-encoding",  # Managed by JMeter HTTPClient
})

# Common browser headers promoted to the Test Plan's global HeaderManager if consistent
_GLOBAL_HEADER_CANDIDATES = ("user-agent", "accept-language")


def _sub_prop(parent: ET.Element, tag: str, name: str, text: Optional[str] = None, **extra_attrs: str) -> ET.Element:
    attrs = {"name": name}
    attrs.update(extra_attrs)
    el = ET.SubElement(parent, tag, attrs)
    if text is not None:
        el.text = str(text)
    return el


def _add_with_hashtree(parent_ht: ET.Element, element: ET.Element) -> ET.Element:
    """Append `element` and its companion `<hashTree/>` to `parent_ht`, returning the child hashTree."""
    parent_ht.append(element)
    child_ht = ET.SubElement(parent_ht, "hashTree")
    return child_ht


def _apply_correlations_to_text(text: str, replacements: List[Tuple[str, str]]) -> str:
    if not text or not replacements:
        return text
    out = text
    # Replace longer values first to prevent partial token clobbering
    for raw_val, var_expr in sorted(replacements, key=lambda item: len(item[0]), reverse=True):
        if raw_val and raw_val in out:
            out = out.replace(raw_val, var_expr)
    return out


def _build_header_manager(name: str, headers: List[Tuple[str, str]]) -> ET.Element:
    hm = ET.Element(
        "HeaderManager",
        {
            "guiclass": "HeaderPanel",
            "testclass": "HeaderManager",
            "testname": name,
            "enabled": "true",
        },
    )
    coll = _sub_prop(hm, "collectionProp", "HeaderManager.headers")
    for hk, hv in headers:
        ep = _sub_prop(coll, "elementProp", "", elementType="Header")
        _sub_prop(ep, "stringProp", "Header.name", hk)
        _sub_prop(ep, "stringProp", "Header.value", hv)
    return hm


def _build_extractor_element(cand: CorrelationCandidate) -> ET.Element:
    title = f"Extract {cand.variable_name}"
    if cand.extractor_type == "json":
        el = ET.Element(
            "JSONPostProcessor",
            {
                "guiclass": "JSONPostProcessorGui",
                "testclass": "JSONPostProcessor",
                "testname": title,
                "enabled": "true",
            },
        )
        _sub_prop(el, "stringProp", "JSONPostProcessor.referenceNames", cand.variable_name)
        _sub_prop(el, "stringProp", "JSONPostProcessor.jsonPathExprs", cand.expression)
        _sub_prop(el, "stringProp", "JSONPostProcessor.match_numbers", "1")
        _sub_prop(el, "stringProp", "JSONPostProcessor.defaultValues", f"{cand.variable_name}_NOT_FOUND")
        return el

    if cand.extractor_type == "boundary" and cand.left_boundary and cand.right_boundary:
        el = ET.Element(
            "BoundaryExtractor",
            {
                "guiclass": "BoundaryExtractorGui",
                "testclass": "BoundaryExtractor",
                "testname": title,
                "enabled": "true",
            },
        )
        _sub_prop(el, "stringProp", "BoundaryExtractor.useHeaders", "false")
        _sub_prop(el, "stringProp", "BoundaryExtractor.refname", cand.variable_name)
        _sub_prop(el, "stringProp", "BoundaryExtractor.lboundary", cand.left_boundary)
        _sub_prop(el, "stringProp", "BoundaryExtractor.rboundary", cand.right_boundary)
        _sub_prop(el, "stringProp", "BoundaryExtractor.default", f"{cand.variable_name}_NOT_FOUND")
        _sub_prop(el, "stringProp", "BoundaryExtractor.default_empty_value", "false")
        _sub_prop(el, "stringProp", "BoundaryExtractor.match_number", "1")
        return el

    # Default: RegexExtractor (handles HTML hidden inputs, meta tags, and response headers)
    el = ET.Element(
        "RegexExtractor",
        {
            "guiclass": "RegexExtractorGui",
            "testclass": "RegexExtractor",
            "testname": title,
            "enabled": "true",
        },
    )
    use_headers = "true" if cand.source_location == "response_header" else "false"
    _sub_prop(el, "stringProp", "RegexExtractor.useHeaders", use_headers)
    _sub_prop(el, "stringProp", "RegexExtractor.refname", cand.variable_name)
    _sub_prop(el, "stringProp", "RegexExtractor.regex", cand.expression)
    _sub_prop(el, "stringProp", "RegexExtractor.template", "$1$")
    _sub_prop(el, "stringProp", "RegexExtractor.default", f"{cand.variable_name}_NOT_FOUND")
    _sub_prop(el, "boolProp", "RegexExtractor.default_empty_value", "false")
    _sub_prop(el, "stringProp", "RegexExtractor.match_number", "1")
    return el


def _build_status_assertion(expected_code: int) -> ET.Element:
    code_str = str(expected_code if expected_code > 0 else 200)
    ra = ET.Element(
        "ResponseAssertion",
        {
            "guiclass": "AssertionGui",
            "testclass": "ResponseAssertion",
            "testname": f"Assert HTTP {code_str}",
            "enabled": "true",
        },
    )
    # Note: 'Asserion.test_strings' is JMeter's actual XStream field name
    coll = _sub_prop(ra, "collectionProp", "Asserion.test_strings")
    _sub_prop(coll, "stringProp", str(hash(code_str) & 0xFFFFF), code_str)
    _sub_prop(ra, "stringProp", "Assertion.custom_message", "")
    _sub_prop(ra, "stringProp", "Assertion.test_field", "Assertion.response_code")
    _sub_prop(ra, "boolProp", "Assertion.assume_success", "false")
    _sub_prop(ra, "intProp", "Assertion.test_type", "8")  # 8 = Equals
    return ra


def _build_flow_control_pause() -> ET.Element:
    action = ET.Element(
        "TestAction",
        {
            "guiclass": "TestActionGui",
            "testclass": "TestAction",
            "testname": "Think Time (random 3000-5000ms)",
            "enabled": "true",
        },
    )
    _sub_prop(action, "intProp", "ActionProcessor.action", "1")
    _sub_prop(action, "intProp", "ActionProcessor.target", "0")
    _sub_prop(action, "stringProp", "ActionProcessor.duration", "${__Random(3000,5000)}")
    return action


def _add_flow_control_pause_before(parent_ht: ET.Element, transaction: ET.Element) -> bool:
    children = list(parent_ht)
    tx_index = children.index(transaction)
    if tx_index >= 2:
        previous = children[tx_index - 2]
        if (
            previous.tag == "TestAction"
            and previous.attrib.get("testname") == "Think Time (random 3000-5000ms)"
        ):
            return False

    parent_ht.insert(tx_index, _build_flow_control_pause())
    parent_ht.insert(tx_index + 1, ET.Element("hashTree"))
    return True


def _remove_generated_think_timers(sampler_ht: ET.Element) -> None:
    for child, _ in list(_iter_hashtree_pairs(sampler_ht)):
        if child.tag != "ConstantTimer" or not child.attrib.get("testname", "").startswith("Think Time ("):
            continue
        child_index = list(sampler_ht).index(child)
        sampler_ht.remove(child)
        if child_index < len(sampler_ht) and sampler_ht[child_index].tag == "hashTree":
            sampler_ht.remove(sampler_ht[child_index])


def _build_http_sampler(
    session: SazSession,
    primary_host: str,
    primary_scheme: str,
    global_header_keys: Set[str],
    replacements: List[Tuple[str, str]],
) -> Tuple[ET.Element, Optional[ET.Element]]:
    """Build an HTTPSamplerProxy and an optional per-sampler HeaderManager."""
    clean_label_path = _apply_correlations_to_text(session.path or "/", replacements)
    short_path = clean_label_path if len(clean_label_path) <= 48 else f"...{clean_label_path[-45:]}"
    sampler_name = f"{session.session_id}_{session.method}_{short_path}"

    is_form_body = (
        session.method in ("POST", "PUT", "PATCH")
        and bool(session.request_body)
        and "application/x-www-form-urlencoded" in (session.content_type or "").lower()
    )
    is_raw_body = bool(session.request_body) and not is_form_body

    path_str = clean_label_path

    # JMeter quirk: when postBodyRaw=true OR when POST has both query params and form body,
    # query parameters must be preserved on HTTPSampler.path so JMeter doesn't drop/mix them.
    inline_query_on_path = is_raw_body or (is_form_body and bool(session.query_params))
    if inline_query_on_path and session.query_params:
        q_parts: List[str] = []
        for qk, qv in session.query_params:
            qk_c = _apply_correlations_to_text(qk, replacements)
            qv_c = _apply_correlations_to_text(qv, replacements)
            # Keep ${var} unescaped while URL-encoding literal characters if needed
            if "${" in qv_c:
                q_parts.append(f"{qk_c}={qv_c}")
            else:
                q_parts.append(urlencode([(qk_c, qv_c)]))
        path_str = f"{path_str}?{'&'.join(q_parts)}"

    sampler = ET.Element(
        "HTTPSamplerProxy",
        {
            "guiclass": "HttpTestSampleGui",
            "testclass": "HTTPSamplerProxy",
            "testname": sampler_name,
            "enabled": "true",
        },
    )

    # Only set domain/protocol on the sampler if it differs from HTTP Request Defaults
    domain_val = "" if session.host == primary_host else session.host
    proto_val = "" if session.scheme == primary_scheme else session.scheme
    port_val = str(session.port) if session.port and session.port not in (80, 443) else ""

    _sub_prop(sampler, "stringProp", "HTTPSampler.domain", domain_val)
    _sub_prop(sampler, "stringProp", "HTTPSampler.port", port_val)
    _sub_prop(sampler, "stringProp", "HTTPSampler.protocol", proto_val)
    _sub_prop(sampler, "stringProp", "HTTPSampler.path", path_str)
    # Disable auto-redirects when a redirect response itself is an auth/token correlation source, else follow
    follow_redirects = "false" if session.status_code in (301, 302, 303, 307, 308) else "true"
    _sub_prop(sampler, "boolProp", "HTTPSampler.follow_redirects", follow_redirects)
    _sub_prop(sampler, "stringProp", "HTTPSampler.method", session.method)
    _sub_prop(sampler, "boolProp", "HTTPSampler.use_keepalive", "true")
    _sub_prop(sampler, "boolProp", "HTTPSampler.postBodyRaw", "true" if is_raw_body else "false")

    args_ep = _sub_prop(
        sampler,
        "elementProp",
        "HTTPsampler.Arguments",
        elementType="Arguments",
        guiclass="HTTPArgumentsPanel",
        testclass="Arguments",
        testname="User Defined Variables",
    )
    args_coll = _sub_prop(args_ep, "collectionProp", "Arguments.arguments")

    if is_raw_body:
        body_c = _apply_correlations_to_text(session.request_body, replacements)
        arg = _sub_prop(args_coll, "elementProp", "", elementType="HTTPArgument")
        _sub_prop(arg, "boolProp", "HTTPArgument.always_encode", "false")
        _sub_prop(arg, "stringProp", "Argument.value", body_c)
        _sub_prop(arg, "stringProp", "Argument.metadata", "=")
    else:
        param_pairs = (
            parse_qsl(session.request_body, keep_blank_values=True)
            if is_form_body
            else (session.query_params if not inline_query_on_path else [])
        )
        for pk, pv in param_pairs:
            pk_c = _apply_correlations_to_text(pk, replacements)
            pv_c = _apply_correlations_to_text(pv, replacements)
            arg = _sub_prop(args_coll, "elementProp", pk_c, elementType="HTTPArgument")
            _sub_prop(arg, "boolProp", "HTTPArgument.always_encode", "true")
            _sub_prop(arg, "stringProp", "Argument.value", pv_c)
            _sub_prop(arg, "stringProp", "Argument.metadata", "=")
            _sub_prop(arg, "boolProp", "HTTPArgument.use_equals", "true")
            _sub_prop(arg, "stringProp", "Argument.name", pk_c)

    # Per-sampler headers
    sampler_headers: List[Tuple[str, str]] = []
    for hk, hv in session.request_headers.items():
        hl = hk.lower()
        if hl in _SKIP_REQUEST_HEADERS or hl in global_header_keys:
            continue
        hv_c = _apply_correlations_to_text(hv, replacements)
        if primary_host and primary_host in hv_c:
            hv_c = hv_c.replace(primary_host, "${__P(host,${host})}")
        sampler_headers.append((hk, hv_c))

    hm_el = _build_header_manager("HTTP Header Manager", sampler_headers) if sampler_headers else None
    return sampler, hm_el


def _indent_xml(elem: ET.Element, level: int = 0) -> None:
    i = "\n" + level * "  "
    if len(elem):
        if not elem.text or not elem.text.strip():
            elem.text = i + "  "
        if not elem.tail or not elem.tail.strip():
            elem.tail = i
        for child in elem:
            _indent_xml(child, level + 1)
        if not elem[-1].tail or not elem[-1].tail.strip():
            elem[-1].tail = i
    else:
        if level and (not elem.tail or not elem.tail.strip()):
            elem.tail = i


def _write_jmx_tree(root: ET.Element, output_path: Union[str, Path]) -> Path:
    out = Path(output_path).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    _indent_xml(root)
    xml_bytes = ET.tostring(root, encoding="utf-8", xml_declaration=True)
    out.write_bytes(xml_bytes)
    return out


def build_jmx_from_saz(
    saz_path: Union[str, Path],
    output_jmx: Union[str, Path],
    test_plan_name: Optional[str] = None,
    include_hosts: Optional[Sequence[str]] = None,
    exclude_hosts: Optional[Sequence[str]] = None,
    exclude_static: bool = True,
    grouping_mode: str = "tagged_only",
    include_uncommented: bool = False,
    auto_correlate: bool = True,
    include_think_times: bool = True,
    include_assertions: bool = True,
    clear_cache_each_iteration: bool = True,
    clear_cookies_each_iteration: bool = True,
) -> Dict[str, Any]:
    """Convert a Fiddler .saz archive into a JMeter 5.6 .jmx test plan grouped by Comments into Transaction Controllers."""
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
    grouped_sessions = [s for g in groups for s in g.sessions]
    if not grouped_sessions:
        raise ValueError(
            "No matching HTTP sessions remained after filtering. "
            "If your .saz has uncommented sessions you want included, set include_uncommented=True or grouping_mode='carry_forward'."
        )

    correlations = detect_correlations(grouped_sessions) if auto_correlate else []
    extractors_by_source: Dict[str, List[CorrelationCandidate]] = {}
    replacements_by_target: Dict[str, List[Tuple[str, str]]] = {}
    for cand in correlations:
        extractors_by_source.setdefault(cand.source_session_id, []).append(cand)
        for usage in cand.target_usages:
            tsid = usage["session_id"]
            pair = (cand.raw_value, f"${{{cand.variable_name}}}")
            if pair not in replacements_by_target.setdefault(tsid, []):
                replacements_by_target[tsid].append(pair)

    # Determine primary host & scheme from frequency
    host_counts = Counter(s.host for s in grouped_sessions if s.host)
    primary_host = host_counts.most_common(1)[0][0] if host_counts else "localhost"
    primary_scheme = next((s.scheme for s in grouped_sessions if s.host == primary_host), "https")

    # Promote consistent browser headers to Test Plan HeaderManager
    global_headers: List[Tuple[str, str]] = []
    global_header_keys: Set[str] = set()
    for cand_hdr in _GLOBAL_HEADER_CANDIDATES:
        vals = [
            v for s in grouped_sessions for k, v in s.request_headers.items() if k.lower() == cand_hdr and v
        ]
        if vals:
            most_common_val = Counter(vals).most_common(1)[0][0]
            canonical_name = "User-Agent" if cand_hdr == "user-agent" else "Accept-Language"
            global_headers.append((canonical_name, most_common_val))
            global_header_keys.add(cand_hdr)

    plan_title = test_plan_name or f"{Path(saz_path).stem} Test Plan"
    root = ET.Element("jmeterTestPlan", {"version": "1.2", "properties": "5.0", "jmeter": "5.6.3"})
    root_ht = ET.SubElement(root, "hashTree")

    # TestPlan
    tp = ET.Element(
        "TestPlan",
        {"guiclass": "TestPlanGui", "testclass": "TestPlan", "testname": plan_title, "enabled": "true"},
    )
    _sub_prop(tp, "boolProp", "TestPlan.tearDown_on_shutdown", "true")
    udv = _sub_prop(
        tp,
        "elementProp",
        "TestPlan.user_defined_variables",
        elementType="Arguments",
        guiclass="ArgumentsPanel",
        testclass="Arguments",
        testname="User Defined Variables",
    )
    udv_coll = _sub_prop(udv, "collectionProp", "Arguments.arguments")
    for var_k, var_v in (
        ("host", primary_host),
        ("protocol", primary_scheme),
        ("threads", "1"),
        ("rampup", "1"),
        ("loops", "1"),
    ):
        ep = _sub_prop(udv_coll, "elementProp", var_k, elementType="Argument")
        _sub_prop(ep, "stringProp", "Argument.name", var_k)
        _sub_prop(ep, "stringProp", "Argument.value", var_v)
        _sub_prop(ep, "stringProp", "Argument.metadata", "=")

    tp_ht = _add_with_hashtree(root_ht, tp)

    # HTTP Request Defaults
    defaults = ET.Element(
        "ConfigTestElement",
        {
            "guiclass": "HttpDefaultsGui",
            "testclass": "ConfigTestElement",
            "testname": "HTTP Request Defaults",
            "enabled": "true",
        },
    )
    def_args = _sub_prop(
        defaults,
        "elementProp",
        "HTTPsampler.Arguments",
        elementType="Arguments",
        guiclass="HTTPArgumentsPanel",
        testclass="Arguments",
        testname="User Defined Variables",
    )
    _sub_prop(def_args, "collectionProp", "Arguments.arguments")
    _sub_prop(defaults, "stringProp", "HTTPSampler.domain", "${__P(host,${host})}")
    _sub_prop(defaults, "stringProp", "HTTPSampler.protocol", "${__P(protocol,${protocol})}")
    _add_with_hashtree(tp_ht, defaults)

    # HTTP Cookie Manager
    cookie_mgr = ET.Element(
        "CookieManager",
        {"guiclass": "CookiePanel", "testclass": "CookieManager", "testname": "HTTP Cookie Manager", "enabled": "true"},
    )
    _sub_prop(cookie_mgr, "collectionProp", "CookieManager.cookies")
    _sub_prop(cookie_mgr, "boolProp", "CookieManager.clearEachIteration", str(clear_cookies_each_iteration).lower())
    _sub_prop(cookie_mgr, "boolProp", "CookieManager.controlledByThreadGroup", "false")
    _add_with_hashtree(tp_ht, cookie_mgr)

    # HTTP Cache Manager
    cache_mgr = ET.Element(
        "CacheManager",
        {"guiclass": "CacheManagerGui", "testclass": "CacheManager", "testname": "HTTP Cache Manager", "enabled": "true"},
    )
    _sub_prop(cache_mgr, "boolProp", "CacheManager.clearEachIteration", str(clear_cache_each_iteration).lower())
    _sub_prop(cache_mgr, "boolProp", "CacheManager.useExpires", "true")
    _sub_prop(cache_mgr, "boolProp", "CacheManager.controlledByThread", "false")
    _add_with_hashtree(tp_ht, cache_mgr)

    # Global HTTP Header Manager
    if global_headers:
        _add_with_hashtree(tp_ht, _build_header_manager("Global HTTP Header Manager", global_headers))

    # Thread Group
    tg = ET.Element(
        "ThreadGroup",
        {"guiclass": "ThreadGroupGui", "testclass": "ThreadGroup", "testname": "Thread Group", "enabled": "true"},
    )
    _sub_prop(tg, "stringProp", "ThreadGroup.num_threads", "${__P(threads,${threads})}")
    _sub_prop(tg, "stringProp", "ThreadGroup.ramp_time", "${__P(rampup,${rampup})}")
    _sub_prop(tg, "boolProp", "ThreadGroup.same_user_on_next_iteration", "true")
    _sub_prop(tg, "stringProp", "ThreadGroup.on_sample_error", "continue")
    lc = _sub_prop(
        tg,
        "elementProp",
        "ThreadGroup.main_controller",
        elementType="LoopController",
        guiclass="LoopControlPanel",
        testclass="LoopController",
        testname="Loop Controller",
    )
    _sub_prop(lc, "stringProp", "LoopController.loops", "${__P(loops,${loops})}")
    _sub_prop(lc, "boolProp", "LoopController.continue_forever", "false")
    tg_ht = _add_with_hashtree(tp_ht, tg)

    # Transaction Controllers per Fiddler Comment Group
    think_actions_added = 0
    assertions_added = 0
    for grp in groups:
        if include_think_times and grp.think_time_before_ms > 0:
            _add_with_hashtree(tg_ht, _build_flow_control_pause())
            think_actions_added += 1

        tc = ET.Element(
            "TransactionController",
            {
                "guiclass": "TransactionControllerGui",
                "testclass": "TransactionController",
                "testname": grp.name,
                "enabled": "true",
            },
        )
        _sub_prop(tc, "boolProp", "TransactionController.includeTimers", "false")
        _sub_prop(tc, "boolProp", "TransactionController.parent", "true")
        tc_ht = _add_with_hashtree(tg_ht, tc)

        for s_idx, sess in enumerate(grp.sessions):
            sampler_el, hm_el = _build_http_sampler(
                sess,
                primary_host=primary_host,
                primary_scheme=primary_scheme,
                global_header_keys=global_header_keys,
                replacements=replacements_by_target.get(sess.session_id, []),
            )
            sampler_ht = _add_with_hashtree(tc_ht, sampler_el)

            if hm_el is not None:
                _add_with_hashtree(sampler_ht, hm_el)

            for cand in extractors_by_source.get(sess.session_id, []):
                _add_with_hashtree(sampler_ht, _build_extractor_element(cand))

            if include_assertions and 200 <= sess.status_code < 400:
                _add_with_hashtree(sampler_ht, _build_status_assertion(sess.status_code))
                assertions_added += 1

    saved_path = _write_jmx_tree(root, output_jmx)
    return {
        "output_jmx": str(saved_path),
        "primary_host": primary_host,
        "primary_protocol": primary_scheme,
        "transactions_created": [
            {"name": g.name, "samplers": len(g.sessions), "think_time_before_ms": g.think_time_before_ms}
            for g in groups
        ],
        "total_samplers": len(grouped_sessions),
        "correlations_applied": [
            {
                "variable": c.variable_name,
                "extractor_type": c.extractor_type,
                "source_session": c.source_session_id,
                "expression": c.expression,
                "target_count": len(c.target_usages),
            }
            for c in correlations
        ],
        "think_actions_added": think_actions_added,
        "think_timers_added": think_actions_added,
        "assertions_added": assertions_added,
        "static_assets_skipped": stats["static_assets_skipped"],
        "static_assets_kept": stats["static_assets_kept"],
        "uncommented_skipped": uncommented_skipped,
    }


def _find_prop_text(elem: ET.Element, prop_name: str, default: str = "") -> str:
    for child in elem:
        if child.attrib.get("name") == prop_name:
            return child.text or ""
    return default


def _iter_hashtree_pairs(ht: ET.Element) -> List[Tuple[ET.Element, Optional[ET.Element]]]:
    """Yield (node, companion_hashTree) pairs inside a JMeter `<hashTree>`."""
    children = list(ht)
    pairs: List[Tuple[ET.Element, Optional[ET.Element]]] = []
    i = 0
    while i < len(children):
        node = children[i]
        companion = children[i + 1] if (i + 1 < len(children) and children[i + 1].tag == "hashTree") else None
        pairs.append((node, companion))
        i += 2 if companion is not None else 1
    return pairs


def inspect_jmx_plan(jmx_path: Union[str, Path]) -> Dict[str, Any]:
    """Inspect an existing JMeter .jmx file and return its structural summary."""
    path = Path(jmx_path)
    if not path.exists():
        raise FileNotFoundError(f"JMX file not found: {jmx_path}")

    tree = ET.parse(path)
    root = tree.getroot()
    if root.tag != "jmeterTestPlan":
        raise ValueError(f"Not a valid JMeter .jmx root element: {root.tag}")

    variables: Dict[str, str] = {}
    has_cookie_mgr = root.find(".//CookieManager") is not None
    has_cache_mgr = root.find(".//CacheManager") is not None
    has_http_defaults = root.find(".//ConfigTestElement[@guiclass='HttpDefaultsGui']") is not None

    tp = root.find(".//TestPlan")
    if tp is not None:
        for arg in tp.findall(".//elementProp[@elementType='Argument']"):
            k = _find_prop_text(arg, "Argument.name")
            v = _find_prop_text(arg, "Argument.value")
            if k:
                variables[k] = v

    thread_groups: List[Dict[str, Any]] = []
    transactions: List[Dict[str, Any]] = []
    loose_samplers: List[Dict[str, Any]] = []

    def _summarize_sampler(s_el: ET.Element, s_ht: Optional[ET.Element]) -> Dict[str, Any]:
        extractors: List[str] = []
        assertions: List[str] = []
        headers_count = 0
        if s_ht is not None:
            for child, _ in _iter_hashtree_pairs(s_ht):
                if child.tag in ("JSONPostProcessor", "RegexExtractor", "BoundaryExtractor", "XPath2Extractor", "HtmlExtractor"):
                    extractors.append(f"{child.tag}:{child.attrib.get('testname', '')}")
                elif child.tag == "ResponseAssertion":
                    assertions.append(child.attrib.get("testname", "ResponseAssertion"))
                elif child.tag == "HeaderManager":
                    headers_count += len(child.findall(".//elementProp[@elementType='Header']"))
        return {
            "name": s_el.attrib.get("testname", ""),
            "method": _find_prop_text(s_el, "HTTPSampler.method", "GET"),
            "domain": _find_prop_text(s_el, "HTTPSampler.domain"),
            "path": _find_prop_text(s_el, "HTTPSampler.path", "/"),
            "headers_count": headers_count,
            "extractors": extractors,
            "assertions": assertions,
        }

    def _walk_container(ht: Optional[ET.Element], current_tx: Optional[Dict[str, Any]] = None) -> None:
        if ht is None:
            return
        for node, child_ht in _iter_hashtree_pairs(ht):
            if node.tag == "TransactionController":
                tx_info: Dict[str, Any] = {
                    "name": node.attrib.get("testname", ""),
                    "parent_sample": _find_prop_text(node, "TransactionController.parent", "false") == "true",
                    "include_timers": _find_prop_text(node, "TransactionController.includeTimers", "false") == "true",
                    "samplers": [],
                }
                transactions.append(tx_info)
                _walk_container(child_ht, tx_info)
            elif node.tag == "HTTPSamplerProxy":
                s_info = _summarize_sampler(node, child_ht)
                if current_tx is not None:
                    current_tx["samplers"].append(s_info)
                else:
                    loose_samplers.append(s_info)
            else:
                _walk_container(child_ht, current_tx)

    for tg in root.findall(".//ThreadGroup"):
        thread_groups.append({
            "name": tg.attrib.get("testname", ""),
            "num_threads": _find_prop_text(tg, "ThreadGroup.num_threads"),
            "ramp_time": _find_prop_text(tg, "ThreadGroup.ramp_time"),
            "duration": _find_prop_text(tg, "ThreadGroup.duration"),
        })

    root_ht = root.find("hashTree")
    if root_ht is not None:
        for node, child_ht in _iter_hashtree_pairs(root_ht):
            if node.tag == "TestPlan" and child_ht is not None:
                for sub_node, sub_ht in _iter_hashtree_pairs(child_ht):
                    if sub_node.tag in ("ThreadGroup", "SetupThreadGroup", "PostThreadGroup"):
                        _walk_container(sub_ht, None)

    total_samplers = sum(len(t["samplers"]) for t in transactions) + len(loose_samplers)
    return {
        "jmx_path": str(path.resolve()),
        "test_plan_name": tp.attrib.get("testname", "") if tp is not None else "",
        "variables": variables,
        "has_http_defaults": has_http_defaults,
        "has_cookie_manager": has_cookie_mgr,
        "has_cache_manager": has_cache_mgr,
        "thread_groups": thread_groups,
        "transactions": transactions,
        "loose_samplers": loose_samplers,
        "total_samplers": total_samplers,
    }


def _normalize_path_for_match(raw_path: str) -> str:
    """Strip query string and JMeter variable expressions to compare endpoint paths reliably."""
    base = (raw_path or "/").split("?", 1)[0]
    base = re.sub(r"\$\{[^}]+\}", "*", base)
    return base.rstrip("/") or "/"


def _set_or_create_prop(elem: ET.Element, tag: str, prop_name: str, value: str) -> None:
    for child in elem:
        if child.attrib.get("name") == prop_name:
            child.text = value
            return
    _sub_prop(elem, tag, prop_name, value)


def _replace_raw_in_sampler_tree(
    sampler_el: ET.Element,
    sampler_ht: Optional[ET.Element],
    raw_val: str,
    var_expr: str,
) -> int:
    """Replace literal `raw_val` with `${var}` inside a sampler's path, arguments, and HeaderManager."""
    count = 0
    for prop in sampler_el.iter("stringProp"):
        if prop.attrib.get("name") in ("HTTPSampler.path", "Argument.value") and prop.text and raw_val in prop.text:
            prop.text = prop.text.replace(raw_val, var_expr)
            count += 1
    if sampler_ht is not None:
        for child, _ in _iter_hashtree_pairs(sampler_ht):
            if child.tag == "HeaderManager":
                for prop in child.iter("stringProp"):
                    if prop.attrib.get("name") == "Header.value" and prop.text and raw_val in prop.text:
                        prop.text = prop.text.replace(raw_val, var_expr)
                        count += 1
    return count


def enhance_jmx_from_saz(
    jmx_path: Union[str, Path],
    saz_path: Union[str, Path],
    output_jmx: Optional[Union[str, Path]] = None,
    include_hosts: Optional[Sequence[str]] = None,
    exclude_static: bool = True,
    grouping_mode: str = "tagged_only",
    inject_correlations: bool = True,
    sync_headers_and_payloads: bool = True,
    add_missing_transactions: bool = True,
    ensure_cookie_and_cache_managers: bool = True,
    add_think_times: bool = True,
    add_status_assertions: bool = True,
    parameterize_host: bool = True,
) -> Dict[str, Any]:
    """Enhance an existing JMeter .jmx test plan using a Fiddler .saz session capture."""
    in_path = Path(jmx_path)
    if not in_path.exists():
        raise FileNotFoundError(f"JMX file not found: {jmx_path}")

    sessions, _ = parse_saz(saz_path, include_hosts=include_hosts, exclude_static=exclude_static)
    groups, _ = group_sessions_into_transactions(sessions, grouping_mode=grouping_mode, include_uncommented=False)
    grouped_sessions = [s for g in groups for s in g.sessions]
    if not grouped_sessions:
        raise ValueError("No usable HTTP sessions found in .saz archive to enhance from.")

    correlations = detect_correlations(grouped_sessions) if inject_correlations else []
    extractors_by_source: Dict[str, List[CorrelationCandidate]] = {}
    replacements_by_target: Dict[str, List[Tuple[str, str]]] = {}
    for cand in correlations:
        extractors_by_source.setdefault(cand.source_session_id, []).append(cand)
        for u in cand.target_usages:
            pair = (cand.raw_value, f"${{{cand.variable_name}}}")
            if pair not in replacements_by_target.setdefault(u["session_id"], []):
                replacements_by_target[u["session_id"]].append(pair)

    host_counts = Counter(s.host for s in grouped_sessions if s.host)
    primary_host = host_counts.most_common(1)[0][0] if host_counts else ""
    primary_scheme = next((s.scheme for s in grouped_sessions if s.host == primary_host), "https")

    tree = ET.parse(in_path)
    root = tree.getroot()
    root_ht = root.find("hashTree")
    if root_ht is None:
        raise ValueError("Malformed .jmx: missing root <hashTree>.")

    tp_el = None
    tp_ht = None
    for node, child_ht in _iter_hashtree_pairs(root_ht):
        if node.tag == "TestPlan":
            tp_el, tp_ht = node, child_ht
            break
    if tp_el is None or tp_ht is None:
        raise ValueError("Malformed .jmx: missing <TestPlan> block.")

    changes = {
        "managers_added": [],
        "host_parameterized_count": 0,
        "samplers_synced": 0,
        "extractors_injected": [],
        "correlations_parameterized": 0,
        "assertions_added": 0,
        "think_actions_added": 0,
        "think_timers_added": 0,
        "transactions_appended": [],
    }

    # 1. Ensure TestPlan 'host' UDV & CookieManager / CacheManager
    if parameterize_host and primary_host:
        udv_coll = tp_el.find(".//collectionProp[@name='Arguments.arguments']")
        if udv_coll is not None:
            existing_vars = {_find_prop_text(ep, "Argument.name"): ep for ep in udv_coll.findall("elementProp")}
            if "host" not in existing_vars:
                ep = _sub_prop(udv_coll, "elementProp", "host", elementType="Argument")
                _sub_prop(ep, "stringProp", "Argument.name", "host")
                _sub_prop(ep, "stringProp", "Argument.value", primary_host)
                _sub_prop(ep, "stringProp", "Argument.metadata", "=")

    if ensure_cookie_and_cache_managers:
        if root.find(".//CookieManager") is None:
            cm = ET.Element(
                "CookieManager",
                {"guiclass": "CookiePanel", "testclass": "CookieManager", "testname": "HTTP Cookie Manager", "enabled": "true"},
            )
            _sub_prop(cm, "collectionProp", "CookieManager.cookies")
            _sub_prop(cm, "boolProp", "CookieManager.clearEachIteration", "true")
            _sub_prop(cm, "boolProp", "CookieManager.controlledByThreadGroup", "false")
            tp_ht.insert(0, ET.Element("hashTree"))
            tp_ht.insert(0, cm)
            changes["managers_added"].append("HTTP Cookie Manager")

        if root.find(".//CacheManager") is None:
            cam = ET.Element(
                "CacheManager",
                {"guiclass": "CacheManagerGui", "testclass": "CacheManager", "testname": "HTTP Cache Manager", "enabled": "true"},
            )
            _sub_prop(cam, "boolProp", "CacheManager.clearEachIteration", "true")
            _sub_prop(cam, "boolProp", "CacheManager.useExpires", "true")
            _sub_prop(cam, "boolProp", "CacheManager.controlledByThread", "false")
            tp_ht.insert(0, ET.Element("hashTree"))
            tp_ht.insert(0, cam)
            changes["managers_added"].append("HTTP Cache Manager")

    # Locate primary ThreadGroup hashTree and collect all existing samplers & TransactionControllers
    primary_tg_ht: Optional[ET.Element] = None
    existing_tx_by_name: Dict[str, Tuple[ET.Element, ET.Element]] = {}
    existing_tx_parent_by_name: Dict[str, ET.Element] = {}
    all_jmx_samplers: List[Tuple[Optional[str], ET.Element, ET.Element]] = []

    def _collect(ht: Optional[ET.Element], tx_name: Optional[str] = None) -> None:
        if ht is None:
            return
        for idx_pair, (node, child_ht) in enumerate(_iter_hashtree_pairs(ht)):
            if node.tag == "TransactionController" and child_ht is not None:
                tname = node.attrib.get("testname", "")
                existing_tx_by_name[tname] = (node, child_ht)
                existing_tx_parent_by_name[tname] = ht
                _collect(child_ht, tname)
            elif node.tag == "HTTPSamplerProxy":
                if child_ht is None:
                    # Ensure companion hashTree exists
                    pos = list(ht).index(node)
                    child_ht = ET.Element("hashTree")
                    ht.insert(pos + 1, child_ht)
                all_jmx_samplers.append((tx_name, node, child_ht))
            else:
                _collect(child_ht, tx_name)

    for node, child_ht in _iter_hashtree_pairs(tp_ht):
        if node.tag == "ThreadGroup" and child_ht is not None:
            if primary_tg_ht is None:
                primary_tg_ht = child_ht
            _collect(child_ht, None)

    # 2. Match existing samplers to SAZ sessions (by Transaction name + HTTP method + normalized path, else method + path)
    matched_sampler_by_session: Dict[str, Tuple[ET.Element, ET.Element]] = {}
    used_samplers: Set[int] = set()

    for grp in groups:
        for sess in grp.sessions:
            sess_norm_path = _normalize_path_for_match(sess.path)
            chosen: Optional[Tuple[int, ET.Element, ET.Element]] = None
            # Prefer matching TransactionController name first
            for s_idx, (tx_name, s_el, s_ht) in enumerate(all_jmx_samplers):
                if s_idx in used_samplers:
                    continue
                m = _find_prop_text(s_el, "HTTPSampler.method", "GET").upper()
                p = _normalize_path_for_match(_find_prop_text(s_el, "HTTPSampler.path", "/"))
                if tx_name == grp.name and m == sess.method and p == sess_norm_path:
                    chosen = (s_idx, s_el, s_ht)
                    break
            if chosen is None:
                for s_idx, (_, s_el, s_ht) in enumerate(all_jmx_samplers):
                    if s_idx in used_samplers:
                        continue
                    m = _find_prop_text(s_el, "HTTPSampler.method", "GET").upper()
                    p = _normalize_path_for_match(_find_prop_text(s_el, "HTTPSampler.path", "/"))
                    if m == sess.method and p == sess_norm_path:
                        chosen = (s_idx, s_el, s_ht)
                        break
            if chosen is not None:
                used_samplers.add(chosen[0])
                matched_sampler_by_session[sess.session_id] = (chosen[1], chosen[2])

    # 3. Sync headers/payloads, parameterize host, add assertions, and inject extractors on matched samplers
    for grp in groups:
        if add_think_times and grp.think_time_before_ms > 0:
            first_match = matched_sampler_by_session.get(grp.sessions[0].session_id) if grp.sessions else None
            if first_match is not None:
                _remove_generated_think_timers(first_match[1])
            tx_entry = existing_tx_by_name.get(grp.name)
            tx_parent = existing_tx_parent_by_name.get(grp.name)
            if tx_entry is not None and tx_parent is not None:
                if _add_flow_control_pause_before(tx_parent, tx_entry[0]):
                    changes["think_actions_added"] += 1
                    changes["think_timers_added"] += 1

        for sess in grp.sessions:
            match = matched_sampler_by_session.get(sess.session_id)
            if match is None:
                continue
            s_el, s_ht = match
            repls = replacements_by_target.get(sess.session_id, [])

            if sync_headers_and_payloads:
                fresh_sampler, fresh_hm = _build_http_sampler(
                    sess,
                    primary_host="" if not parameterize_host else primary_host,
                    primary_scheme="" if not parameterize_host else primary_scheme,
                    global_header_keys=set(),
                    replacements=repls,
                )
                if parameterize_host and sess.host == primary_host:
                    _set_or_create_prop(s_el, "stringProp", "HTTPSampler.domain", "${__P(host,${host})}")
                    changes["host_parameterized_count"] += 1
                # Sync path, postBodyRaw, and Arguments from fresh_sampler
                _set_or_create_prop(s_el, "stringProp", "HTTPSampler.path", _find_prop_text(fresh_sampler, "HTTPSampler.path"))
                _set_or_create_prop(s_el, "boolProp", "HTTPSampler.postBodyRaw", _find_prop_text(fresh_sampler, "HTTPSampler.postBodyRaw", "false"))
                old_args = s_el.find("elementProp[@name='HTTPsampler.Arguments']")
                new_args = fresh_sampler.find("elementProp[@name='HTTPsampler.Arguments']")
                if new_args is not None:
                    if old_args is not None:
                        s_el.remove(old_args)
                    s_el.append(new_args)

                # Upsert HeaderManager
                if fresh_hm is not None:
                    existing_hm = next((c for c, _ in _iter_hashtree_pairs(s_ht) if c.tag == "HeaderManager"), None)
                    if existing_hm is not None:
                        hm_idx = list(s_ht).index(existing_hm)
                        # Remove existing HeaderManager and its companion hashTree
                        if hm_idx + 1 < len(s_ht) and s_ht[hm_idx + 1].tag == "hashTree":
                            del s_ht[hm_idx + 1]
                        del s_ht[hm_idx]
                    _add_with_hashtree(s_ht, fresh_hm)
                changes["samplers_synced"] += 1

            # Inject correlation extractors onto source sampler (avoiding duplicates)
            existing_refnames = {
                _find_prop_text(c, "JSONPostProcessor.referenceNames")
                or _find_prop_text(c, "RegexExtractor.refname")
                or _find_prop_text(c, "BoundaryExtractor.refname")
                for c, _ in _iter_hashtree_pairs(s_ht)
            }
            for cand in extractors_by_source.get(sess.session_id, []):
                if cand.variable_name not in existing_refnames:
                    _add_with_hashtree(s_ht, _build_extractor_element(cand))
                    changes["extractors_injected"].append(cand.variable_name)

            # Replace any remaining literal token occurrences across matched target sampler
            for raw_val, var_expr in repls:
                changes["correlations_parameterized"] += _replace_raw_in_sampler_tree(s_el, s_ht, raw_val, var_expr)

            # Add status assertion if missing
            if add_status_assertions and 200 <= sess.status_code < 400:
                has_ra = any(c.tag == "ResponseAssertion" for c, _ in _iter_hashtree_pairs(s_ht))
                if not has_ra:
                    _add_with_hashtree(s_ht, _build_status_assertion(sess.status_code))
                    changes["assertions_added"] += 1

    # Also parameterize hardcoded primary_host on any remaining unmatched samplers
    if parameterize_host and primary_host:
        for _, s_el, _ in all_jmx_samplers:
            dom = _find_prop_text(s_el, "HTTPSampler.domain")
            if dom.lower() == primary_host.lower():
                _set_or_create_prop(s_el, "stringProp", "HTTPSampler.domain", "${__P(host,${host})}")
                changes["host_parameterized_count"] += 1

    # 4. Append newly captured Fiddler comment TransactionGroups not yet in the JMX
    if add_missing_transactions and primary_tg_ht is not None:
        for grp in groups:
            if grp.name in existing_tx_by_name:
                continue
            # Only append if none of its sessions already matched loose samplers
            if all(s.session_id in matched_sampler_by_session for s in grp.sessions):
                continue
            tc = ET.Element(
                "TransactionController",
                {
                    "guiclass": "TransactionControllerGui",
                    "testclass": "TransactionController",
                    "testname": grp.name,
                    "enabled": "true",
                },
            )
            _sub_prop(tc, "boolProp", "TransactionController.includeTimers", "false")
            _sub_prop(tc, "boolProp", "TransactionController.parent", "true")
            if add_think_times and grp.think_time_before_ms > 0:
                _add_with_hashtree(primary_tg_ht, _build_flow_control_pause())
                changes["think_actions_added"] += 1
                changes["think_timers_added"] += 1
            tc_ht = _add_with_hashtree(primary_tg_ht, tc)

            for sess in grp.sessions:
                s_el, hm_el = _build_http_sampler(
                    sess,
                    primary_host="" if not parameterize_host else primary_host,
                    primary_scheme="" if not parameterize_host else primary_scheme,
                    global_header_keys=set(),
                    replacements=replacements_by_target.get(sess.session_id, []),
                )
                if parameterize_host and sess.host == primary_host:
                    _set_or_create_prop(s_el, "stringProp", "HTTPSampler.domain", "${__P(host,${host})}")
                s_ht = _add_with_hashtree(tc_ht, s_el)
                if hm_el is not None:
                    _add_with_hashtree(s_ht, hm_el)
                for cand in extractors_by_source.get(sess.session_id, []):
                    _add_with_hashtree(s_ht, _build_extractor_element(cand))
                    if cand.variable_name not in changes["extractors_injected"]:
                        changes["extractors_injected"].append(cand.variable_name)
                if add_status_assertions and 200 <= sess.status_code < 400:
                    _add_with_hashtree(s_ht, _build_status_assertion(sess.status_code))
                    changes["assertions_added"] += 1

            changes["transactions_appended"].append(grp.name)

    dest = Path(output_jmx) if output_jmx else in_path.with_name(f"{in_path.stem}_enhanced.jmx")
    saved_path = _write_jmx_tree(root, dest)
    changes["output_jmx"] = str(saved_path)
    return changes
