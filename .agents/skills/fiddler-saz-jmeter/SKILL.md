---
name: fiddler-saz-jmeter
description: >-
  Create new JMeter .jmx test plans or enhance existing .jmx scripts from Fiddler .saz session archives.
  Use this skill whenever the user mentions a Fiddler .saz file, converting recorded traffic into JMeter
  Transaction Controllers from Fiddler Comments, finding dynamic correlations (CSRF tokens, auth tokens, IDs),
  or updating/enhancing an existing .jmx script from a fresh Fiddler capture.
---

# Fiddler `.saz` to JMeter `.jmx` Authoring & Enhancement Skill

Use the deterministic MCP tools in `jmeter-mcp-server` (`inspect_saz_archive`, `find_saz_correlations`, `convert_saz_to_jmx`, `inspect_jmx_plan`, `enhance_jmx_with_saz`) rather than manually unzipping `.saz` files or hand-writing raw `<hashTree>` XML.

---

## Core Principles

1. **Highlight-All-and-Comment (`grouping_mode="tagged_only"`) is Default**:
   - In Fiddler, the user highlights all requests belonging to a step and presses `M` to add a Comment (stored in `<SessionFlag N="ui-comments" />`).
   - `tagged_only` maps each Comment directly to a `<TransactionController generateParentSample="true" includeTimers="false">` and drops uncommented background noise automatically.
   - Only switch to `grouping_mode="carry_forward"` if `inspect_saz_archive` shows that only the first request of each step was commented, or set `include_uncommented=True` if zero comments exist.
2. **Static Assets Policy (`exclude_static=True`)**:
   - Passive embedded subresources (`.css`, `.js`, `.png`, `.svg`, `.woff2`, etc.) are **excluded by default**.
   - Non-passive / required requests are **kept automatically**:
     - Responses setting cookies (`Set-Cookie`)
     - Top-level browser navigations (`Sec-Fetch-Dest: document`)
     - Downloadable business documents (`.pdf`, `.csv`, `.xlsx`, `.docx`, `.zip`)
     - Any comment group where a static file was the *only* request highlighted by the tester
3. **Pauses Never Inflate Transaction Elapsed Time**:
   - Every generated `<TransactionController>` sets `includeTimers=false` and `parent=true`. A standalone Flow Control Action pause (random 3,000-5,000 ms) is placed between transactions when the capture records a gap, keeping think time out of transaction response-time samples.

---

## Workflow A: Create a New `.jmx` Script from a `.saz` Archive

1. **Preview the Capture**:
   - Call `inspect_saz_archive(saz_file=...)`.
   - Check the discovered **Hosts** and **Transaction Controller Groups**. If third-party domains slipped into a highlighted block, pass `include_hosts=[...]` to restrict to application domains.
2. **Check Dynamic Correlations**:
   - Call `find_saz_correlations(saz_file=..., include_hosts=...)`.
   - Review detected tokens (`__RequestVerificationToken`, `Bearer` tokens, session/entity IDs) and verify whether any domain-specific IDs in URL paths or JSON bodies need custom extraction.
3. **Generate the `.jmx`**:
   - Call `convert_saz_to_jmx(saz_file=..., output_jmx=..., include_hosts=...)`.
   - Inspect the generated plan with `inspect_jmx_plan(jmx_file=output_jmx)` and review any custom business assertions or CSV test-data variables (`CSVDataSet`) needed.
4. **1-User Smoke Verification**:
   - Offer (or run via `execute_jmeter_test_non_gui` with `properties={"threads": "1", "loops": "1"}`) a 1-iteration validation run and check `analyze_jmeter_results` for `0%` error rate before scaling load.

---

## Workflow B: Enhance an Existing `.jmx` Script Using a `.saz` Archive

1. **Inspect Both Inputs in Parallel**:
   - Call `inspect_jmx_plan(jmx_file=...)` to see existing variables, managers (`CookieManager`, `CacheManager`), Transaction Controllers, and extractors.
   - Call `inspect_saz_archive(saz_file=...)` and `find_saz_correlations(saz_file=...)` on the reference `.saz`.
2. **Apply Deterministic Enhancements**:
   - Call `enhance_jmx_with_saz(jmx_file=..., saz_file=..., output_jmx=...)` (writes to `<stem>_enhanced.jmx` by default so the original is preserved).
   - This automatically:
     - Adds missing `HTTP Cookie Manager` and `HTTP Cache Manager` (`clearEachIteration=true`)
     - Syncs updated headers, query params, and POST/JSON bodies on matching samplers
     - Injects `JSONPostProcessor` / `BoundaryExtractor` / `RegexExtractor` on source samplers and replaces hardcoded token values with `${corr_*}`
     - Parameterizes hardcoded hostnames to `${__P(host,${host})}`
     - Adds missing HTTP status `ResponseAssertion`s and randomized 3-5 second Flow Control Action pauses between transactions with recorded gaps
     - Appends any newly recorded Fiddler-commented `TransactionController`s
3. **Review Edge Cases & Smoke Test**:
   - Consult [jmx_enhancement_guide.md](./references/jmx_enhancement_guide.md) when manual fine-tuning is needed (e.g., multi-value correlations, custom content assertions, or CSV data parameterization).
   - Validate with a 1-user non-GUI smoke run via `execute_jmeter_test_non_gui`.
