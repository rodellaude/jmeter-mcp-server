# JMX Enhancement & Correlation Reference

## When Static Assets Should Be Kept vs. Removed

| Scenario | Keep in `.jmx`? | Why |
| :--- | :---: | :--- |
| Standard `.css`, `.js`, `.png`, `.woff2` subresources | **No** (`exclude_static=True`) | Browsers cache them and CDNs serve them; scripting 50 static sub-requests clutters maintenance. If embedded load is required, enable *Retrieve All Embedded Resources* + `HTTP Cache Manager` instead. |
| Static-looking URL returning `Set-Cookie` (e.g., `/auth/init.js`, `/pixel`) | **Yes** (auto-kept) | State-bearing: skipping it breaks downstream session cookies or CSRF validation. |
| Standalone file download step (e.g., `/reports/export.pdf`, `.csv`, `.xlsx`) | **Yes** (auto-kept) | Top-level user action whose server generation/transfer time is part of the business SLA. |
| Dynamic config script returning tokens/keys in JS body (e.g., `/env-config.js`) | **Yes** | Set `exclude_static=False` for that step or extract its token via `RegexExtractor`. |

---

## Choosing the Right JMeter Extractor

1. **`JSONPostProcessor`** — Best for `application/json` responses (`$.access_token`, `$.data.id`). Fastest and least brittle for structured APIs.
2. **`BoundaryExtractor`** — Best for HTML hidden inputs (`name="__RequestVerificationToken" value="` ... `"`) when left/right boundaries are fixed; faster than regex in JMeter.
3. **`RegexExtractor`** — Best when attributes can vary in order (`<input value="..." name="...">`) or when extracting from **Response Headers** (`RegexExtractor.useHeaders = true`, e.g., `Location` redirect tokens).

---

## Post-Enhancement Checklist

- **Parameterize Credentials / Search Terms**: Replace recorded usernames, passwords, or search terms with `${__P(...)}` properties or a `CSVDataSet` config element so virtual users don't collide on identical test data.
- **Verify Redirect Handling**: Samplers returning `302`/`303` where a correlation token is read from `Location` have `HTTPSampler.follow_redirects=false` so JMeter captures the redirect response directly.
- **Verify Cache & Cookie Behavior**:
  - `clearEachIteration=true` on `CookieManager` + `CacheManager` simulates **new first-time visitors** each loop.
  - `clearEachIteration=false` simulates **returning session users** across loops.
