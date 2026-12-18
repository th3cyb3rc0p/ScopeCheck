# ScopeCheck – HTTP Security Review

**Version 1.1.1 for Burp Suite Professional**

ScopeCheck pairs an in-scope GET with a single, explicitly requested HEAD. Its **Matched GET + HEAD** view shows which policy observations occurred in both responses. A new capture invalidates the previous match. This gives reviewers a way to check repeatability before exporting a report.

The extension also compares static JavaScript references with recorded traffic, groups version labels by origin and summarizes optional JWT metadata without storing the token in results. No backend access or external service is required. Use only for applications you are authorized to review.

## Get started

1. Build the project as described below or use the packaged extension. In Burp Suite Professional, choose **Extensions → Installed → Add**. Select `ScopeCheck.jar` as a Java extension and finish loading it. Look for **ScopeCheck** in the main tab bar. Do not run the extension JAR as a standalone program.
2. Set **Target → Scope** to the exact application you are authorized to assess. The extension never adds scope entries.
3. Browse through Burp or select **ScopeCheck → Import site map** to read existing responses. Keep **Watch in-scope traffic** checked to process Proxy and Repeater captures and participate in passive audits.
4. In **Traffic & crawl coverage**, select a row marked **Ready**. Press **Run active HEAD…**, review the URL and confirm. Alternatively, right-click one eligible request and response in Burp and choose **ScopeCheck · Run active HEAD…**.
5. Open **Capture review**. Choose a group and use **Show capture** to select the corresponding traffic row. JWT summaries are opt-in. To review previously recorded requests, enable **Review JWT metadata** before importing the site map.
6. Compare the original and new header summaries in **Active results**. Inspect **Findings** for the explanation and recommended action. In **OWASP Top 10**, select each category for a manual black-box test and record the outcome.
7. Use **Export HTML…** before unloading or clearing the extension. URL aliases are enabled by default. Check **Only matched GET + HEAD findings** to omit single-response observations and heuristics.

## Burp Scanner integration

Burp Suite Professional schedules **ScopeCheck – HTTP Security Review** as a per-request passive check during audits. The check reads only the supplied in-scope exchange. It reports direct observations as informational issues with firm confidence in the observation. Repeated issues with the same name, base URL and details are consolidated. Heuristics and contextual notes stay in the extension. No passive check triggers a HEAD request.

**Evidence in Burp** includes the original request and response. These may contain cookies, tokens, query values and other private information. Review Burp project data and native report settings before sharing. ScopeCheck's URL aliases, dismissals and **Clear** action apply only to the extension's own results and exports. They do not change native issues.

Proxy and Repeater captures, manual reviews, imports and active comparisons populate the ScopeCheck tab. Only the passive Scanner check creates native issues. Clear **Watch in-scope traffic** to pause automatic processing. Manual actions remain available. Each of the five detail panes uses a read-only Burp editor with built-in search.

## How to reduce false positives

Choose **Findings → Observed → Matched GET + HEAD**. The filter requires the same direct policy observation on the retained 200 GET and the latest 200 HEAD, with a matching URL and recognized media type. It excludes cookie heuristics and body analysis. A replacement capture invalidates the match. This is a consistency check. The two requests can have different authentication, cache and content-negotiation contexts.

| Evidence | Interpretation |
| --- | --- |
| Observed | A specific header, attribute or transport condition was observed on a response. Its security impact depends on the application. |
| Needs review | A pattern requires human verification. Check the original capture for test fixtures, example text, intentional downloads or placeholder pages. |
| Context | Optional hardening or behavior that may be intentional. Public wildcard CORS belongs here. |
| Inconclusive | The new HEAD response was not HTTP 200, or the request could not complete. No GET fallback is sent. |

**Dismiss** removes an observation from open results and exports. Choose **Dismissed** and **Restore** to reverse the decision. Dismissals apply to the retained response. Fresh evidence is evaluated again. Counts refer to observations on responses, so GET and HEAD may each contribute a row. No filter can guarantee zero false positives. Absence of a finding is not an all-clear.

## Capture review

These rows provide context. They are kept separate from findings and omitted from matched-only reports.

| Filter | What appears |
| --- | --- |
| JavaScript | Counts same-origin, in-scope static relative module references seen in GET traffic. Notes source map directives without fetching maps. Reads version banners in the first 4 KiB for jQuery, Bootstrap, Lodash, Vue, AngularJS and React. Multiple observed version labels are grouped by origin. This is a maintenance inventory with no CVE verdict. |
| JWT | For opted-in captures, summarizes a bounded three-part Bearer token. Only a fixed algorithm label, registered claim names and timing relative to review time are retained. No raw token, claim values, signature verification, token editing or replay. Unsupported, ambiguous or malformed inputs may be skipped. |
| Query | Counts distinct names, repeated occurrences and empty fields on the last retained URL variant. No parameter names or values appear in the summary. |
| HTTP framing | Checks HTTP/1.x response headers for conflicting Content-Length values or both transfer coding and a length field. HEAD and bodyless statuses are excluded. Captured headers may have been normalized by an intermediary. |
| Access | Records HTTP 401 and 403 outcomes. The extension sends no retry or bypass attempts. |

Only the active HEAD action initiates a network request. The extension does not discover hidden parameters, modify tokens, send malformed HTTP messages, perform access-control bypasses or provide automated exploit tests.

## What the extension examines

| Area | External evidence and limits |
| --- | --- |
| Browser headers | HTML-specific CSP enforcement, script directive presence, frame protection, Referrer-Policy and Permissions-Policy. Checks Content-Type and nosniff on successful content responses. These are header summaries, not a browser policy evaluator. |
| Transport | HTTP delivery, HSTS presence and positive max-age on HTTPS domain names, and HTTP references in sampled HTTPS markup. HSTS is skipped for IP literals. |
| CORS | Multiple allowed origins, wildcard and credentials combinations, null origins, captured matches and cache variation. No synthetic Origin is sent. One match cannot demonstrate arbitrary origin reflection. Browsers reject credentialed wildcard reads. |
| Cookies | Secure, SameSite, HttpOnly on session-like names, prefix constraints, and Secure requirements for SameSite=None or Partitioned. Recognized deletion cookies are skipped. Cookie roles are inferred. |
| File and error indicators | Existing 200 GET responses with compatible filename and text structure, possible directory indexes and trace-like error bodies. No file guessing, secret collection or automatic confirmation of exposure. |
| External assets | Cross-origin script or stylesheet references, missing integrity metadata and insecure resource references. No asset download or hash verification. |
| Crawl coverage | Compares distinct same-origin, in-scope HTML anchors and sampled JavaScript module paths with retained GET paths. It never follows links. Any captured GET status counts as seen. No JavaScript execution or enumeration of unvisited URLs. |

All ten [OWASP Top 10 2025 categories](https://top10.owasp.org/2025/0x00_2025-Introduction/) have manual review prompts. The mapping is a guide. Authorization, injection, design, dependency provenance, integrity controls and internal alerting cannot be certified from these HTTP signals. Use **Inconclusive** when external evidence is insufficient.

## Boundaries and data handling

- The active action accepts an in-scope HTTP 200 GET or HEAD with a simple query-free path. It rejects user information, fragments, encoded or masked paths, dot segments, long identifiers, IPv6 literals and unsupported URLs. Only one action can run at a time. Use an ordinary public page whose path contains no sensitive data.
- A fresh request goes through Burp with no copied cookies, Authorization, Origin, query or body. Redirects are disabled, upstream TLS verification is requested and the response read timeout is eight seconds. Burp session rules, proxy settings and other extensions can independently change traffic. Review them before use.
- Live capture queues up to eight exchanges for background processing. The skipped count includes queue overflows. Each site-map import considers up to 1,000 in-scope nodes and processes up to 1,000 responses. The in-memory view keeps up to 1,000 capture rows and the latest active result per URL for up to 100 URLs. Repeated method, displayed URL, query-presence and status combinations replace earlier captures. No historical timeline is inferred.
- Body analysis is limited to the first 64 KiB of selected text-like captures, interpreted as UTF-8. Content-encoded bodies are skipped. HTML processing examines up to 128 references and retains up to 64 distinct paths per page. JavaScript processing considers 64 static module references at most. Masking, query aggregation and relative URL parsing can affect counts. Times indicate analysis time.
- ScopeCheck tab summaries and HTML exports omit query values, raw headers, cookie values and response bodies. The interface retains hostnames and shortened paths. Unmasked reports can expose business identifiers in ordinary path segments. Keep URL aliases enabled when sharing reports. Full exports include all open observations regardless of screen filters, capture summaries, all retained traffic and manual outcomes. Disabling JWT review stops future processing. Clear the session to remove existing summaries. Matched-only exports still include traffic summaries and manual outcomes.
- Scope changes affect future requests. Clear the session when switching projects or removing scope. **Clear** disables JWT review and discards the extension's in-memory results and manual choices. It leaves Burp history, site map and files alone.

## Build and verify

Install JDK 17 or 21 and Maven 3.9 or newer. From the directory containing `pom.xml`, run the following command.

```sh
mvn clean verify
```

Load **`target/ScopeCheck.jar`**. The build uses Java 17 bytecode and the [Montoya API 2026.7](https://central.sonatype.com/artifact/net.portswigger.burp.extensions/montoya-api/2026.7) with provided scope. The main JAR bundles [Google Gson](https://github.com/google/gson) 2.15.0 in a private package and includes its Apache 2.0 license and attribution. The thin original JAR lacks this dependency. Burp supplies Montoya at runtime. Maven downloads build dependencies on the first run. No dependency download occurs in Burp.

The test phase runs a self-contained assertion suite in a separate Java process. A successful run prints a PASS line. The suite uses synthetic responses, a headless Swing interface, Montoya test doubles and an HTTP server bound to 127.0.0.1 on an ephemeral port. It exercises the Professional edition check, native editor setup, passive audit scheduling and deduplication, background body extraction, scope enforcement, header comparisons, redirect handling, JWT redaction, module coverage, signal filtering and report privacy. Tests do not launch Burp or contact a remote target. Live compatibility still needs confirmation in Burp Suite Professional.

For troubleshooting, consult [PortSwigger's extension loading guide](https://portswigger.net/burp/documentation/desktop/extend-burp/extensions/creating/loading-in-burp). If a check cannot run, verify target scope, the capture eligibility, TLS trust, session rules and Burp version.

## Reference material

The HTTP checks draw on the [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html) and MDN's guides to [HEAD](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Methods/HEAD), [CORS](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS), [Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie), [HSTS](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security) and [Subresource Integrity](https://developer.mozilla.org/en-US/docs/Web/Security/Defenses/Subresource_Integrity).

JWT field semantics follow [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519#section-4.1). HTTP/1.x framing observations use [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112#section-6.3).
