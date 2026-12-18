package scopecheck;

import java.time.Instant;
import java.util.*;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import static scopecheck.Model.*;
import static scopecheck.Model.Level.*;

final class Audit {
    private final Input x;
    private final Map<String, Note> notes = new LinkedHashMap<>();
    private final Map<String, String> policy = new LinkedHashMap<>();
    private static final Pattern MAX_AGE = Pattern.compile("^max-age\\s*=\\s*(?:[0-9]+|\"[0-9]+\")$");

    Audit(Input input) { x = input; }

    void note(String id, String cat, Level level, String title, String evidence, String fix) {
        notes.putIfAbsent(id, new Note(id, cat, level, title, evidence, fix));
    }

    Row run(Predicate<String> inScope) {
        boolean ok = x.success() && !"OPTIONS".equals(x.method());
        boolean doc = ok && x.html() && !x.lower("content-disposition").startsWith("attachment");
        boolean active = x.source() == Source.ACTIVE;
        String state = x.sampleState();
        if (active && x.status() != 200) {
            state = "Inconclusive. HEAD returned HTTP " + x.status() + ". No redirect or fallback request was made.";
        } else {
            if (ok) {
                transport();
                String mime = x.lower("x-content-type-options");
                boolean valid = mime.equals("nosniff") && x.all("x-content-type-options").size() == 1;
                policy.put("X-Content-Type-Options", valid ? "nosniff" : mime.isEmpty() ? "Absent" : "Check syntax");
                if (!valid) note("HDR-01", "A02", OBSERVED, mime.isEmpty() ? "nosniff header absent" : "Review nosniff syntax",
                        "A single X-Content-Type-Options header with nosniff was not observed.",
                        "Serve the correct Content-Type and set X-Content-Type-Options to nosniff.");
                if (!x.has("content-type")) note("HDR-02", "A02", INFO, "Content-Type absent",
                        "The response gives no media type. Document-specific checks were skipped.",
                        "Check the GET response and set an accurate media type for responses with content.");
                if (doc) document();
            }
            cors();
            cookies();
        }
        Set<String> links = Set.of();
        if (!active && !x.sample().isBlank()) {
            links = Markup.analyze(x, doc, inScope, this);
        }
        Signals.Result result=Signals.review(x,inScope);
        if (!result.links().isEmpty()) links=result.links();
        return new Row(Instant.now(), x.source(), x.method(), x.status(), Address.display(x.uri()),
                x.uri().getRawQuery() != null, x.type(), state, List.copyOf(notes.values()), links,
                Collections.unmodifiableMap(new LinkedHashMap<>(policy)),
                !active && Address.eligible(x.uri(), x.method(), x.status()) ? x.uri() : null, result.entries());
    }

    private void transport() {
        if (!x.secure()) {
            policy.put("Transport", "HTTP");
            note("TLS-01", "A04", OBSERVED, "Successful response over HTTP",
                    "A successful response was delivered without HTTPS.",
                    "For deployed sites, redirect HTTP to HTTPS before serving application content.");
            return;
        }
        String host = x.uri().getHost();
        if (host.contains(":") || host.matches("[0-9.]+")) {
            policy.put("HSTS", "IP literal, skipped");
            return;
        }
        List<String> ages = Arrays.stream(x.lower("strict-transport-security").split(";"))
                .map(String::strip).filter(s -> s.startsWith("max-age")).toList();
        boolean valid = ages.size() == 1 && MAX_AGE.matcher(ages.get(0)).matches()
                && ages.get(0).matches(".*[1-9].*") && x.all("strict-transport-security").size() == 1;
        boolean absent = !x.has("strict-transport-security");
        policy.put("HSTS", valid ? "Positive max-age" : absent ? "Absent" : "Review max-age or duplicates");
        if (!valid) note("TLS-02", "A04", OBSERVED, absent ? "HSTS header absent" : "Review HSTS policy",
                absent ? "This HTTPS response omitted Strict-Transport-Security. A cached or inherited policy may still apply."
                        : "Expected one Strict-Transport-Security field with one positive max-age.",
                "Confirm HTTPS readiness and roll out a positive HSTS lifetime. Assess subdomains separately.");
    }

    private void document() {
        boolean csp = x.all("content-security-policy").stream().anyMatch(v -> !v.isBlank());
        boolean report = x.has("content-security-policy-report-only");
        policy.put("CSP", csp ? "Enforcing header present" : report ? "Report only" : "Absent");
        if (!csp) note("DOC-01", "A02", OBSERVED, report ? "CSP is report-only" : "CSP header absent",
                "This HTML response has no enforcing Content-Security-Policy header. A meta policy may exist.",
                "Test a restrictive policy for the page, then deploy an enforcing CSP header.");
        boolean frames = false, broad = false, scriptControl = false;
        for (String line : x.all("content-security-policy")) {
            for (String block : line.toLowerCase(Locale.ROOT).split(",")) {
                Set<String> seen = new HashSet<>();
                for (String directive : block.split(";")) {
                    String[] d = directive.strip().split("\\s+", 2);
                    if (!seen.add(d[0])) continue;
                    if (d[0].equals("frame-ancestors") && d.length == 2) {
                        if (Arrays.asList(d[1].split("\\s+")).contains("*")) broad = true;
                        else frames = true;
                    }
                    if (d[0].equals("script-src") || d[0].equals("default-src")) scriptControl = true;
                }
            }
        }
        if (csp && !scriptControl) note("DOC-02", "A02", INFO, "No general CSP script directive",
                "The enforcing CSP did not include script-src or default-src. More specific directives may apply.",
                "Review the effective script policy in the browser, including fallback and element directives.");
        boolean xfo = x.all("x-frame-options").size() == 1 && Set.of("deny","sameorigin").contains(x.lower("x-frame-options"));
        policy.put("Framing", frames ? "frame-ancestors present" : broad ? "Wildcard directive" : xfo ? "X-Frame-Options" : "No recognized control");
        if (!frames && (broad || !xfo)) note("DOC-03", "A02", OBSERVED, "Review framing policy",
                broad ? "A frame-ancestors directive includes a wildcard. CSP can override X-Frame-Options."
                        : "No frame-ancestors directive or single DENY or SAMEORIGIN X-Frame-Options value was recognized.",
                "If embedding is unnecessary, set frame-ancestors 'none' in an enforcing CSP. Otherwise specify trusted parents.");
        String ref = x.lower("referrer-policy");
        policy.put("Referrer-Policy", ref.isBlank() ? "Browser default" : "Present");
        if (ref.isBlank() || ref.equals("unsafe-url")) note("DOC-04", "A02", ref.isBlank() ? INFO : OBSERVED,
                ref.isBlank() ? "Referrer policy inherited" : "Permissive referrer policy",
                ref.isBlank() ? "No header overrides browser defaults. The document may provide its own policy."
                        : "The unsafe-url policy can send path and query data to other origins.",
                "Select a suitable explicit policy such as strict-origin-when-cross-origin or no-referrer.");
        policy.put("Permissions-Policy", x.has("permissions-policy") ? "Present" : "Browser defaults");
        if (!x.has("permissions-policy")) note("DOC-05", "A02", INFO, "Permissions policy inherited",
                "The document uses browser defaults for feature delegation unless another policy applies.",
                "If needed, restrict unused browser features such as microphone and camera.");
    }

    private void cors() {
        String allow = x.first("access-control-allow-origin");
        boolean cred = x.first("access-control-allow-credentials").equals("true");
        boolean multiple = x.all("access-control-allow-origin").size() > 1 || allow.contains(",");
        policy.put("CORS", multiple ? "Multiple values" : allow.isEmpty() ? "No allowed origin observed"
                : (allow.equals("*") ? "Wildcard" : allow.equals("null") ? "Null" : "Explicit value") +
                (cred ? " with credentials flag" : ""));
        if (multiple) {
            note("CORS-01", "A01", OBSERVED, "Multiple CORS origin values",
                    "Multiple Access-Control-Allow-Origin values do not form a valid browser allowlist.",
                    "Return at most one appropriate origin per response.");
        } else if (allow.equals("*")) {
            note("CORS-02", "A01", cred ? OBSERVED : INFO, cred ? "Wildcard with credentials flag" : "Public cross-origin policy",
                    cred ? "Browsers block credentialed reads with a wildcard. Noncredentialed reads may still be allowed."
                         : "The wildcard permits noncredentialed cross-origin reads. This may be intentional for public data.",
                    "Confirm that this resource is public. For private data, match specific trusted origins.");
        } else if (allow.equals("null")) {
            note("CORS-03", "A01", OBSERVED, "Null origin allowed",
                    "The response explicitly allows the serialized null origin. Unrelated opaque origins can share this value.",
                    "Avoid granting trust to null. Review which clients require access.");
        } else if (!allow.isBlank() && allow.equals(x.origin())) {
            if (cred && !allow.equalsIgnoreCase(Address.origin(x.uri())))
                note("CORS-04", "A01", INFO, "Credentialed origin matched",
                    "One captured cross-origin request matched the allowed origin. A single match cannot establish unrestricted reflection.",
                    "Verify that this origin belongs to the intended trust boundary.");
            boolean varies = x.all("vary").stream().flatMap(s -> Arrays.stream(s.split(",")))
                    .anyMatch(s -> s.strip().equalsIgnoreCase("origin") || s.strip().equals("*"));
            if (!varies && !x.lower("cache-control").contains("no-store"))
                note("CORS-05", "A02", INFO, "Check cache variation by Origin",
                        "The response matched the supplied Origin without Vary covering Origin. A fixed policy may be intentional.",
                        "If responses vary with Origin, send Vary with Origin and review shared caching.");
        }
    }

    private static boolean expired(Map<String,String> a) {
        if (a.containsKey("max-age")) {
            try { return Long.parseLong(a.get("max-age")) <= 0; }
            catch (NumberFormatException ignored) { /* Fall back to Expires. */ }
        }
        String date = a.get("expires");
        if (date == null) return false;
        try {
            var when = java.time.ZonedDateTime.parse(date.replace('-', ' '),
                    java.time.format.DateTimeFormatter.RFC_1123_DATE_TIME);
            return !when.toInstant().isAfter(Instant.now());
        } catch (java.time.format.DateTimeParseException ignored) { return false; }
    }

    private void cookies() {
        int count = 0;
        for (String line : x.all("set-cookie")) {
            String[] parts = line.split(";");
            if (parts.length == 0 || parts[0].indexOf('=') < 1) continue;
            String name = parts[0].substring(0, parts[0].indexOf('=')).strip();
            Map<String,String> a = new HashMap<>();
            for (int i = 1; i < parts.length; i++) {
                String[] av = parts[i].strip().split("=", 2);
                a.put(av[0].strip().toLowerCase(Locale.ROOT), av.length > 1 ? av[1].strip() : "");
            }
            if (expired(a)) continue;
            count++;
            boolean secure = a.containsKey("secure");
            boolean session = name.toLowerCase(Locale.ROOT).matches(".*(?:session|auth|token).*|(?:sid|connect.sid|tgt)");
            if (!secure) note("CK-01", "A07", OBSERVED, "Cookie without Secure",
                    "At least one Set-Cookie field lacks Secure. Cookie values are omitted.",
                    "Use Secure for cookies that should be returned only over HTTPS.");
            if (session && !a.containsKey("httponly")) note("CK-02", "A07", REVIEW, "Session-like cookie without HttpOnly",
                    "A cookie with an authentication-like name lacks HttpOnly. The purpose is inferred from its name.",
                    "Confirm the cookie role. Protect session identifiers with HttpOnly when scripts need no access.");
            String site = a.getOrDefault("samesite","").toLowerCase(Locale.ROOT);
            if (!Set.of("strict","lax","none").contains(site)) note("CK-03", "A07", INFO, "No explicit valid SameSite",
                    "A cookie has no recognized SameSite value. Browser defaults may apply.",
                    "Select an explicit SameSite policy consistent with the intended login flow.");
            if (!secure && (site.equals("none") || a.containsKey("partitioned")))
                note("CK-04", "A07", OBSERVED, "Cookie attributes require Secure",
                        "A SameSite=None or Partitioned cookie is missing Secure. Browsers may reject it.",
                        "Set Secure and deliver the cookie over HTTPS.");
            if ((name.startsWith("__Host-") && (!secure || a.containsKey("domain") || !"/".equals(a.get("path"))))
                    || (name.startsWith("__Secure-") && !secure))
                note("CK-05", "A07", OBSERVED, "Cookie prefix requirements unmet",
                        "A prefixed cookie is missing a required attribute or uses an incompatible scope.",
                        "Use Secure for both prefixes. For __Host- also use Path=/ and omit Domain.");
        }
        policy.put("Set-Cookie", count + " checked");
    }
}
