package scopecheck;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.*;
import burp.api.montoya.http.message.*;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Pattern;
import static scopecheck.Model.*;

/** Montoya boundary. Only recheck() sends traffic. */
final class BurpTraffic {
    static final int SAMPLE = 65536;
    private static final Pattern METHOD = Pattern.compile("[A-Z]{1,16}");
    private static final String USER_AGENT = "ScopeCheck/1.1.1";
    private static final Set<String> FIELDS = Set.of("content-type", "content-disposition",
            "content-security-policy", "content-security-policy-report-only", "strict-transport-security",
            "x-content-type-options", "referrer-policy", "permissions-policy", "x-frame-options",
            "access-control-allow-origin", "access-control-allow-credentials", "vary", "cache-control",
            "set-cookie", "content-encoding", "transfer-encoding", "content-length");
    private final MontoyaApi api;
    private volatile boolean reviewJwt;
    void reviewJwt(boolean on) { reviewJwt=on; }
    BurpTraffic(MontoyaApi api) { this.api = api; }

    boolean scoped(String url) { return api.scope().isInScope(url); }

    private static boolean sameService(URI u, HttpService s) {
        return s != null && s.secure() == u.getScheme().equalsIgnoreCase("https")
                && Address.port(u) == s.port()
                && u.getHost().replace("[","").replace("]","").equalsIgnoreCase(s.host().replace("[","").replace("]",""));
    }

    Input read(HttpRequest request, HttpResponse response, Source source) {
        if (request == null || response == null || !request.isInScope()) return null;
        if (source == Source.PASSIVE && "HEAD".equals(request.method())) {
            String agent = request.headerValue("User-Agent");
            if (agent != null && agent.startsWith("ScopeCheck/")) return null;
        }
        URI u = Address.parse(request.url());
        if (!sameService(u, request.httpService()) || !scoped(u.toString())) return null;
        String method = request.method();
        if (!METHOD.matcher(method).matches()) method = "OTHER";
        Map<String,List<String>> headers = new HashMap<>();
        int total = 0;
        for (HttpHeader h : response.headers()) {
            String key = h.name().toLowerCase(Locale.ROOT);
            if (!FIELDS.contains(key)) continue;
            total += key.length() + h.value().length();
            if (total > 131072) throw new IllegalArgumentException("Response headers too large.");
            headers.computeIfAbsent(key, k -> new ArrayList<>()).add(h.value());
        }
        String origin = request.headerValue("Origin");
        if (origin == null || origin.length() > 512) origin = "";
        String sample = "";
        String state = "Headers only";
        if (source == Source.PASSIVE && !method.equals("HEAD")) {
            String encoding = headers.getOrDefault("content-encoding", List.of("")).get(0);
            String mime = headers.getOrDefault("content-type", List.of("")).get(0).strip().toLowerCase(Locale.ROOT);
            if (!encoding.isBlank() && !encoding.equalsIgnoreCase("identity")) {
                state = "Headers only. Encoded body skipped.";
            } else if (mime.startsWith("text/") || mime.startsWith("application/json") ||
                    mime.startsWith("application/javascript") || mime.startsWith("application/x-javascript") ||
                    mime.startsWith("application/ecmascript") || mime.startsWith("application/xhtml+xml") || mime.startsWith("application/problem+json")
                    || mime.startsWith("application/octet-stream") || mime.isBlank()) {
                var body = response.body();
                if (body != null && body.length() > 0) {
                    int length = Math.min(SAMPLE, body.length());
                    sample = new String(body.subArray(0, length).getBytes(), StandardCharsets.UTF_8);
                    if (sample.indexOf(0) >= 0) { sample = ""; state = "Headers only. Binary body skipped."; }
                    else state = length < body.length() ? "Headers and first 64 KiB" : "Headers and text sample";
                }
            }
        }
        TokenSummary token = reviewJwt && source==Source.PASSIVE
                ? TokenSummary.from(request.headerValue("Authorization"),java.time.Instant.now()) : null;
        return new Input(u, method, response.statusCode(), source, headers, origin, sample, state, response.httpVersion(), token);
    }

    Row analyze(Input x) {
        if (x == null || !scoped(x.uri().toString())) return null;
        return new Audit(x).run(this::scoped);
    }

    Row recheck(Row captured) {
        URI u = captured.candidate();
        if (captured.source() != Source.PASSIVE || u == null || !Address.eligible(u, captured.method(), captured.status())
                || !Address.display(u).equals(captured.url()) || !scoped(u.toString()))
            throw new IllegalStateException("Ineligible or out of scope.");
        // Construct from scratch. Never reuse captured headers, parameters, body or authentication.
        String wire = "HEAD " + Address.path(u) + " HTTP/1.1\r\nHost: " + u.getRawAuthority()
                + "\r\nUser-Agent: " + USER_AGENT + "\r\nAccept: */*\r\n\r\n";
        HttpService service = HttpService.httpService(u.getHost(), Address.port(u), u.getScheme().equalsIgnoreCase("https"));
        HttpRequest outgoing = HttpRequest.httpRequest(service, wire);
        RequestOptions options = RequestOptions.requestOptions().withRedirectionMode(RedirectionMode.NEVER)
                .withUpstreamTLSVerification().withResponseTimeout(8000);
        if (!isExpected(outgoing, u) || !scoped(u.toString()) || Thread.currentThread().isInterrupted())
            throw new IllegalStateException("Scope or destination changed.");
        HttpRequestResponse pair = api.http().sendRequest(outgoing, options);
        if (pair == null || !pair.hasResponse() || !isExpected(pair.request(), u))
            throw new IllegalStateException("Missing response or changed request.");
        Row result = analyze(read(pair.request(), pair.response(), Source.ACTIVE));
        if (result == null) throw new IllegalStateException("Scope changed.");
        return result;
    }

    private boolean isExpected(HttpRequest r, URI u) {
        if (r == null || !r.isInScope() || !r.method().equals("HEAD") || !sameService(u, r.httpService())
                || r.hasHeader("Cookie") || r.hasHeader("Authorization") || r.hasHeader("Origin")
                || r.hasHeader("Proxy-Authorization") || !scoped(r.url())) return false;
        URI actual = Address.parse(r.url());
        return actual.getRawQuery() == null && Address.origin(actual).equals(Address.origin(u))
                && Address.path(actual).equals(Address.path(u));
    }
}
