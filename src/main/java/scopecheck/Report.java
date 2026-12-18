package scopecheck;

import java.time.Instant;
import java.util.*;
import static scopecheck.Model.*;
import static scopecheck.Ledger.*;

/** A standalone HTML file. All dynamic text is escaped, including the display URL. */
final class Report {
    private static final String START = """
        <!doctype html><html lang="en"><meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
        <title>ScopeCheck | HTTP review</title>
        <style>
        *{box-sizing:border-box}body{background:#f3f6f8;color:#182c3e;margin:0;font:15px/1.5 system-ui,sans-serif}
        main{max-width:1180px;margin:auto;padding:32px 4% 80px}header{background:#102d3c;color:#fff;padding:28px;border-radius:12px}
        header small{font-weight:700;letter-spacing:.16em;color:#82decf}h1{margin:6px 0;font-size:32px;letter-spacing:-.03em}
        h2{margin:34px 0 10px;font-size:21px}p{margin:6px 0 14px}table{border-collapse:collapse;width:100%;background:white}
        td,th{padding:11px 13px;vertical-align:top;text-align:left;border-bottom:1px solid #dce4e9;overflow-wrap:anywhere}
        th{font-size:13px;background:#e2ebee}b{color:#105e61}article{background:white;border-left:4px solid #348487;
        padding:14px 18px;border-radius:4px;margin:10px 0;overflow-wrap:anywhere;break-inside:avoid}
        article.review{border-color:#b87c18}article.info{border-color:#91a2b0}article p:last-child{margin-bottom:0}
        h3{margin:2px 0;font-size:17px}small,code{font-size:13px}code{overflow-wrap:anywhere;color:#375570}
        @media print{body,header{background:white;color:#182c3e}main,header{padding:0}tr{break-inside:avoid}h2{break-after:avoid}}
        </style><main><header><small>SCOPECHECK &nbsp; / &nbsp; BLACK-BOX REVIEW</small>
        <h1>HTTP response review</h1>
        """;

    static String escape(Object value) {
        return String.valueOf(value).replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")
                .replace("\"","&quot;").replace("'","&#39;");
    }
    private static void line(StringBuilder b, String tag, Object... cells) {
        b.append("<tr>");
        for (Object c : cells) b.append('<').append(tag).append('>').append(escape(c)).append("</").append(tag).append('>');
        b.append("</tr>");
    }
    static String html(Snapshot s, boolean mask) { return html(s,mask,false); }
    static String html(Snapshot s, boolean mask, boolean paired) {
        StringBuilder b = new StringBuilder(START);
        Map<String,Integer> aliases = new LinkedHashMap<>();
        java.util.function.Function<Row,String> where = r -> mask
                ? "Resource " + aliases.computeIfAbsent(r.label(), k -> aliases.size()+1) : r.label();
        var findings = s.findings().stream().filter(f -> !s.dismissed().contains(f))
                .filter(f -> !paired || s.matched().contains(f)).toList();
        b.append("<p>").append(paired ? findings.size()+" matched observations" : escape(s.stats())).append("</p>Generated ").append(Instant.now()).append("</header>")
            .append("<h2>Scope and limits</h2><p>")
            .append(paired ? "Only matching header or transport observations from a captured GET and an active HEAD are listed. The traffic and manual review sections cover the full session. " :
                    "Latest retained captures and active results across all filters. ")
            .append("Observations describe individual responses. They do not establish exploitable vulnerabilities. Dismissed entries are excluded from the sections below.</p>")
            .append("<p>").append(s.covered()).append(" of ").append(s.links().size())
            .append(" distinct linked paths appeared in captured GET traffic. Same-origin HTML links and selected JavaScript module references. Query variants and masked paths can collapse. Coverage does not establish successful access or a complete crawl.</p>")
            .append("<p>Skipped on errors or overload &nbsp; ").append(s.dropped()).append(" &nbsp; · &nbsp; Evicted &nbsp; ").append(s.evicted())
            .append(" &nbsp; · &nbsp; ").append(mask ? "URL aliases enabled" : "Query strings omitted").append("</p>")
            .append("<h2>Active checks</h2><p>One fresh HEAD per explicit action. Status and headers can differ from GET. Non-200 responses are inconclusive.</p>");
        if (s.runs().isEmpty()) b.append("<p>No active results retained.</p>");
        else {
            b.append("<table>"); line(b,"th","Resource","Captured","HEAD","Result","Checked at (UTC)");
            for (Run run : s.runs()) line(b,"td",where.apply(run.after()),run.before().method()+" "+run.before().status(),
                    run.after().status(),run.after().status() == 200 ? "Headers reviewed" : "Inconclusive",run.after().time());
            b.append("</table>");
        }
        for (Level level : Level.values()) {
            if (paired && level!=Level.OBSERVED) continue;
            b.append("<h2>").append(level).append(" &nbsp;·&nbsp; ").append(paired ? findings.size() : s.count(level)).append("</h2>");
            b.append(switch (level) {
                case OBSERVED -> "<p>Header or transport observations. Confirm relevance for the intended deployment.</p>";
                case REVIEW -> "<p>Unverified indicators only. Review the original traffic before escalating.</p>";
                case INFO -> "<p>Context and optional hardening. Some behavior may be intentional.</p>";
            });
            for (Finding f : findings) {
                if (f.note().level() != level) continue;
                Note n = f.note(); Row r = f.row();
                b.append("<article class='").append(level.name().toLowerCase(Locale.ROOT)).append("'><small>")
                    .append(escape(n.category())).append(" &nbsp; / &nbsp; ").append(escape(n.id())).append(" &nbsp; / &nbsp; ")
                    .append(escape(r.source())).append(s.matched().contains(f) ? " · Matched GET + HEAD" : "").append(" &nbsp; / &nbsp; HTTP ").append(r.status()).append("</small><h3>")
                    .append(escape(n.title())).append("</h3><code>").append(escape(r.method())).append(" ").append(escape(where.apply(r)))
                    .append("</code><p>").append(escape(n.evidence())).append("</p><p><b>Action</b> &nbsp; ").append(escape(n.fix())).append("</p></article>");
            }
        }
        if (!paired) {
            var details=Signals.index(s);
            if (!details.isEmpty()) {
                b.append("<h2>Capture review</h2><p>Context only. JWT metadata is unverified and evaluated at review time. Version labels come from sampled comments. Neither establishes a vulnerability.</p><table>");
                line(b,"th","Resource","HTTP","Group","Detail","Summary");
                for (var item:details) line(b,"td",where.apply(item.row()),item.row().status(),item.signal().group(),item.signal().name(),item.signal().summary());
                b.append("</table>");
            }
        }
        b.append("<h2>OWASP Top 10 · 2025</h2><p>Manual outcomes reflect the tester’s selections. Categories are a review guide. A lack of observations is not a pass.</p><table>");
        line(b,"th","Category","HTTP evidence","Manual outcome","External test and expected behavior");
        for (Case c : CASES) line(b,"td",c.id()+" · "+c.risk(),c.signal(),s.manual().get(c.id()),c.check());
        b.append("</table><h2>Recorded traffic</h2><table>");
        line(b,"th","Resource","Method","HTTP","Media type","Examined","Linked paths seen");
        for (Row r : s.captures()) line(b,"td",where.apply(r),r.method(),r.status(),r.type(),r.state(),
                r.links().isEmpty() ? "—" : r.covered(s.visited())+" / "+r.links().size());
        return b.append("</table></main></html>").toString();
    }
}
