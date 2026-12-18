package scopecheck;

import java.io.IOException;
import java.io.StringReader;
import java.net.URI;
import java.util.*;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import javax.swing.text.MutableAttributeSet;
import javax.swing.text.html.HTML;
import javax.swing.text.html.HTMLEditorKit;
import javax.swing.text.html.parser.ParserDelegator;
import static scopecheck.Model.*;
import static scopecheck.Model.Level.*;

/** Inspect a bounded prefix only. The parser has no document loader or script engine. */
final class Markup extends HTMLEditorKit.ParserCallback {
    private final Input x;
    private final Audit audit;
    private final Predicate<String> inScope;
    private final Set<String> linked = new HashSet<>();
    private URI base;
    private boolean sawBase;
    private int remaining = 128;
    private static final Pattern ASSIGNMENT = Pattern.compile("(?m)^[ \\t]*(?:export[ \\t]+)?[a-zA-Z_][a-zA-Z0-9_]{0,100}[ \\t]*=");
    private static final Pattern FRAME = Pattern.compile("(?m)^\\s{0,20}at [a-zA-Z0-9_.$/]+\\([^\\r\\n)]{1,160}:\\d+\\)");
    private static final Pattern DIR = Pattern.compile("<(?:title|h1)\\b[^>]{0,128}>\\s*index of /");

    private Markup(Input x, Predicate<String> scope, Audit audit) {
        this.x = x;
        this.base = x.uri();
        this.audit = audit;
        this.inScope = scope;
    }

    static Set<String> analyze(Input x, boolean document, Predicate<String> scope, Audit audit) {
        String text = x.sample().toLowerCase(Locale.ROOT);
        if (x.status() >= 400 && (text.contains("traceback (most recent call last):") ||
                (text.contains("stack trace:") && text.contains("#0 ")) || FRAME.matcher(text).results().limit(2).count() == 2))
            audit.note("ERR-01", "A10", REVIEW, "Diagnostic trace in error response",
                    "The error body resembles a runtime stack trace. The sample was discarded.",
                    "Show a generic error with a reference identifier. Keep diagnostic details private.");
        if (x.status() == 200 && "GET".equals(x.method()) && !x.html() &&
                !text.stripLeading().startsWith("<!doctype html") && !text.stripLeading().startsWith("<html")) {
            String file = x.uri().getPath().toLowerCase(Locale.ROOT);
            file = file.substring(file.lastIndexOf('/') + 1);
            boolean env = file.equals(".env") || file.startsWith(".env.");
            boolean copy = file.endsWith(".bak") || file.endsWith(".old") || file.endsWith("~") || file.endsWith(".sql");
            String start = text.stripLeading();
            boolean config = ASSIGNMENT.matcher(text).results().limit(2).count() == 2;
            if ((env && config) || (copy && (config || start.startsWith("<?") || start.startsWith("{")
                    || start.startsWith("-- ") || start.startsWith("create table "))))
                audit.note("FILE-01", "A02", REVIEW, "Possible sensitive file response",
                        "A captured 200 response has both a configuration or backup filename and compatible text structure. Access intent is unknown.",
                        "Confirm that the response is intended for this user. Exclude internal files from public deployments and handle any confirmed disclosure.");
        }
        if (!document) return Set.of();
        if (DIR.matcher(text).find() && text.contains("href=") && (text.contains("parent directory") || text.contains("last modified")))
            audit.note("FILE-02", "A02", REVIEW, "Possible directory listing",
                    "A rendered index heading, links and directory metadata appear together.",
                    "Confirm whether directory browsing is intentional and disable it where unnecessary.");
        Markup reader = new Markup(x, scope, audit);
        try {
            new ParserDelegator().parse(new StringReader(x.sample()), reader, true);
        } catch (IOException | RuntimeException | StackOverflowError ex) {
            audit.note("HTML-01", "A02", INFO, "Partial HTML review",
                    "The document sample was not fully parsed.", "Inspect the rendered document manually.");
        }
        return Set.copyOf(reader.linked);
    }

    @Override public void handleSimpleTag(HTML.Tag tag, MutableAttributeSet a, int pos) { handleStartTag(tag, a, pos); }
    @Override public void handleStartTag(HTML.Tag tag, MutableAttributeSet a, int pos) {
        if (remaining <= 0) return;
        boolean href = tag == HTML.Tag.A || tag == HTML.Tag.BASE || tag == HTML.Tag.LINK;
        boolean resource = tag == HTML.Tag.SCRIPT || tag == HTML.Tag.IMG ||
                (tag == HTML.Tag.LINK && "stylesheet".equalsIgnoreCase(String.valueOf(a.getAttribute(HTML.Attribute.REL))));
        if (!href && !resource) return;
        Object attr = a.getAttribute(href ? HTML.Attribute.HREF : HTML.Attribute.SRC);
        if (attr == null) return;
        String value = attr.toString().strip();
        if (value.length() > 2048 || value.startsWith("#") || value.isEmpty()) return;
        remaining--;
        try {
            URI dest = Address.parse(base.resolve(value).toString().split("#", 2)[0]);
            if (tag == HTML.Tag.BASE && !sawBase) {
                base = dest;
                sawBase = true;
                return;
            }
            boolean same = Address.origin(dest).equals(Address.origin(x.uri()));
            if (tag == HTML.Tag.A && same && linked.size() < 64 && inScope.test(dest.toString())) {
                String url = Address.display(dest);
                if (!url.contains("[")) linked.add(url);
            }
            if (resource && x.secure() && dest.getScheme().equalsIgnoreCase("http"))
                audit.note("TLS-03", "A04", REVIEW, "HTTP reference in HTTPS markup",
                        "Markup refers to an HTTP resource. The browser may block or upgrade the request.",
                        "Use HTTPS for all referenced assets and confirm the browser's network behavior.");
            if (!same && resource && tag != HTML.Tag.IMG) {
                audit.note("DEP-01", "A03", INFO, "Cross-origin script or stylesheet",
                        "The document references executable or style content on a different origin. A separate origin may be first-party.",
                        "Confirm the external resource is expected and the delivery origin is trusted.");
                Object sri = a.getAttribute("integrity");
                if (sri == null || sri.toString().isBlank())
                    audit.note("SRI-01", "A08", REVIEW, "Cross-origin resource without integrity metadata",
                            "A cross-origin script or stylesheet lacks an integrity attribute. Content integrity was not verified.",
                            "For stable versioned assets, consider Subresource Integrity with compatible CORS headers.");
            }
        } catch (IllegalArgumentException ignored) { /* Non-HTTP, malformed and opaque references. */ }
    }
}
