package scopecheck;

import java.net.URI;
import java.time.Instant;
import java.util.*;
import java.util.regex.Pattern;

final class Model {
    private Model() {}
    enum Source {
        PASSIVE("Capture"), ACTIVE("Active HEAD");
        final String label;
        Source(String label) { this.label = label; }
        @Override public String toString() { return label; }
    }

    enum Level {
        OBSERVED("Observed"), REVIEW("Needs review"), INFO("Context");
        final String label;
        Level(String label) { this.label = label; }
        @Override public String toString() { return label; }
    }

    record Note(String id, String category, Level level, String title, String evidence, String fix) {}

    // Raw header values and the sample exist only for the duration of one analysis.
    record Input(URI uri, String method, int status, Source source, Map<String,List<String>> headers,
                 String origin, String sample, String sampleState, String protocol, TokenSummary token) {
        Input(URI uri,String method,int status,Source source,Map<String,List<String>> headers,
              String origin,String sample,String sampleState) {
            this(uri,method,status,source,headers,origin,sample,sampleState,"",null);
        }
        List<String> all(String key) { return headers.getOrDefault(key.toLowerCase(Locale.ROOT), List.of()); }
        String first(String key) { var v = all(key); return v.isEmpty() ? "" : v.get(0).strip(); }
        String lower(String key) { return first(key).toLowerCase(Locale.ROOT); }
        boolean has(String key) { return !first(key).isEmpty(); }
        String type() {
            String t = lower("content-type").split(";", 2)[0].strip();
            return t.matches("[a-z0-9.+_-]{1,30}/[a-z0-9.+_-]{1,60}") ? t : "unknown";
        }
        boolean success() { return status >= 200 && status < 300 && status != 204 && status != 205; }
        boolean html() { return type().equals("text/html") || type().equals("application/xhtml+xml"); }
        boolean secure() { return "https".equalsIgnoreCase(uri.getScheme()); }
    }

    record Row(Instant time, Source source, String method, int status, String url, boolean query,
               String type, String state, List<Note> notes, Set<String> links, Map<String,String> policy,
               URI candidate, List<Signals.Signal> signals) {
        String key() { return source.name() + " " + method + " " + url + (query ? " ?" : "") + " " + status; }
        String label() { return url + (query ? "  [query omitted]" : ""); }
        String detail(Set<String> seen) {
            StringBuilder b = new StringBuilder(method + "   " + label() + "\n" + source + "   /   HTTP " +
                    status + "   /   " + type + "   /   " + time + "\n" + state + "\n");
            if (source == Source.ACTIVE) b.append("HEAD can differ from GET. Results apply only to this response.\n");
            if (source == Source.PASSIVE && candidate == null)
                b.append("Active check unavailable. Select a captured 200 GET or HEAD with a simple, query-free URL.\n");
            if (!signals.isEmpty()) b.append("Capture review   ").append(signals.size()).append(" details available\n");
            if (!links.isEmpty()) b.append("Linked paths seen in captures   ").append(covered(seen))
                    .append(" of ").append(links.size()).append("\n");
            b.append("\n");
            policy.forEach((k,v) -> b.append(k).append("    ").append(v).append("\n"));
            b.append("\n");
            if (notes.isEmpty()) b.append("No observations from applicable checks. Other controls remain unverified.");
            notes.forEach(n -> b.append(n.level()).append("   /   ").append(n.title()).append("\n"));
            return b.toString();
        }
        long covered(Set<String> seen) { return links.stream().filter(seen::contains).count(); }
    }
    record Finding(Row row, Note note) {
        String detail() {
            return note.id() + "   /   " + note.category() + "   /   " + note.level() + "   /   " + row.source() +
                    "\n" + row.method() + "   " + row.label() + "   /   HTTP " + row.status() + "   /   " + row.time() +
                    "\n\n" + note.title() + "\n" + note.evidence() + "\n\nRecommended action\n" + note.fix() +
                    (row.source() == Source.ACTIVE ? "\n\nVerify on the corresponding GET. HEAD may return different headers." : "");
        }
    }

    static final class Address {
        private static final Pattern ID = Pattern.compile("(?i)(?:[0-9]{6,}|[a-f0-9-]{20,}|[a-z0-9_.~-]{32,})");
        static URI parse(String value) {
            if (value == null || value.length() > 4096) throw new IllegalArgumentException();
            URI u = URI.create(value);
            if (!("https".equalsIgnoreCase(u.getScheme()) || "http".equalsIgnoreCase(u.getScheme()))
                    || u.getHost() == null || u.getHost().contains("%") || u.getRawUserInfo() != null
                    || u.getPort() == 0 || u.getPort() > 65535 || u.getRawFragment() != null
                    || u.getRawAuthority().endsWith(":")) throw new IllegalArgumentException();
            return u;
        }
        static int port(URI u) { return u.getPort() >= 0 ? u.getPort() : (u.getScheme().equalsIgnoreCase("https") ? 443 : 80); }
        static String origin(URI u) {
            String scheme = u.getScheme().toLowerCase(Locale.ROOT);
            return scheme + "://" + u.getHost().toLowerCase(Locale.ROOT) +
                    (port(u) == (scheme.equals("https") ? 443 : 80) ? "" : ":" + port(u));
        }
        static String path(URI u) { return u.getRawPath().isEmpty() ? "/" : u.getRawPath(); }
        static String display(URI u) {
            String[] parts = path(u).split("/", -1);
            for (int i = 0; i < parts.length; i++) {
                String s = parts[i];
                if (ID.matcher(s).matches() || !s.matches("[A-Za-z0-9._~-]*")) parts[i] = "[redacted]";
            }
            String result = origin(u) + String.join("/", parts);
            return result.length() > 350 ? result.substring(0, 345) + "[...]" : result;
        }
        static boolean eligible(URI u, String method, int status) {
            String p = path(u);
            return (method.equals("GET") || method.equals("HEAD")) && status == 200
                    && u.getRawQuery() == null && u.getRawFragment() == null && u.getRawUserInfo() == null
                    && !p.contains("//") && !p.matches(".*/\\.{1,2}(/.*)?")
                    && display(u).equals(origin(u) + p)
                    && !u.getHost().contains("[") && !u.getHost().endsWith(".");
        }
    }
}
