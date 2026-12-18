package scopecheck;

import java.util.*;
import static scopecheck.Model.*;

/** All mutations happen on the Swing event thread. */
final class Ledger {
    static final int MAX_ROWS = 1000;
    static final int MAX_RUNS = 100;
    static final List<String> CHOICES = List.of("Unchecked","Expected behavior","Follow up","Inconclusive","Not applicable");
    record Case(String id, String risk, String signal, String check) {}
    static final List<Case> CASES = List.of(
        new Case("A01", "Broken Access Control", "CORS and access responses",
            "Compare the ordinary views of approved test roles using their own demo records. Each view should show only the intended data. CORS headers alone cannot verify authorization."),
        new Case("A02", "Security Misconfiguration", "Headers, file and directory indicators",
            "Review captured documents and downloads against their intended audience. Confirm any file indicator against the actual response and exclude placeholder pages or test data."),
        new Case("A03", "Software Supply Chain Failures", "Script sources and version labels",
            "Compare browser-loaded scripts and styles with expected providers. Record unfamiliar origins for review. Component provenance and build controls remain unverified."),
        new Case("A04", "Cryptographic Failures", "HTTP content, HSTS, mixed references",
            "Use the browser's security indicator on normal navigation. Expect secure delivery of private content and no certificate warnings. Storage encryption cannot be inferred."),
        new Case("A05", "Injection", "Manual review only",
            "Use ordinary names with punctuation in a test record. Expect literal display or a clear validation message and no interpreter errors. This does not exclude injection flaws."),
        new Case("A06", "Insecure Design", "Manual review only",
            "Walk a reversible demo workflow in the UI. Compare the review, cancellation and final states with the expected business rules. Cancelled work should stay cancelled."),
        new Case("A07", "Authentication Failures", "Cookies and optional JWT metadata",
            "Log out of a test account and refresh a private page using the browser. Expect sign-in or a public page. Confirm a cookie's purpose before escalating any attribute warning."),
        new Case("A08", "Software or Data Integrity Failures", "Integrity attribute hints",
            "Inspect the browser's resource information for stable cross-origin assets. Check for integrity enforcement or an equivalent trust decision. The response alone cannot establish update integrity."),
        new Case("A09", "Security Logging and Alerting Failures", "External signals only",
            "If the product advertises sign-in notifications, check delivery after your own normal test login. Mark internal logging and alert handling inconclusive without external evidence."),
        new Case("A10", "Mishandling of Exceptional Conditions", "Error trace indicators",
            "Review ordinary validation errors and captured failures. Expect a useful, non-sensitive message and a recoverable UI. Confirm trace indicators are actual diagnostics, outside examples or help content.")
    );
    record Run(Row before, Row after) {
        boolean matched(Note note) {
            if (!before.method().equals("GET") || before.status()!=200 || after.status()!=200 ||
                    !before.url().equals(after.url()) || !before.type().equals(after.type()) ||
                    before.type().equals("unknown") || note.level()!=Level.OBSERVED ||
                    !before.notes().contains(note) || !after.notes().contains(note)) return false;
            // Require equivalent policy summaries on the same response type. Never pair cookie heuristics.
            String field = switch (note.id()) {
                case "DOC-01" -> "CSP";
                case "DOC-03" -> "Framing";
                case "DOC-04" -> "Referrer-Policy";
                case "HDR-01" -> "X-Content-Type-Options";
                case "TLS-01" -> "Transport";
                case "TLS-02" -> "HSTS";
                case "CORS-01", "CORS-02", "CORS-03" -> "CORS";
                default -> "";
            };
            return before.policy().containsKey(field) && before.policy().get(field).equals(after.policy().get(field));
        }
        String compare() {
            StringBuilder b = new StringBuilder("Captured " + before.method() + " " + before.status() +
                    "   /   Active HEAD " + after.status() + "   /   " + after.time() + "\n" + after.url() + "\n");
            if (after.status() != 200) return b.append(after.state()).toString();
            b.append("Header summaries only. Differences can result from the method, session or time of capture.\n\n");
            Set<String> keys = new LinkedHashSet<>(before.policy().keySet());
            keys.addAll(after.policy().keySet());
            b.append("Content-Type    ").append(before.type()).append("   →   ").append(after.type()).append("\n");
            for (String k : keys) b.append(k).append("    ").append(before.policy().getOrDefault(k,"Unchecked"))
                    .append("   →   ").append(after.policy().getOrDefault(k,"Unchecked")).append("\n");
            b.append("\n");
            if (after.notes().isEmpty()) b.append("No observations from applicable HEAD checks.");
            for (Note n : after.notes()) b.append(n.level()).append("   /   ").append(n.title()).append("\n");
            return b.toString();
        }
    }
    record Snapshot(List<Row> captures, List<Run> runs, List<Finding> findings, Set<Finding> dismissed, Set<Finding> matched,
                    Set<String> visited, Set<String> links, Map<String,String> manual, long dropped, long evicted) {
        long covered() { return links.stream().filter(visited::contains).count(); }
        long count(Level level) { return findings.stream().filter(f -> f.note().level()==level && !dismissed.contains(f)).count(); }
        String stats() {
            return captures.size() + (captures.size()==1 ? " capture" : " captures") + "    ·    " +
                    runs.size() + (runs.size()==1 ? " active result" : " active results") + "    ·    " +
                    count(Level.OBSERVED) + " observed    ·    " + count(Level.REVIEW) + " to verify    ·    " +
                    count(Level.INFO) + " context    ·    " + dismissed.size() + " dismissed";
        }
    }

    private final LinkedHashMap<String,Row> captures = new LinkedHashMap<>();
    private final LinkedHashMap<String,Run> runs = new LinkedHashMap<>();
    private final Set<Finding> dismissed = new HashSet<>();
    final Map<String,String> manual = new LinkedHashMap<>();
    private long evicted;
    Ledger() { clear(); }
    void clear() {
        captures.clear(); runs.clear(); dismissed.clear(); evicted = 0;
        CASES.forEach(c -> manual.put(c.id(), CHOICES.get(0)));
    }
    void capture(Row row) {
        Row old = captures.remove(row.key());
        removeDismissals(old);
        captures.put(row.key(), row);
        if (captures.size() > MAX_ROWS) {
            removeDismissals(captures.remove(captures.keySet().iterator().next())); evicted++;
        }
    }
    void run(Run run) {
        Run old = runs.remove(run.after().url());
        if (old != null) removeDismissals(old.after());
        runs.put(run.after().url(),run);
        if (runs.size() > MAX_RUNS) {
            removeDismissals(runs.remove(runs.keySet().iterator().next()).after()); evicted++;
        }
    }
    private void removeDismissals(Row row) {
        if (row != null && !dismissed.isEmpty()) dismissed.removeIf(f -> f.row() == row);
    }
    void toggle(Finding f) { if (!dismissed.remove(f)) dismissed.add(f); }

    Snapshot snapshot(long dropped) {
        List<Row> rows = new ArrayList<>(captures.values());
        List<Run> checks = new ArrayList<>(runs.values());
        Collections.reverse(rows);
        Collections.reverse(checks);
        List<Finding> findings = new ArrayList<>();
        Set<String> visited = new HashSet<>(), links = new HashSet<>();
        Set<Finding> matched = new HashSet<>();
        for (var run : checks) for (Note n : run.after().notes()) {
            var f = new Finding(run.after(), n);
            findings.add(f);
            if (run.matched(n) && captures.get(run.before().key()) == run.before() &&
                    !dismissed.contains(new Finding(run.before(), n))) matched.add(f);
        }
        for (var row : rows) {
            if (row.method().equals("GET")) visited.add(row.url());
            links.addAll(row.links());
            for (Note n : row.notes()) findings.add(new Finding(row, n));
        }
        return new Snapshot(List.copyOf(rows),List.copyOf(checks),List.copyOf(findings),Set.copyOf(dismissed),Set.copyOf(matched),
                Set.copyOf(visited),Set.copyOf(links),Map.copyOf(manual),dropped,evicted);
    }
}
