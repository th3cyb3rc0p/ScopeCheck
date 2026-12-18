package scopecheck;

import burp.api.montoya.*;
import burp.api.montoya.core.BurpSuiteEdition;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.issues.*;
import burp.api.montoya.scanner.scancheck.PassiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import burp.api.montoya.http.handler.*;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.contextmenu.*;
import java.awt.Component;
import java.util.List;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import javax.swing.*;
import static scopecheck.Model.*;

/** All automatic work is read-only. The explicit HEAD action is independent of Burp Scanner. */
public final class ScopeCheck implements BurpExtension, PassiveScanCheck, HttpHandler, ContextMenuItemsProvider, Dashboard.Actions {
    private static final String NAME = "ScopeCheck – HTTP Security Review";
    private MontoyaApi api;
    private BurpTraffic traffic;
    private Dashboard ui;
    private Timer flush;
    private final ThreadPoolExecutor reader = worker("capture",8);
    private final ThreadPoolExecutor active = worker("HEAD",1);
    private volatile boolean watching = true, closed;
    private final AtomicBoolean busy = new AtomicBoolean(), loading = new AtomicBoolean();
    private final AtomicLong epoch = new AtomicLong(), skipped = new AtomicLong();
    private final BlockingQueue<Entry> pending = new ArrayBlockingQueue<>(1100);
    private long previousSkips;
    private record Entry(long generation, Row row) {}

    private static ThreadPoolExecutor worker(String name, int capacity) {
        return new ThreadPoolExecutor(1,1,30,TimeUnit.SECONDS,new ArrayBlockingQueue<>(capacity),
                r -> { Thread t = new Thread(r,"ScopeCheck "+name); t.setDaemon(true); return t; });
    }
    @Override public void initialize(MontoyaApi api) {
        api.extension().setName(NAME);
        if (api.burpSuite().version().edition() != BurpSuiteEdition.PROFESSIONAL) {
            api.logging().logToError("ScopeCheck requires Burp Suite Professional. No checks were registered.");
            return;
        }
        this.api=api;
        traffic=new BurpTraffic(api);
        Runnable build = () -> {
            ui = new Dashboard(this, api.userInterface());
            api.userInterface().applyThemeToComponent(ui);
            flush = new Timer(500, e -> drain());
            flush.start();
        };
        try {
            if (SwingUtilities.isEventDispatchThread()) build.run();
            else SwingUtilities.invokeAndWait(build);
        } catch (Exception ex) { throw new IllegalStateException("Could not create ScopeCheck interface",ex); }
        api.extension().registerUnloadingHandler(this::unload);
        api.userInterface().registerSuiteTab("ScopeCheck",ui);
        api.userInterface().registerContextMenuItemsProvider(this);
        api.scanner().registerPassiveScanCheck(this, ScanCheckType.PER_REQUEST);
        api.http().registerHttpHandler(this);
        api.logging().logToOutput("ScopeCheck ready. Set Burp target scope. Only a confirmed active HEAD action sends a request.");
    }
    private void unload() {
        closed=true; epoch.incrementAndGet(); reader.shutdownNow(); active.shutdownNow(); pending.clear();
        SwingUtilities.invokeLater(() -> { flush.stop(); ui.reset(); });
    }
    private boolean valid(long generation) { return !closed && epoch.get()==generation; }
    private void later(long generation, Runnable r) {
        SwingUtilities.invokeLater(() -> { if (valid(generation)) r.run(); });
    }
    private void drain() {
        boolean changed=false;
        for (int i=0;i<250;i++) {
            Entry item=pending.poll();
            if (item==null) break;
            if (valid(item.generation())) { ui.accept(item.row()); changed=true; }
        }
        long count=skipped.get();
        if (changed || count!=previousSkips) { ui.refresh(count); previousSkips=count; }
    }
    private void queue(long gen, Row row) {
        if (row!=null && valid(gen) && !pending.offer(new Entry(gen,row))) skipped.incrementAndGet();
    }
    @Override public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent request) {
        return RequestToBeSentAction.continueWith(request,request.annotations());
    }
    @Override public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived response) {
        long gen=epoch.get();
        try {
            // Scanner traffic is handled by doCheck. Leave all header and body extraction to the worker.
            if (!closed && watching && response.toolSource().isFromTool(ToolType.PROXY,ToolType.REPEATER)
                    && response.initiatingRequest().isInScope()) {
                reader.execute(() -> {
                    if (!valid(gen) || !watching) return;
                    try {
                        Input input=traffic.read(response.initiatingRequest(),response,Source.PASSIVE);
                        queue(gen,traffic.analyze(input));
                    } catch (RuntimeException ex) { skipped.incrementAndGet(); }
                });
            }
        } catch (RuntimeException ex) { skipped.incrementAndGet(); }
        return ResponseReceivedAction.continueWith(response,response.annotations());
    }

    @Override public String checkName() { return NAME; }

    /** Runs on Burp's passive audit scheduler. Only the supplied exchange is inspected. */
    @Override public AuditResult doCheck(HttpRequestResponse pair) {
        long gen=epoch.get();
        if (watching && valid(gen) && pair!=null && pair.hasResponse()) {
            try {
                Input input=traffic.read(pair.request(),pair.response(),Source.PASSIVE);
                Row row=traffic.analyze(input);
                if (row!=null && watching && valid(gen)) {
                    queue(gen,row);
                    String base=Address.origin(input.uri()) + Address.path(input.uri());
                    var issues=row.notes().stream().filter(n -> n.level()==Level.OBSERVED)
                            .map(n -> issue(pair,base,row,n)).toList();
                    return AuditResult.auditResult(issues);
                }
            } catch (RuntimeException ex) { skipped.incrementAndGet(); }
        }
        return AuditResult.auditResult(List.of());
    }

    private static AuditIssue issue(HttpRequestResponse pair, String base, Row row, Note note) {
        String detail = "<p>" + row.method() + " / HTTP " + row.status() + " / " + note.id()
                + "</p><p>" + Report.escape(note.evidence()) + "</p>";
        return AuditIssue.auditIssue("ScopeCheck · " + note.title(), detail, Report.escape(note.fix()), base,
                AuditIssueSeverity.INFORMATION, AuditIssueConfidence.FIRM,
                "This observation describes one HTTP response. Its impact depends on the application.",
                "Verify the intended browser and server policy before making changes.",
                AuditIssueSeverity.INFORMATION, List.of(pair));
    }

    @Override public ConsolidationAction consolidateIssues(AuditIssue previous, AuditIssue next) {
        if (previous.name().equals(next.name()) && previous.baseUrl().equals(next.baseUrl())
                && java.util.Objects.equals(previous.detail(),next.detail()))
            return ConsolidationAction.KEEP_EXISTING;
        return ConsolidationAction.KEEP_BOTH;
    }

    @Override public List<Component> provideMenuItems(ContextMenuEvent event) {
        var selected = event.selectedRequestResponses();
        if (selected.size()>1) return List.of();
        HttpRequestResponse pair = selected.isEmpty()
                ? event.messageEditorRequestResponse().map(MessageEditorHttpRequestResponse::requestResponse).orElse(null)
                : selected.get(0);
        if (pair==null || !pair.hasResponse() || !pair.request().isInScope()) return List.of();
        JMenuItem save = new JMenuItem("ScopeCheck · Review captured response");
        save.addActionListener(e -> selected(pair,false));
        try {
            if (!Address.eligible(Address.parse(pair.request().url()),pair.request().method(),pair.response().statusCode()))
                return List.of(save);
        } catch (IllegalArgumentException ignored) { return List.of(save); }
        JMenuItem run = new JMenuItem("ScopeCheck · Run active HEAD…");
        run.setEnabled(!busy.get());
        run.addActionListener(e -> selected(pair,true));
        return List.of(run,save);
    }

    private void selected(HttpRequestResponse pair, boolean check) {
        long gen=epoch.get();
        try {
            reader.execute(() -> {
                if (!valid(gen)) return;
                try {
                    Row r=traffic.analyze(traffic.read(pair.request(),pair.response(),Source.PASSIVE));
                    if (r==null) throw new IllegalArgumentException();
                    later(gen,() -> {
                        ui.accept(r); ui.refresh(skipped.get()); ui.pages.select(r.key());
                        ui.tabs.setSelectedIndex(0); ui.status.setText("Captured response reviewed. Select Findings for details.");
                        if (check) ui.confirm(r);
                    });
                } catch (RuntimeException ex) {
                    later(gen,() -> ui.status.setText("Capture unavailable. Check target scope and the original response."));
                }
            });
        } catch (RejectedExecutionException ex) { ui.status.setText("Capture queue full. Try again when the current import completes."); }
    }

    @Override public void loadMap() {
        if (closed || !loading.compareAndSet(false,true)) return;
        long gen=epoch.get();
        ui.load.setEnabled(false);
        ui.status.setText("Reading up to 1,000 in-scope responses already in Burp. No requests sent.");
        try {
            reader.execute(() -> {
                int n=0;
                try {
                    AtomicInteger admitted=new AtomicInteger();
                    var entries=api.siteMap().requestResponses(node -> valid(gen) && admitted.get()<Ledger.MAX_ROWS
                            && traffic.scoped(node.url()) && admitted.incrementAndGet()<=Ledger.MAX_ROWS);
                    for (var pair : entries) {
                        if (!valid(gen) || n>=Ledger.MAX_ROWS) break;
                        try {
                            if (!pair.hasResponse()) continue;
                            Row r=traffic.analyze(traffic.read(pair.request(),pair.response(),Source.PASSIVE));
                            if (r!=null) { queue(gen,r); n++; }
                        } catch (RuntimeException ex) { skipped.incrementAndGet(); }
                    }
                    String msg="Read "+n+" in-scope responses. Duplicate rows are combined. "+
                            (admitted.get()>=Ledger.MAX_ROWS ? "Site-map node limit reached." : "No requests sent.");
                    later(gen,() -> { drain(); ui.tabs.setSelectedIndex(0); ui.status.setText(msg); });
                } catch (RuntimeException ex) {
                    later(gen,() -> ui.status.setText("Could not read site map. Select a captured response in Burp to review it."));
                } finally {
                    later(gen,() -> { loading.set(false); ui.load.setEnabled(true); });
                }
            });
        } catch (RejectedExecutionException ex) {
            loading.set(false); ui.load.setEnabled(true); ui.status.setText("Queue full. Try importing again after live traffic slows.");
        }
    }
    @Override public void reviewJwt(boolean on) { traffic.reviewJwt(on); }
    @Override public void watch(boolean on) { watching=on; }
    @Override public void clear() {
        epoch.incrementAndGet(); reader.getQueue().clear(); pending.clear(); previousSkips=0; skipped.set(0);
        loading.set(false); ui.load.setEnabled(true); ui.reset();
    }
    @Override public void send(Row row) {
        if (closed || !busy.compareAndSet(false,true)) return;
        long gen=epoch.get();
        ui.busy(true);
        ui.status.setText("Checking one captured URL with HEAD through Burp…");
        active.execute(() -> {
            try {
                if (!valid(gen)) return;
                Row after=traffic.recheck(row);
                later(gen,() -> ui.completed(new Ledger.Run(row,after),skipped.get()));
            } catch (RuntimeException | LinkageError ex) {
                later(gen,() -> ui.status.setText("HEAD inconclusive. Check Burp version, scope, TLS, session rules and connectivity."));
            } finally {
                SwingUtilities.invokeLater(() -> { busy.set(false); if (!closed) ui.busy(false); });
            }
        });
    }
}
