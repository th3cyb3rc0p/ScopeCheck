package scopecheck;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.burpsuite.BurpSuite;
import burp.api.montoya.core.*;
import burp.api.montoya.http.handler.*;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.Scanner;
import burp.api.montoya.scanner.audit.issues.*;
import burp.api.montoya.scanner.scancheck.*;
import burp.api.montoya.ui.editor.*;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import burp.api.montoya.extension.*;
import burp.api.montoya.http.*;
import burp.api.montoya.http.message.*;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.internal.*;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.scope.Scope;
import burp.api.montoya.sitemap.*;
import burp.api.montoya.ui.UserInterface;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import com.sun.net.httpserver.HttpServer;
import java.lang.reflect.Proxy;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.atomic.*;
import javax.swing.SwingUtilities;
import static scopecheck.ChecksTest.check;
import static scopecheck.Model.*;

/** Montoya doubles exercise the production adapter, with a real server restricted to loopback. */
final class IntegrationTest {
    private interface Stub { Object call(Object self,String method,Object[] args) throws Exception; }
    private static <T> T mock(Class<T> type,Stub impl) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(),new Class<?>[]{type},
                (o,m,a)->impl.call(o,m.getName(),a==null ? new Object[0] : a)));
    }
    private static HttpHeader header(String key,String value) {
        return mock(HttpHeader.class,(o,m,a)->m.equals("name") ? key : value);
    }
    private static ByteArray bytes(byte[] b) {
        return mock(ByteArray.class,(o,m,a)->switch(m){
            case "length" -> b.length;
            case "getBytes" -> b;
            case "subArray" -> bytes(Arrays.copyOfRange(b,(int)a[0],(int)a[1]));
            default -> null;
        });
    }
    private static RawEditor editor(Object[] options) {
        if (!Set.of((EditorOptions[])options[0]).containsAll(Set.of(EditorOptions.READ_ONLY,EditorOptions.WRAP_LINES)))
            throw new AssertionError("expected wrapped read-only editor");
        var panel = new javax.swing.JPanel();
        var content = new AtomicReference<ByteArray>();
        return mock(RawEditor.class,(o,m,a)->switch(m) {
            case "uiComponent" -> panel;
            case "setContents" -> { content.set((ByteArray)a[0]); yield null; }
            case "getContents" -> content.get();
            case "setCaretPosition" -> null;
            default -> throw new AssertionError(m);
        });
    }
    static UserInterface testUi() {
        return mock(UserInterface.class,(o,m,a)->editor(a));
    }
    static String text(RawEditor editor) {
        return new String(editor.getContents().getBytes(), StandardCharsets.UTF_8);
    }
    private static AuditIssue issue(Object[] args) {
        return mock(AuditIssue.class,(o,m,a)->switch(m) {
            case "name" -> args[0];
            case "detail" -> args[1];
            case "remediation" -> args[2];
            case "baseUrl" -> args[3];
            case "severity" -> args[4];
            case "confidence" -> args[5];
            case "requestResponses" -> args[9];
            default -> throw new AssertionError(m);
        });
    }
    private static HttpResponse response(int status,List<HttpHeader> headers,String body) {
        return mock(HttpResponse.class,(o,m,a)->switch(m) {
            case "statusCode" -> (short)status;
            case "headers" -> headers;
            case "body" -> bytes(body.getBytes(StandardCharsets.UTF_8));
            default -> null;
        });
    }
    private static HttpRequestResponse pair(HttpRequest q,HttpResponse r) {
        return mock(HttpRequestResponse.class,(o,m,a)->switch(m) {
            case "request" -> q;
            case "response" -> r;
            case "hasResponse" -> r!=null;
            default -> null;
        });
    }

    private final AtomicBoolean inScope=new AtomicBoolean(true);
    private final AtomicInteger calls=new AtomicInteger(), reply=new AtomicInteger(200);
    private final AtomicReference<String> received=new AtomicReference<>("");
    private final AtomicReference<Dashboard> tab=new AtomicReference<>();
    private final AtomicReference<ExtensionUnloadingHandler> unload=new AtomicReference<>();
    private String url;
    private HttpService service;
    private boolean secureOption, neverRedirect, bounded;
    private String wire;
    private HttpRequest request(String method, boolean authenticated) {
        return mock(HttpRequest.class,(o,m,a)->switch(m) {
            case "url" -> url;
            case "httpService" -> service;
            case "method" -> method;
            case "isInScope" -> inScope.get();
            case "hasHeader" -> authenticated && Set.of("Cookie","Authorization","Origin").contains(a[0]);
            case "headerValue" -> !authenticated ? null : a[0].equals("Origin") ? "https://client.example.test" :
                    a[0].equals("Authorization") ? SignalsTest.bearer() : null;
            default -> null;
        });
    }

    static void exercise() throws Exception {
        HttpServer server=HttpServer.create(new InetSocketAddress("127.0.0.1",0),0);
        MontoyaObjectFactory old=ObjectFactoryLocator.FACTORY;
        IntegrationTest test=new IntegrationTest();
        try {
            test.execute(server);
        } finally {
            if (test.unload.get()!=null) test.unload.get().extensionUnloaded();
            SwingUtilities.invokeAndWait(()->{});
            server.stop(0);
            ObjectFactoryLocator.FACTORY=old;
        }
    }
    private void execute(HttpServer server) throws Exception {
        int port=server.getAddress().getPort();
        url="http://127.0.0.1:"+port+"/demo";
        server.createContext("/",exchange -> {
            calls.incrementAndGet();
            var h=exchange.getRequestHeaders();
            received.set(exchange.getRequestMethod()+" "+exchange.getRequestURI()+" "+
                    h.containsKey("Cookie")+" "+h.containsKey("Authorization")+" "+h.containsKey("Origin"));
            exchange.getResponseHeaders().set("Content-Type","text/html");
            if (reply.get()==302) exchange.getResponseHeaders().set("Location","/unvisited");
            exchange.sendResponseHeaders(reply.get(),-1);
            exchange.close();
        });
        server.start();
        service=mock(HttpService.class,(o,m,a)->switch(m) {
            case "secure" -> false;
            case "host" -> "127.0.0.1";
            case "port" -> port;
            default -> null;
        });
        var options = mock(RequestOptions.class,(o,m,a)->{
            switch(m) {
                case "withUpstreamTLSVerification" -> secureOption=true;
                case "withRedirectionMode" -> neverRedirect=a[0]==RedirectionMode.NEVER;
                case "withResponseTimeout" -> bounded=(long)a[0]==8000;
                default -> throw new AssertionError(m);
            }
            return o;
        });
        ObjectFactoryLocator.FACTORY=mock(MontoyaObjectFactory.class,(o,m,a)->switch(m) {
            case "httpService" -> { check(a[0].equals("127.0.0.1") && (int)a[1]==port && !(boolean)a[2],"exact loopback service"); yield service; }
            case "httpRequest" -> {
                wire=(String)a[1];
                check(wire.equals("HEAD /demo HTTP/1.1\r\nHost: 127.0.0.1:"+port+"\r\nUser-Agent: ScopeCheck/1.1.1\r\nAccept: */*\r\n\r\n"),"fresh wire format");
                yield request("HEAD",false);
            }
            case "requestOptions" -> options;
            case "byteArray" -> bytes((byte[])a[0]);
            case "auditIssue" -> issue(a);
            case "auditResult" -> mock(AuditResult.class,(obj,method,args)->a[0]);
            case "responseResult" -> mock(ResponseReceivedAction.class,(obj,method,args)->a[0]);
            default -> throw new AssertionError("Unexpected Montoya factory call "+m);
        });
        SwingUtilities.invokeAndWait(ChecksTest::ui);
        SignalsTest.exercise();
        Scope scope=mock(Scope.class,(o,m,a)->inScope.get() && ((String)a[0]).startsWith("http://127.0.0.1:"+port+"/"));
        HttpRequest original=request("GET",true);
        var response=response(200,List.of(header("Content-Type","text/html")),"<a href='/unvisited'>Another</a>");
        var captured=pair(original,response);
        var node=mock(SiteMapNode.class,(o,m,a)->url);
        var map=mock(SiteMap.class,(o,m,a)->((SiteMapFilter)a[0]).matches(node) ? List.of(captured) : List.of());
        Http http=mock(Http.class,(o,m,a)->{
            if (m.equals("registerHttpHandler")) return null;
            if (!m.equals("sendRequest")) throw new AssertionError(m);
            check(secureOption && bounded && neverRedirect && a[1]==options,"request options");
            HttpURLConnection c=(HttpURLConnection)new URI(url).toURL().openConnection(java.net.Proxy.NO_PROXY);
            c.setInstanceFollowRedirects(false);
            c.setRequestMethod(wire.split(" ")[0]); c.setReadTimeout(2000); c.setConnectTimeout(2000);
            try {
                return pair((HttpRequest)a[0],response(c.getResponseCode(),List.of(header("Content-Type",c.getContentType())),""));
            } finally { c.disconnect(); }
        });
        var name=new AtomicReference<String>();
        var extension=mock(Extension.class,(o,m,a)->{
            if (m.equals("setName")) name.set((String)a[0]);
            if(m.equals("registerUnloadingHandler")) unload.set((ExtensionUnloadingHandler)a[0]);
            return null;
        });
        var editorCount=new AtomicInteger();
        var ui=mock(UserInterface.class,(o,m,a)->{
            if(m.equals("createRawEditor")) { editorCount.incrementAndGet(); return editor(a); }
            if(m.equals("registerSuiteTab")) tab.set((Dashboard)a[1]);
            return null;
        });
        var log=mock(Logging.class,(o,m,a)->null);
        var registered=new AtomicReference<PassiveScanCheck>();
        var scanner=mock(Scanner.class,(o,m,a)->{
            check(m.equals("registerPassiveScanCheck") && a[1]==ScanCheckType.PER_REQUEST,"passive scheduler");
            registered.set((PassiveScanCheck)a[0]);
            return null;
        });
        var edition=new AtomicReference<>(BurpSuiteEdition.COMMUNITY_EDITION);
        var version=mock(Version.class,(o,m,a)->edition.get());
        var suite=mock(BurpSuite.class,(o,m,a)->version);
        var api=mock(MontoyaApi.class,(o,m,a)->switch(m){
            case "burpSuite" -> suite;
            case "scanner" -> scanner;
            case "scope" -> scope;
            case "http" -> http;
            case "extension" -> extension;
            case "userInterface" -> ui;
            case "siteMap" -> map;
            case "logging" -> log;
            default -> throw new AssertionError(m);
        });
        new ScopeCheck().initialize(api);
        check(registered.get()==null && tab.get()==null && unload.get()==null,"Professional only");
        edition.set(BurpSuiteEdition.PROFESSIONAL);
        var plugin=new ScopeCheck();
        plugin.initialize(api);
        check(tab.get()!=null && unload.get()!=null,"tab and cleanup registered");
        check(editorCount.get()==5,"one Burp raw editor for each detail pane");
        check(registered.get()==plugin && name.get().equals("ScopeCheck – HTTP Security Review")
                && name.get().equals(registered.get().checkName()),"descriptive extension and scan check names");
        SwingUtilities.invokeAndWait(()->{
            var event=mock(ContextMenuEvent.class,(o,m,a)->List.of(captured));
            check(plugin.provideMenuItems(event).size()==2,"eligible menu");
            tab.get().load.doClick();
        });
        AtomicReference<Row> selected=new AtomicReference<>();
        long end=System.nanoTime()+4_000_000_000L;
        while (selected.get()==null && System.nanoTime()<end) {
            SwingUtilities.invokeAndWait(()->selected.set(tab.get().pages.selected()));
            if (selected.get()==null) Thread.sleep(25);
        }
        Row before=selected.get();
        check(before!=null && before.links().size()==1 && calls.get()==0,"site map is offline");
        var bridge=new BurpTraffic(api);
        check(bridge.read(original,response,Source.PASSIVE).token()==null,"no default bearer processing");
        bridge.reviewJwt(true);
        var reviewed=bridge.read(original,response,Source.PASSIVE);
        check(reviewed.token()!=null && !reviewed.toString().contains("SECRET"),"opt-in summaries");
        check(bridge.read(original,response,Source.ACTIVE).token()==null,"active JWT excluded");
        var js=bridge.read(original,response(200,List.of(header("Content-Type","application/javascript")),"/*! jQuery v3.7.1 */"),Source.PASSIVE);
        check(bridge.analyze(js).signals().stream().anyMatch(s->s.summary().equals("3.7.1")),"javascript MIME capture");
        var encoded=bridge.read(original,response(200,List.of(header("Content-Encoding","gzip")),"ignored"),Source.PASSIVE);
        check(encoded.sample().isEmpty(),"encoded body skipped");
        var big=bridge.read(original,response(200,List.of(header("Content-Type","text/plain")),"X".repeat(100000)),Source.PASSIVE);
        check(big.sample().length()==65536,"sample bounded");
        check(bridge.read(request("get!",false),response,Source.PASSIVE).method().equals("OTHER"),"invalid method");
        passive(registered.get(),plugin,original,response);
        Row after=bridge.recheck(before);
        check(after.status()==200 && after.source()==Source.ACTIVE && calls.get()==1,"one HEAD");
        check(received.get().equals("HEAD /demo false false false"),"no credential or origin forwarded");
        reply.set(302);
        Row redirect=bridge.recheck(before);
        check(redirect.status()==302 && redirect.notes().isEmpty() && calls.get()==2,"no redirects or fallbacks");
        inScope.set(false);
        check(bridge.read(original,response,Source.PASSIVE)==null,"capture scope");
        check(registered.get().doCheck(captured).auditIssues().isEmpty(),"scanner scope");
        try { bridge.recheck(before); throw new AssertionError("stale scope"); }
        catch (IllegalStateException ignored) { check(calls.get()==2,"scope rechecked"); }
        SwingUtilities.invokeAndWait(()->{
            var event=mock(ContextMenuEvent.class,(o,m,a)->List.of(captured));
            check(plugin.provideMenuItems(event).isEmpty(),"no out-of-scope actions");
        });
    }

    private void passive(PassiveScanCheck scan,ScopeCheck plugin,HttpRequest q,HttpResponse r) throws Exception {
        var captured=pair(q,r);
        check(scan.doCheck(pair(q,null)).auditIssues().isEmpty(),"missing response");
        plugin.watch(false);
        check(scan.doCheck(captured).auditIssues().isEmpty(),"pause passive audit");
        plugin.watch(true);
        String originalUrl=url;
        url += "?test=NEVER-PUBLISH";
        var withContext=pair(q,response(200,List.of(header("Content-Type","text/html"),
                header("Access-Control-Allow-Origin","*"),header("Set-Cookie","session=COOKIE-VALUE")),
                "<script src='https://cdn.example.test/js'></script>"));
        var issues=scan.doCheck(withContext).auditIssues();
        check(issues.size()==5 && issues.stream().allMatch(i->i.severity()==AuditIssueSeverity.INFORMATION
                && i.confidence()==AuditIssueConfidence.FIRM && i.requestResponses().get(0)==withContext),
                "only direct informational issues include original evidence");
        check(issues.stream().allMatch(i->i.baseUrl().equals(originalUrl) && !i.detail().contains("NEVER-PUBLISH")
                && !i.detail().contains("COOKIE-VALUE") && !i.detail().contains("CK-02") && !i.detail().contains("SRI-01")
                && !i.detail().contains("CORS-02") && !i.remediation().isBlank()), "omit query, cookie values and hints");
        var repeated=scan.doCheck(withContext).auditIssues();
        check(scan.consolidateIssues(issues.get(0),repeated.get(0))==ConsolidationAction.KEEP_EXISTING,"deduplicate");
        check(scan.consolidateIssues(issues.get(0),issues.get(1))==ConsolidationAction.KEEP_BOTH,"distinct observations");
        url=originalUrl+"/other";
        var different=scan.doCheck(withContext).auditIssues();
        check(scan.consolidateIssues(issues.get(0),different.get(0))==ConsolidationAction.KEEP_BOTH,"different paths");
        url=originalUrl;
        var copy=new CountDownLatch(1);
        var thread=new AtomicReference<Thread>();
        var tool=new AtomicReference<>(ToolType.SCANNER);
        var source=mock(ToolSource.class,(o,m,a)->Arrays.asList((ToolType[])a[0]).contains(tool.get()));
        var received=mock(HttpResponseReceived.class,(o,m,a)->switch(m) {
            case "toolSource" -> source;
            case "initiatingRequest" -> q;
            case "headers" -> r.headers();
            case "body" -> { thread.set(Thread.currentThread()); copy.countDown(); yield r.body(); }
            case "statusCode" -> r.statusCode();
            default -> null;
        });
        plugin.handleHttpResponseReceived(received);
        check(!copy.await(100,TimeUnit.MILLISECONDS),"scanner traffic is not read by the live handler");
        tool.set(ToolType.PROXY);
        plugin.handleHttpResponseReceived(received);
        check(copy.await(3,TimeUnit.SECONDS) && thread.get()!=Thread.currentThread()
                && thread.get().getName().equals("ScopeCheck capture"),"body copied by worker");
        check(calls.get()==0,"passive checks made no requests");
    }
}
