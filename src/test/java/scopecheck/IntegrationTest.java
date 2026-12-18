package scopecheck;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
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
                check(wire.equals("HEAD /demo HTTP/1.1\r\nHost: 127.0.0.1:"+port+"\r\nUser-Agent: ScopeCheck/1.1.0\r\nAccept: */*\r\n\r\n"),"fresh wire format");
                yield request("HEAD",false);
            }
            case "requestOptions" -> options;
            default -> throw new AssertionError("Unexpected Montoya factory call "+m);
        });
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
        var extension=mock(Extension.class,(o,m,a)->{
            if(m.equals("registerUnloadingHandler")) unload.set((ExtensionUnloadingHandler)a[0]);
            return null;
        });
        var ui=mock(UserInterface.class,(o,m,a)->{
            if(m.equals("registerSuiteTab")) tab.set((Dashboard)a[1]);
            return null;
        });
        var log=mock(Logging.class,(o,m,a)->null);
        var api=mock(MontoyaApi.class,(o,m,a)->switch(m){
            case "scope" -> scope;
            case "http" -> http;
            case "extension" -> extension;
            case "userInterface" -> ui;
            case "siteMap" -> map;
            case "logging" -> log;
            default -> throw new AssertionError(m);
        });
        var plugin=new ScopeCheck();
        plugin.initialize(api);
        check(tab.get()!=null && unload.get()!=null,"tab and cleanup registered");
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
        Row after=bridge.recheck(before);
        check(after.status()==200 && after.source()==Source.ACTIVE && calls.get()==1,"one HEAD");
        check(received.get().equals("HEAD /demo false false false"),"no credential or origin forwarded");
        reply.set(302);
        Row redirect=bridge.recheck(before);
        check(redirect.status()==302 && redirect.notes().isEmpty() && calls.get()==2,"no redirects or fallbacks");
        inScope.set(false);
        check(bridge.read(original,response,Source.PASSIVE)==null,"capture scope");
        try { bridge.recheck(before); throw new AssertionError("stale scope"); }
        catch (IllegalStateException ignored) { check(calls.get()==2,"scope rechecked"); }
        SwingUtilities.invokeAndWait(()->{
            var event=mock(ContextMenuEvent.class,(o,m,a)->List.of(captured));
            check(plugin.provideMenuItems(event).isEmpty(),"no out-of-scope actions");
        });
    }
}
