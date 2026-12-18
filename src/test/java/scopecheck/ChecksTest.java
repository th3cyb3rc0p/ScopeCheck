package scopecheck;

import java.net.URI;
import java.util.*;
import javax.swing.SwingUtilities;
import static scopecheck.Model.*;

public final class ChecksTest {
    private static int checked;
    static void check(boolean passed, String message) {
        if (!passed) throw new AssertionError(message);
        checked++;
    }
    private static final String HOME = "https://shop.example.test/";
    private static final String[] GOOD = {"Content-Type: text/html; charset=utf-8", "Strict-Transport-Security: max-age=31536000; includeSubDomains",
            "X-Content-Type-Options: NoSniff", "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'",
            "Referrer-Policy: no-referrer","Permissions-Policy: camera=()", "Set-Cookie: session=deliberately-private; Secure; HttpOnly; SameSite=Lax"};
    private static Input input(String url, String method, int status, Source source, String body, String... fields) {
        var h=new HashMap<String,List<String>>();
        for (String f:fields) {
            String[] p=f.split(":",2);
            h.computeIfAbsent(p[0].toLowerCase(Locale.ROOT), k->new ArrayList<>()).add(p[1].strip());
        }
        return new Input(Address.parse(url),method,status,source,h,"https://client.example.test",body,"Fixture");
    }
    private static Row run(Input in) { return new Audit(in).run(s->!s.contains("/excluded")); }
    private static Row get(String url,int status,String body,String... headers) { return run(input(url,"GET",status,Source.PASSIVE,body,headers)); }
    private static Row simple(String... fields) { return get(HOME,200,"",fields); }
    private static boolean has(Row r, String id) { return r.notes().stream().anyMatch(n->n.id().equals(id)); }
    private static boolean any(Row r, String prefix) { return r.notes().stream().anyMatch(n->n.id().startsWith(prefix)); }
    private static boolean direct(Row r,String id) { return r.notes().stream().anyMatch(n->n.id().equals(id) && n.level()==Level.OBSERVED); }

    static void rules() {
        check(simple(GOOD).notes().isEmpty(),"hardened HTML should be quiet");
        check(direct(simple("Content-Type: text/html"),"DOC-01"),"missing CSP");
        check(direct(simple("Content-Type: text/html","Content-Security-Policy-Report-Only: default-src 'none'"),"DOC-01"),"report-only is not enforced");
        check(!has(simple("Content-Type: text/html","Content-Security-Policy: frame-ancestors 'self'"),"DOC-03"),"frame ancestors");
        check(!has(simple("Content-Type: text/html","X-Frame-Options: SAMEORIGIN"),"DOC-03"),"XFO");
        check(has(simple("Content-Type: text/html","Content-Security-Policy: frame-ancestors *","X-Frame-Options: DENY"),"DOC-03"),"CSP wildcard");
        check(!any(simple("Content-Type: application/json"),"DOC-"),"JSON is not a page");
        check(!any(simple("Content-Type: text/html","Content-Disposition: attachment"),"DOC-"),"download");
        for (int status : new int[]{101,204,205,301,302,304,401,403,404,500}) {
            check(get(HOME,status,"","Content-Type: text/html").notes().isEmpty(),"no generic missing-header alert on "+status);
        }
        check(!any(run(input(HOME,"OPTIONS",200,Source.PASSIVE,"","Content-Type: text/html")),"DOC-"),"OPTIONS");
        check(!has(simple("Strict-Transport-Security: max-age = \"60\"; includeSubDomains"),"TLS-02"),"quoted HSTS");
        check(has(simple("Strict-Transport-Security: max-age=000"),"TLS-02"),"disabled HSTS");
        check(has(simple("Strict-Transport-Security: max-age=bogus"),"TLS-02"),"invalid HSTS");
        check(!has(get("https://127.0.0.1/",200,""),"TLS-02"),"IPv4 HSTS");
        check(!has(get("https://[::1]/",200,""),"TLS-02"),"IPv6 HSTS");
        check(has(get("http://shop.example.test/",200,""),"TLS-01"),"HTTP response");
        check(!has(get("http://shop.example.test/",301,""),"TLS-01"),"HTTP redirect");
        check(!any(simple(GOOD),"CORS-"),"no CORS signal when absent");
        check(!direct(simple("Access-Control-Allow-Origin: *"),"CORS-02"),"public CORS is context only");
        Row conflict=simple("Access-Control-Allow-Origin: *","Access-Control-Allow-Credentials: true");
        check(direct(conflict,"CORS-02") && conflict.notes().toString().contains("block credentialed"),"wildcard plus credentials");
        check(has(simple("Access-Control-Allow-Origin: null"),"CORS-03"),"null origin");
        check(has(simple("Access-Control-Allow-Origin: *","Access-Control-Allow-Origin: *"),"CORS-01"),"duplicate ACAO");
        Row matched=simple("Access-Control-Allow-Origin: https://client.example.test","Access-Control-Allow-Credentials: true","Vary: encoding, ORIGIN");
        check(has(matched,"CORS-04") && !direct(matched,"CORS-04") && !has(matched,"CORS-05"),"one match does not imply reflection");
        check(!has(simple("Access-Control-Allow-Origin: https://client.example.test","Vary: *"),"CORS-05"),"vary wildcard");
        check(!has(simple("Access-Control-Allow-Origin: https://client.example.test","Cache-Control: private, no-store"),"CORS-05"),"unshared response");
        check(!any(simple("Set-Cookie: session=x; Max-Age=0"),"CK-"),"deleted cookie");
        check(!any(simple("Set-Cookie: session=x; Expires=Thu, 01 Jan 1970 00:00:00 GMT"),"CK-"),"expired cookie");
        check(!any(simple("Set-Cookie: session=x; Expires=Thu, 01-Jan-1970 00:00:00 GMT"),"CK-"),"expired cookie with hyphens");
        check(!any(simple("Set-Cookie: theme=bright; Secure; SameSite=Lax"),"CK-"),"script-readable preference");
        Row cookie=simple("Set-Cookie: session=privatevalue; SameSite=None");
        check(has(cookie,"CK-01") && has(cookie,"CK-02") && has(cookie,"CK-04"),"cookie flags");
        check(!direct(cookie,"CK-02") && !cookie.toString().contains("privatevalue"),"cookie name is heuristic and values discarded");
        check(has(simple("Set-Cookie: __Host-ab=foo; Domain=example.test; Secure; Path=/"),"CK-05"),"prefix");
        check(!has(simple("Set-Cookie: __Host-ab=foo; SameSite=Lax; Secure; Path=/"),"CK-05"),"valid prefix");
        Row good=get(HOME,200,"<html><head><script src='https://assets.example.test/x.js' integrity='sha384-example'></script></head></html>",GOOD);
        check(has(good,"DEP-01") && !has(good,"SRI-01"),"SRI present");
        check(!has(get(HOME,200,"<script src='/own.js'></script>",GOOD),"SRI-01"),"same-origin script");
        Row script=get(HOME,200,"<script src='http://assets.example.test/x.js'></script>",GOOD);
        check(has(script,"SRI-01") && has(script,"TLS-03") && !direct(script,"SRI-01"),"third-party script");
        String env="APP_NAME=fixture\nAPP_THEME=dark\n";
        check(!has(get(HOME+".env",403,env,"Content-Type: text/plain"),"FILE-01"),"forbidden file");
        check(!has(get(HOME+".env",200,env,"Content-Type: text/html"),"FILE-01"),"HTML fallback");
        check(!has(get(HOME+".env",200,"Welcome to our app","Content-Type: text/plain"),"FILE-01"),"soft 404");
        check(!has(get(HOME+"note",200,env,"Content-Type: text/plain"),"FILE-01"),"ordinary text");
        Row hint=get(HOME+".env",200,env,"Content-Type: text/plain");
        check(has(hint,"FILE-01") && !direct(hint,"FILE-01") && !hint.toString().contains("APP_NAME"),"tentative exposure, no contents retained");
        check(has(get(HOME,200,"<h1>Index of /</h1><a href='../'>Parent Directory</a>",GOOD),"FILE-02"),"directory indication");
        check(!has(get(HOME,200,"<h1>Index of /</h1>",GOOD),"FILE-02"),"unrelated heading");
        String trace="Traceback (most recent call last):\n  demo";
        check(has(get(HOME,500,trace),"ERR-01") && !has(get(HOME,200,trace),"ERR-01"),"sensitive errors only on error responses");
        for(int status:new int[]{301,403,405,500,501})
            check(run(input(HOME,"HEAD",status,Source.ACTIVE,"","Content-Type: text/html")).notes().isEmpty(),"inconclusive HEAD "+status);
    }

    static void model() {
        Row a=get(HOME,200,"<a href='/catalog?q=PRIVATE'>One</a><a href='/catalog#hash'>Duplicate</a><a href='https://elsewhere.test/'>Other</a><a href='/excluded'>No</a>",GOOD);
        check(a.links().equals(Set.of(HOME+"catalog")),"links normalized and filtered "+a.links());
        Row b=get(HOME+"catalog?token=PRIVATE",200,"","Content-Type: text/html");
        check(!b.toString().contains("PRIVATE") && b.candidate()==null,"query exclusion");
        check(a.candidate()!=null,"eligible capture");
        for (String path:List.of("key?x=a","a/../b","%41","./abc","12345678","a//b","f;abc","file/0123456789abcdef0123456789abcdef"))
            check(!Address.eligible(Address.parse(HOME+path),"GET",200),"reject "+path);
        check(!Address.eligible(URI.create(HOME),"POST",200),"POST");
        check(!Address.eligible(URI.create(HOME),"GET",404),"failure");
        for (String url:List.of("https://user:password@example.test/","file:///demo","https://a:99999/","https://a/\r\n","https://a/#frag")) {
            try { Address.parse(url); throw new AssertionError(url); } catch (IllegalArgumentException ex) { check(true,"URI"); }
        }
        Ledger ledger=new Ledger(); ledger.capture(a); ledger.capture(b); ledger.capture(b);
        var data=ledger.snapshot(0);
        check(data.captures().size()==2 && data.covered()==1,"dedup and coverage");
        ledger.toggle(data.findings().get(0));
        check(ledger.snapshot(0).dismissed().size()==1,"dismissal");
        ledger.manual.put("A05","Follow up");
        String masked=Report.html(ledger.snapshot(0),true);
        check(!masked.contains("example.test") && !masked.contains("PRIVATE") && !masked.contains("deliberately-private"),"masked report");
        check(masked.contains("Follow up") && masked.contains("A10") && masked.contains("A01"),"manual outcomes");
        check(!masked.contains(data.findings().get(0).note().title()),"dismissed report entry excluded");
        check(Report.html(ledger.snapshot(0),false).contains(HOME) && !Report.html(ledger.snapshot(0),false).contains("PRIVATE"),"query omission");
        ledger.capture(b);
        check(ledger.snapshot(0).dismissed().isEmpty(),"new evidence does not inherit dismissal");
        Row doc=simple("Content-Type: text/html","Set-Cookie: session=fixture");
        Row head=run(input(HOME,"HEAD",200,Source.ACTIVE,"","Content-Type: text/html","Set-Cookie: session=fixture"));
        ledger.capture(doc); ledger.run(new Ledger.Run(doc,head));
        String paired=Report.html(ledger.snapshot(0),true,true);
        check(paired.contains("4 matched observations") && !paired.contains("CK-01") && !paired.contains("CK-02"),"paired report filter");
        check(!paired.contains("example.test") && !paired.contains("PRIVATE"),"paired report privacy");
        ledger.clear();
        check(ledger.snapshot(0).captures().isEmpty() && ledger.manual.get("A05").equals("Unchecked"),"clear");
        for (int i=0;i<=Ledger.MAX_ROWS;i++) ledger.capture(get(HOME+"item"+i,200,"",GOOD));
        check(ledger.snapshot(0).evicted()==1 && ledger.snapshot(0).captures().size()==Ledger.MAX_ROWS,"bounded ledger");
    }
    static void ui() {
        var ui=new Dashboard(new Dashboard.Actions() {
            public void send(Row row){throw new AssertionError("automatic network");}
            public void watch(boolean on){}
            public void loadMap(){}
            public void clear(){}
        });
        check(!ui.active.isEnabled() && ui.cases.table.getRowCount()==10,"empty state");
        Row a=simple("Content-Type: text/html","Set-Cookie: session=fixture");
        ui.accept(a); ui.refresh(0);
        check(ui.active.isEnabled() && ui.notes.records.stream().allMatch(f -> f.note().level()==Level.OBSERVED),"conservative default");
        ui.kind.setSelectedIndex(1);
        check(ui.notes.records.size()==1 && ui.notes.selected().note().id().equals("CK-02"),"unverified separate");
        ui.dismiss.doClick(); check(ui.notes.records.isEmpty(),"dismiss from UI");
        ui.kind.setSelectedIndex(4); ui.dismiss.doClick(); ui.kind.setSelectedIndex(1);
        check(ui.notes.records.size()==1,"restore from UI");
        ui.filter.setText("nothinghere"); check(ui.notes.records.isEmpty(),"search");
        ui.outcome.setSelectedIndex(2);
        check(ui.cases.table.getValueAt(0,3).equals("Follow up"),"manual outcome");
        ui.completed(new Ledger.Run(a,run(input(HOME,"HEAD",200,Source.ACTIVE,"",GOOD))),0);
        check(ui.tabs.getSelectedIndex()==1 && ui.runs.detail.getText().contains("Absent   →   Enforcing"),"active comparison");
        ui.filter.setText(""); ui.source.setSelectedIndex(3); ui.kind.setSelectedIndex(0);
        check(ui.notes.records.isEmpty(),"baseline and active differing observations excluded");
        Row again=run(input(HOME,"HEAD",200,Source.ACTIVE,"","Content-Type: text/html","Set-Cookie: session=fixture"));
        ui.completed(new Ledger.Run(a,again),0);
        check(ui.notes.records.size()==4 && ui.notes.records.stream().noneMatch(f->f.note().id().startsWith("CK-")),"matching HTTP policies only");
        check(ui.notes.detail.getText().contains("same observation"),"matched explanation");
        var json=run(input(HOME,"HEAD",200,Source.ACTIVE,"","Content-Type: application/json"));
        ui.completed(new Ledger.Run(a,json),0);
        check(ui.notes.records.isEmpty(),"mismatched media types excluded");
        ui.completed(new Ledger.Run(a,again),0);
        ui.accept(simple("Content-Type: text/html")); ui.refresh(0);
        check(ui.notes.records.isEmpty(),"newer baseline invalidates previous comparison");
        ui.reset(); check(ui.runs.records.isEmpty() && ui.cases.table.getValueAt(0,3).equals("Unchecked"),"clear UI");
    }
    public static void main(String[] args) throws Exception {
        rules(); model(); SwingUtilities.invokeAndWait(ChecksTest::ui);
        SignalsTest.exercise(); IntegrationTest.exercise();
        System.out.println("PASS   "+checked+" assertions across policy rules, privacy, UI and Montoya integration");
    }
}
