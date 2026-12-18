package scopecheck;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;
import javax.swing.SwingUtilities;
import static scopecheck.ChecksTest.check;
import static scopecheck.Model.*;

final class SignalsTest {
    static final String ROOT="https://review.example.test/";
    static final String JS="application/javascript";
    static final Instant NOW=Instant.ofEpochSecond(1900000000L);
    static String segment(String text) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(text.getBytes(StandardCharsets.UTF_8));
    }
    static String synthetic(String header,String claims) {
        return "Bearer "+segment(header)+"."+segment(claims)+"."+segment("fixture");
    }
    static String bearer() {
        return synthetic("{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"SECRET-ID\"}",
                "{\"sub\":\"SECRET-USER\",\"privateField\":\"NEVER-PUBLISH\",\"exp\":1800000000,\"aud\":[\"private-aud\"]}");
    }
    static Row inspect(String url,String method,int status,String version,String body,TokenSummary token,String... headers) {
        Map<String,List<String>> values=new HashMap<>();
        for (String h:headers) {
            String[] parts=h.split(":",2);
            values.computeIfAbsent(parts[0],k->new ArrayList<>()).add(parts[1]);
        }
        Input input=new Input(Address.parse(url),method,status,Source.PASSIVE,values,"",body,"Sample",version,token);
        return new Audit(input).run(u->!u.contains("/excluded"));
    }
    static Row script(String url,String body) {
        return inspect(url,"GET",200,"HTTP/2",body,null,"content-type:"+JS);
    }
    static void exercise() throws Exception {
        TokenSummary token=TokenSummary.from(bearer(),NOW);
        check(token!=null && token.algorithm().equals("RS256"),"algorithm label");
        check(token.timing().equals("exp reached at review") && token.fields().equals("exp, aud, sub"),"review clock and fixed claim names");
        check(!token.toString().contains("SECRET") && !token.toString().contains("private"),"untrusted metadata excluded");
        String header="{\"alg\":\"CUSTOM-SECRET\",\"typ\":\"JWT\"}";
        TokenSummary other=TokenSummary.from(synthetic(header,"{\"iat\":1910000000}"),NOW);
        check(other.algorithm().equals("other") && other.timing().contains("iat ahead"),"unknown algorithm redacted");
        check(TokenSummary.from(synthetic(header,"{\"exp\":\"secret\"}"),NOW).timing().equals("exp not evaluated"),"invalid date");
        for (String malformed:List.of("Bearer opaque","Basic fixture","Bearer ..","Bearer a.b.c.d.e",
                synthetic(header,"{unquoted:true}"),synthetic(header,"[1,2]"),
                synthetic(header,"{\"exp\":1,\"exp\":2}"),synthetic(header,"{}{}"),
                synthetic("{\"alg\":\"RS256\"}","{\"ext\":2}"),synthetic(header,"{\"x\":"+"[".repeat(30)+"0"+"]".repeat(30)+"}"),
                "Bearer "+"s".repeat(9000))) {
            check(TokenSummary.from(malformed,NOW)==null,"invalid or unsupported JWT skipped");
        }

        Row access=inspect(ROOT+"profile?a=SECRET&%61=two&empty=&third","GET",403,"HTTP/1.1","",token);
        check(access.signals().size()==3 && access.notes().isEmpty(),"context stays separate");
        check(access.signals().get(0).summary().equals("3 distinct, 1 repeated, 2 empty"),"query shapes");
        check(!access.toString().contains("SECRET") && access.candidate()==null,"private query and bearer values discarded");
        check(inspect(ROOT,"GET",401,"HTTP/1.1","",null).signals().size()==1,"401 captured");
        check(inspect(ROOT,"GET",404,"HTTP/1.1","",null).signals().isEmpty(),"404 excluded");
        String both="transfer-encoding:chunked",len="content-length:12";
        check(inspect(ROOT,"GET",200,"HTTP/1.1","",null,both,len).signals().size()==1,"framing observation");
        check(inspect(ROOT,"GET",200,"HTTP/1.1","",null,len,"content-length:13").signals().size()==1,"different lengths");
        check(inspect(ROOT,"GET",200,"HTTP/1.1","",null,len,"content-length:012,12").signals().isEmpty(),"equivalent lengths");
        check(inspect(ROOT,"GET",200,"HTTP/2","",null,both,len).signals().isEmpty(),"ignore h2");
        check(inspect(ROOT,"HEAD",200,"HTTP/1.1","",null,both,len).signals().isEmpty(),"ignore HEAD");
        check(inspect(ROOT,"GET",304,"HTTP/1.1","",null,both,len).signals().isEmpty(),"ignore 304");
        check(inspect(ROOT,"CONNECT",200,"HTTP/1.1","",null,both,len).signals().isEmpty(),"ignore CONNECT");

        String body="/*! jQuery v3.7.1 | test */\nimport x from './ui.js?token=PRIVATE';\nimport '/excluded.js';\n"
                +"import 'https://external.example.test/mod.js';\nexport {bar} from './ui.js';\n"
                +"//# sourceMappingURL=PRIVATE.map";
        Row a=script(ROOT+"app.js",body);
        check(a.links().equals(Set.of(ROOT+"ui.js")),"scope and query stripping");
        check(a.signals().size()==3 && !a.toString().contains("PRIVATE"),"redacted script annotations");
        check(a.signals().get(0).summary().equals("3.7.1"),"banner version");
        check(script(ROOT+"part.js","const example = 'jQuery v0.1.2';").signals().size()==1,"ignore ordinary string");
        check(inspect(ROOT,"GET",200,"HTTP/1.1",body,null,"content-type:text/plain").signals().isEmpty(),"MIME gated");
        check(inspect(ROOT,"GET",404,"HTTP/1.1",body,null,"content-type:"+JS).signals().isEmpty(),"no script review on error");
        Ledger ledger=new Ledger(); ledger.capture(a); ledger.capture(access);
        ledger.capture(script("https://unrelated.example.test/other.js","/*! jQuery v3.1.1 */"));
        check(Signals.index(ledger.snapshot(0)).stream().noneMatch(i->i.signal().summary().contains("labels on origin")),"origin separation");
        ledger.capture(script(ROOT+"ui.js","/*! jQuery v3.6.1 */"));
        var details=Signals.index(ledger.snapshot(0));
        check(details.stream().filter(i->i.signal().summary().contains("2 labels on origin")).count()==2,"version drift");
        check(details.stream().anyMatch(i->i.signal().summary().contains("1 / 1 seen")),"capture coverage");
        String report=Report.html(ledger.snapshot(0),true);
        check(report.contains("alg RS256") && report.contains("Parameter shape"),"context report");
        for (String excluded:List.of("SECRET","NEVER-PUBLISH","PRIVATE","private-aud","review.example.test",bearer()))
            check(!report.contains(excluded),"sensitive field omitted");
        check(!Report.html(ledger.snapshot(0),true,true).contains("Bearer metadata"),"paired report excludes additional context");
        SwingUtilities.invokeAndWait(()->{
            Dashboard ui=new Dashboard(new Dashboard.Actions(){
                public void watch(boolean on){}
                public void loadMap(){}
                public void clear(){}
                public void send(Row row){throw new AssertionError("review sent traffic");}
            }, IntegrationTest.testUi());
            check(!ui.jwt.isSelected(),"opt-in JWT");
            ui.accept(access); ui.accept(a); ui.refresh(0);
            ui.group.setSelectedItem(Signals.JWT);
            check(ui.evidence.records.size()==1 && ui.evidence.selected().row()==access,"evidence filter");
            ui.locate.doClick();
            check(ui.pages.selected()==access,"navigate to capture");
            ui.jwt.doClick(); ui.reset();
            check(!ui.jwt.isSelected() && ui.evidence.records.isEmpty(),"clear summaries");
        });
    }
}
