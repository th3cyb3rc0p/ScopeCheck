package scopecheck;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import static scopecheck.Model.*;

/** Fixed labels and bounded counts. References are resolved locally and never requested. */
final class Signals {
    static final String JS="JavaScript", JWT="JWT", PARAMS="Query", HTTP="HTTP framing", ACCESS="Access";
    record Signal(String group,String name,String summary,String meaning) {}
    record Item(Row row,Signal signal) {
        String key() { return row.key()+"|"+signal.group()+"|"+signal.name(); }
        String detail() {
            return signal.group()+"   /   "+signal.name()+"\n"+row.method()+"   "+row.label()+"   /   HTTP "+row.status()
                    +"\n\n"+signal.summary()+"\n\n"+signal.meaning();
        }
    }
    record Result(List<Signal> entries, Set<String> links) {}
    private static final Set<String> SCRIPT_TYPES=Set.of("text/javascript","application/javascript","text/ecmascript",
            "application/ecmascript","application/x-javascript");
    private static final Pattern BANNER=Pattern.compile(
            "(?im)^[ \\t]{0,12}(?:/\\*[!*]?|//|\\*)[ \\t]{0,12}(jquery(?: javascript library)?|bootstrap|lodash|vue(?:\\.js)?|angularjs|react)[ \\t]{1,6}v?([0-9]{1,4}\\.[0-9]{1,4}\\.[0-9]{1,4})(?=[ \\t\\r\\n*|]|$)");
    private static final Pattern ES_MODULE=Pattern.compile(
            "(?m)^[ \\t]{0,40}(?:import|export)[ \\t]{0,12}(?:[^;\\n\\r'\"]{1,240}\\bfrom[ \\t]{0,12})?['\"]((?:\\./|\\.\\./|/)[^'\"\\r\\n\\s]{1,512})['\"]");
    private static final Pattern SOURCE_MAP=Pattern.compile("(?m)^[ \\t]{0,12}//[#@][ \\t]{0,10}sourceMappingURL[ \\t]{0,4}=[ \\t]{0,10}\\S");
    private final List<Signal> entries=new ArrayList<>();
    private final Set<String> links=new HashSet<>();
    private final Input in;
    private Signals(Input in) {this.in=in;}

    static Result review(Input in,Predicate<String> scoped) {
        if (in.source()!=Source.PASSIVE) return new Result(List.of(),Set.of());
        var s=new Signals(in);
        if (in.uri().getRawQuery()!=null) s.query();
        if (in.token()!=null) s.token();
        if (in.status()==401 || in.status()==403)
            s.add(ACCESS,"Access response","HTTP "+in.status()+" recorded",
                    "This is a recorded denial. Compare it with the intended role and session state. No bypass or retry was attempted.");
        if ("HTTP/1.1".equalsIgnoreCase(in.protocol()) || "HTTP/1.0".equalsIgnoreCase(in.protocol())) s.framing();
        if (in.success() && "GET".equals(in.method()) && SCRIPT_TYPES.contains(in.type()) && !in.sample().isBlank())
            s.javascript(scoped);
        return new Result(List.copyOf(s.entries), Set.copyOf(s.links));
    }
    private void add(String group,String name,String text,String meaning) {entries.add(new Signal(group,name,text,meaning));}
    private void query() {
        Set<String> keys=new HashSet<>();
        int total=0,empty=0;
        for (String term:in.uri().getRawQuery().split("&",-1)) {
            int eq=term.indexOf('=');
            if (term.isEmpty() || eq==0) continue;
            String key=URLDecoder.decode(eq<0?term:term.substring(0,eq),StandardCharsets.UTF_8);
            keys.add(key); total++;
            if (eq<0 || eq==term.length()-1) empty++;
        }
        if (total>0) add(PARAMS,"Parameter shape",keys.size()+" distinct, "+(total-keys.size())+" repeated, "+empty+" empty",
            "Counts describe the current captured URL. Names and values are discarded. Repeated fields can be intentional.");
    }
    private void token() {
        TokenSummary t=in.token();
        add(JWT,"Bearer metadata","alg "+t.algorithm()+" · "+t.timing(),
            "Registered claims present: "+t.fields()+". Metadata is unverified. Times use the review clock, which can differ from the capture time. No signature, key or server-acceptance test was performed.");
    }
    private void framing() {
        if (in.method().equals("HEAD") || in.status()<200 || in.status()==204 || in.status()==304 ||
                (in.method().equals("CONNECT") && in.success())) return;
        List<String> sizes=in.all("content-length");
        if (sizes.isEmpty()) return;
        String reason="The captured HTTP/1.x response may have passed through intermediaries. Confirm the original framing with the service owner. This is not proof of request smuggling.";
        if (in.has("transfer-encoding"))
            add(HTTP,"Response framing","Both length and transfer coding present",reason);
        Set<String> unique=new HashSet<>();
        for (String raw:sizes) {
            if (raw.length()>256) return;
            for (String item:raw.split(",",-1)) {
                String v=item.strip();
                if (!v.matches("[0-9]{1,20}")) return;
                unique.add(v.replaceFirst("^0+(?!$)",""));
            }
        }
        if (unique.size()>1) add(HTTP,"Response lengths","Conflicting length values",reason);
    }
    private void javascript(Predicate<String> scoped) {
        String sample=in.sample();
        var match=BANNER.matcher(sample.substring(0, Math.min(4096,sample.length())));
        Set<String> seen=new HashSet<>();
        while (match.find() && seen.size()<6) {
            String key=match.group(1).toLowerCase(Locale.ROOT).split("[ .]")[0];
            if (seen.add(key)) add(JS,"Library · "+key,match.group(2),
                    "Version label in a leading comment. Compare with your approved dependency inventory. A banner can be stale and is not a vulnerability verdict.");
        }
        if (SOURCE_MAP.matcher(sample).find()) add(JS,"Source map","Directive in script sample",
                "Only the directive was observed. No source map was retrieved and its availability is unknown.");
        var refs=ES_MODULE.matcher(sample);
        int count=0;
        while(count<64 && refs.find()) {
            count++;
            try {
                URI u=Address.parse(in.uri().resolve(refs.group(1)).toString().split("#",2)[0]);
                if (!Address.origin(u).equals(Address.origin(in.uri())) || !scoped.test(u.toString())) continue;
                String path=Address.display(u);
                if (!path.contains("[")) links.add(path);
            } catch (IllegalArgumentException ignored) { /* Invalid or non-web reference. */ }
        }
        add(JS,"Static module coverage",links.size()+" distinct scoped references",
            "Sampled relative import and export statements only. Bundling, comments and dynamic syntax can change this count. No destinations are fetched.");
    }

    // Compare fixed library labels only within the same origin. Do not build an endpoint inventory.
    static List<Item> index(Ledger.Snapshot data) {
        Map<String,Set<String>> versions=new HashMap<>();
        List<Item> items=new ArrayList<>();
        for (Row r:data.captures()) for (Signal s:r.signals()) {
            if (s.group().equals(JS) && s.name().startsWith("Library · ")) {
                String key=origin(r)+" "+s.name();
                versions.computeIfAbsent(key,k->new TreeSet<>()).add(s.summary());
            }
        }
        for (Row r:data.captures()) for (Signal s:r.signals()) {
            if (s.group().equals(JS) && s.name().startsWith("Library · ")) {
                int n=versions.get(origin(r)+" "+s.name()).size();
                if (n>1) s=new Signal(JS,s.name(),s.summary()+" · "+n+" labels on origin",s.meaning());
            }
            if (s.group().equals(JS) && s.name().equals("Static module coverage"))
                s=new Signal(JS,s.name(),r.covered(data.visited())+" / "+r.links().size()+" seen in captured GETs",s.meaning());
            items.add(new Item(r,s));
        }
        return List.copyOf(items);
    }
    private static String origin(Row r) {
        String url=r.url(); int end=url.indexOf('/',url.indexOf("://")+3);
        return end<0?url:url.substring(0,end);
    }
}
