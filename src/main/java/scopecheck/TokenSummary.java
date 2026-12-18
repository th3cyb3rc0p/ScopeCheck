package scopecheck;

import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;
import java.io.IOException;
import java.io.StringReader;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;

/** Returns only fixed vocabulary. Never return token segments, user claims or raw JOSE fields. */
record TokenSummary(String algorithm, String timing, String fields) {
    private static final Set<String> ALGORITHMS = Set.of("none", "RS256", "RS384", "RS512",
            "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "HS256", "HS384", "HS512", "EdDSA");
    private static final List<String> STANDARD = List.of("exp","nbf","iat","iss","aud","sub","jti");

    static TokenSummary from(String authorization, Instant now) {
        if (authorization == null || authorization.length()>8192 ||
                !authorization.regionMatches(true,0,"Bearer ",0,7)) return null;
        String[] parts = authorization.substring(7).strip().split("\\.",-1);
        if (parts.length!=3 || parts[0].length()>2048 || !parts[2].matches("[A-Za-z0-9_-]*")) return null;
        try {
            Map<String,String> header=object(parts[0],true);
            String alg=header.get("alg");
            if (alg==null || alg.isBlank() || header.containsKey("enc") || header.containsKey("b64")) return null;
            if (!alg.equals("none") && parts[2].isEmpty()) return null;
            Map<String,String> claims=object(parts[1],false);
            String fields=String.join(", ",STANDARD.stream().filter(claims::containsKey).toList());
            if (fields.isEmpty() && !"JWT".equalsIgnoreCase(header.get("typ"))) return null;
            List<String> times=new ArrayList<>();
            long clock=now.getEpochSecond();
            if (!claims.containsKey("exp")) times.add("exp absent");
            for (String key:List.of("exp","nbf","iat")) {
                if (!claims.containsKey(key)) continue;
                String raw=claims.get(key);
                if (raw.isEmpty() || raw.length()>24) { times.add(key+" not evaluated"); continue; }
                double v=Double.parseDouble(raw);
                if (!Double.isFinite(v) || v<0 || v>253402300799L) { times.add(key+" outside display range"); continue; }
                if (key.equals("exp")) times.add(v<=clock ? "exp reached at review" : "exp ahead of review");
                else if (v>clock) times.add(key+" ahead of review");
            }
            return new TokenSummary(ALGORITHMS.contains(alg) ? alg : "other", String.join(", ",times),
                    fields.isEmpty() ? "none observed" : fields);
        } catch (IOException | IllegalArgumentException | IllegalStateException ex) {
            return null;
        }
    }

    private static Map<String,String> object(String encoded, boolean header) throws IOException {
        if (!encoded.matches("[A-Za-z0-9_-]+")) throw new IOException();
        byte[] bytes=Base64.getUrlDecoder().decode(encoded);
        String json=StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
        try (var reader=new JsonReader(new StringReader(json))) {
            reader.setStrictness(Strictness.STRICT);
            reader.setNestingLimit(16);
            reader.beginObject();
            Map<String,String> out=new HashMap<>();
            Set<String> seen=new HashSet<>();
            while (reader.hasNext()) {
                String key=reader.nextName();
                if (!seen.add(key) || seen.size()>128) throw new IOException();
                if (header && (key.equals("alg") || key.equals("typ")) && reader.peek()==JsonToken.STRING)
                    out.put(key,reader.nextString());
                else if (!header && List.of("exp","nbf","iat").contains(key) && reader.peek()==JsonToken.NUMBER)
                    out.put(key,reader.nextString());
                else {
                    if (header ? key.equals("enc") || key.equals("b64") : STANDARD.contains(key)) out.put(key,"");
                    reader.skipValue();
                }
            }
            reader.endObject();
            if (reader.peek()!=JsonToken.END_DOCUMENT) throw new IOException();
            return out;
        }
    }
}
