package yggdrasil.bifrost.core.mapping;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Bifrost's own canonical JSON for the digests of Mimir interpretation documents and Tyr editor documents. It is a
 *  restricted subset of RFC 8785 (JCS), not a general implementation: numbers must be integers within +/-(2^53-1)
 *  (a decimal point or an exponent is refused, -0 is 0), duplicate keys are refused, object keys are sorted by UTF-16
 *  code units, and strings are written with the RFC 8785 escapes (a lone surrogate is refused). A document digest is the
 *  SHA-256 of the UTF-8 canonical form of the top-level object without its "digest" and "envelope" members. Written
 *  independently of the Mimir and Tyr implementations; it shares no code with them. Failures throw
 *  IllegalArgumentException with one of: json.invalid, json.duplicate-key, jcs.non-integer-number, jcs.unsafe-integer,
 *  jcs.lone-surrogate, jcs.not-an-object. */
public final class RestrictedJcs {
    public static final long MAX_SAFE = 9007199254740991L;
    /** JSON null inside a parsed tree. */
    public static final Object NULL = new Object() {@Override public String toString() {return "null";}};
    private static final int MAX_DEPTH = 256;
    private RestrictedJcs() {}

    /** Parse strict UTF-8 JSON into maps (insertion order), lists, strings, longs, booleans and {@link #NULL}. */
    public static Object parse(byte[] utf8) {
        String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(utf8)).toString();
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("json.invalid");
        }
        if (text.startsWith("\uFEFF")) throw new IllegalArgumentException("json.invalid");
        Parser p = new Parser(text);
        p.space();
        Object v = p.value(0);
        p.space();
        if (p.i != text.length()) throw new IllegalArgumentException("json.invalid");
        return v;
    }

    /** The canonical form of a parsed value. */
    public static String canonical(Object v) {
        StringBuilder out = new StringBuilder();
        write(v, out);
        return out.toString();
    }

    /** SHA-256 hex of the canonical UTF-8 form of a value. */
    public static String sha256(Object v) {
        try {
            return MappingJson.sha(canonical(v).getBytes(StandardCharsets.UTF_8));
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** The document digest: the top-level object without "digest" and "envelope". */
    public static String digest(Object doc) {
        if (!(doc instanceof Map<?, ?> m)) throw new IllegalArgumentException("jcs.not-an-object");
        Map<String, Object> copy = new LinkedHashMap<>();
        for (Map.Entry<?, ?> e : m.entrySet()) if (!e.getKey().equals("digest") && !e.getKey().equals("envelope")) copy.put((String) e.getKey(), e.getValue());
        return sha256(copy);
    }

    public static String digest(byte[] utf8) {return digest(parse(utf8));}

    private static void write(Object v, StringBuilder out) {
        if (v == NULL) out.append("null");
        else if (v instanceof Boolean b) out.append(b ? "true" : "false");
        else if (v instanceof Long n) out.append(n.longValue());
        else if (v instanceof Integer n) out.append(n.intValue());
        else if (v instanceof String s) string(s, out);
        else if (v instanceof List<?> l) {
            out.append('[');
            for (int i = 0; i < l.size(); i++) {if (i > 0) out.append(','); write(l.get(i), out);}
            out.append(']');
        } else if (v instanceof Map<?, ?> m) {
            List<String> keys = new ArrayList<>();
            for (Object k : m.keySet()) keys.add((String) k);
            // String.compareTo orders by UTF-16 code units, which is the RFC 8785 key order.
            Collections.sort(keys);
            out.append('{');
            boolean first = true;
            for (String k : keys) {
                if (!first) out.append(',');
                first = false;
                string(k, out);
                out.append(':');
                write(m.get(k), out);
            }
            out.append('}');
        } else throw new IllegalArgumentException("json.invalid");
    }

    private static void string(String s, StringBuilder out) {
        out.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= s.length() || !Character.isLowSurrogate(s.charAt(i + 1))) throw new IllegalArgumentException("jcs.lone-surrogate");
                out.append(c).append(s.charAt(++i));
                continue;
            }
            if (Character.isLowSurrogate(c)) throw new IllegalArgumentException("jcs.lone-surrogate");
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20) out.append(String.format("\\u%04x", (int) c));
                    else out.append(c);
                }
            }
        }
        out.append('"');
    }

    private static final class Parser {
        final String s;
        int i;
        Parser(String s) {this.s = s;}
        void space() {while (i < s.length() && (s.charAt(i) == ' ' || s.charAt(i) == '\t' || s.charAt(i) == '\n' || s.charAt(i) == '\r')) i++;}
        char peek() {if (i >= s.length()) throw new IllegalArgumentException("json.invalid"); return s.charAt(i);}
        void expect(char c) {if (peek() != c) throw new IllegalArgumentException("json.invalid"); i++;}
        void literal(String word) {if (!s.startsWith(word, i)) throw new IllegalArgumentException("json.invalid"); i += word.length();}
        Object value(int depth) {
            if (depth > MAX_DEPTH) throw new IllegalArgumentException("json.invalid");
            char c = peek();
            switch (c) {
                case '{' -> {return object(depth);}
                case '[' -> {return array(depth);}
                case '"' -> {return string();}
                case 't' -> {literal("true"); return Boolean.TRUE;}
                case 'f' -> {literal("false"); return Boolean.FALSE;}
                case 'n' -> {literal("null"); return NULL;}
                default -> {
                    if (c == '-' || (c >= '0' && c <= '9')) return number();
                    throw new IllegalArgumentException("json.invalid");
                }
            }
        }
        Map<String, Object> object(int depth) {
            expect('{');
            Map<String, Object> m = new LinkedHashMap<>();
            space();
            if (peek() == '}') {i++; return m;}
            while (true) {
                space();
                if (peek() != '"') throw new IllegalArgumentException("json.invalid");
                String k = string();
                space();
                expect(':');
                space();
                Object v = value(depth + 1);
                if (m.containsKey(k)) throw new IllegalArgumentException("json.duplicate-key");
                m.put(k, v);
                space();
                char c = peek();
                i++;
                if (c == '}') return m;
                if (c != ',') throw new IllegalArgumentException("json.invalid");
            }
        }
        List<Object> array(int depth) {
            expect('[');
            List<Object> l = new ArrayList<>();
            space();
            if (peek() == ']') {i++; return l;}
            while (true) {
                space();
                l.add(value(depth + 1));
                space();
                char c = peek();
                i++;
                if (c == ']') return l;
                if (c != ',') throw new IllegalArgumentException("json.invalid");
            }
        }
        String string() {
            expect('"');
            StringBuilder b = new StringBuilder();
            while (true) {
                char c = peek();
                i++;
                if (c == '"') return b.toString();
                if (c < 0x20) throw new IllegalArgumentException("json.invalid");
                if (c != '\\') {b.append(c); continue;}
                char e = peek();
                i++;
                switch (e) {
                    case '"' -> b.append('"');
                    case '\\' -> b.append('\\');
                    case '/' -> b.append('/');
                    case 'b' -> b.append('\b');
                    case 'f' -> b.append('\f');
                    case 'n' -> b.append('\n');
                    case 'r' -> b.append('\r');
                    case 't' -> b.append('\t');
                    case 'u' -> {
                        if (i + 4 > s.length()) throw new IllegalArgumentException("json.invalid");
                        int code = 0;
                        for (int k = 0; k < 4; k++) {
                            int d = Character.digit(s.charAt(i + k), 16);
                            if (d < 0) throw new IllegalArgumentException("json.invalid");
                            code = code * 16 + d;
                        }
                        i += 4;
                        b.append((char) code);
                    }
                    default -> throw new IllegalArgumentException("json.invalid");
                }
            }
        }
        Object number() {
            int start = i;
            if (peek() == '-') i++;
            char first = peek();
            if (first == '0') i++;
            else if (first >= '1' && first <= '9') {while (i < s.length() && Character.isDigit(s.charAt(i)) && s.charAt(i) < 128) i++;}
            else throw new IllegalArgumentException("json.invalid");
            boolean fraction = false;
            if (i < s.length() && s.charAt(i) == '.') {
                fraction = true;
                i++;
                int digits = i;
                while (i < s.length() && s.charAt(i) >= '0' && s.charAt(i) <= '9') i++;
                if (i == digits) throw new IllegalArgumentException("json.invalid");
            }
            if (i < s.length() && (s.charAt(i) == 'e' || s.charAt(i) == 'E')) {
                fraction = true;
                i++;
                if (i < s.length() && (s.charAt(i) == '+' || s.charAt(i) == '-')) i++;
                int digits = i;
                while (i < s.length() && s.charAt(i) >= '0' && s.charAt(i) <= '9') i++;
                if (i == digits) throw new IllegalArgumentException("json.invalid");
            }
            if (fraction) throw new IllegalArgumentException("jcs.non-integer-number");
            BigInteger n = new BigInteger(s.substring(start, i));
            if (n.abs().compareTo(BigInteger.valueOf(MAX_SAFE)) > 0) throw new IllegalArgumentException("jcs.unsafe-integer");
            return n.longValue();
        }
    }
}
