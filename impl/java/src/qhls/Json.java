// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
package qhls;

import java.util.List;
import java.util.Map;

/** Minimal JSON writer for the test-vector files (byte[] as lowercase hex). */
final class Json {
    private Json() {}
    static String write(Object o) { StringBuilder sb = new StringBuilder(); w(sb, o, 0); return sb.append('\n').toString(); }
    private static void w(StringBuilder sb, Object o, int ind) {
        if (o == null) sb.append("null");
        else if (o instanceof byte[] b) str(sb, Bytes.hex(b));
        else if (o instanceof String s) str(sb, s);
        else if (o instanceof Number || o instanceof Boolean) sb.append(o);
        else if (o instanceof Map<?, ?> m) {
            if (m.isEmpty()) { sb.append("{}"); return; }
            sb.append("{\n"); int i = 0;
            for (Map.Entry<?, ?> e : m.entrySet()) {
                pad(sb, ind + 1); str(sb, String.valueOf(e.getKey())); sb.append(": "); w(sb, e.getValue(), ind + 1);
                sb.append(++i < m.size() ? ",\n" : "\n");
            }
            pad(sb, ind); sb.append('}');
        } else if (o instanceof List<?> l) {
            if (l.isEmpty()) { sb.append("[]"); return; }
            sb.append("[\n");
            for (int i = 0; i < l.size(); i++) { pad(sb, ind + 1); w(sb, l.get(i), ind + 1); sb.append(i + 1 < l.size() ? ",\n" : "\n"); }
            pad(sb, ind); sb.append(']');
        } else str(sb, o.toString());
    }
    private static void pad(StringBuilder sb, int n) { sb.append("  ".repeat(n)); }
    private static void str(StringBuilder sb, String s) {
        sb.append('"');
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') sb.append('\\').append(c);
            else if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
            else sb.append(c);
        }
        sb.append('"');
    }
}
