// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
package qhls;

import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;

/** Spec §7: items tag(1) || len(2) || value, hashed in strictly increasing tag order after the prefix. */
public final class Transcript {
    public static final int T00 = 0x00, T01 = 0x01, T02 = 0x02, T03 = 0x03, T04 = 0x04, T05 = 0x05, T06 = 0x06,
            T07 = 0x07, T08 = 0x08, T09 = 0x09, T0A = 0x0A, T0B = 0x0B, T0C = 0x0C, T0D = 0x0D, T0E = 0x0E,
            T0F = 0x0F, T10 = 0x10, T11 = 0x11;
    private final MessageDigest md;
    private int last = -1;
    public final List<Object[]> items = new ArrayList<>();   // {tag, value} for test vectors

    public Transcript() {
        try { md = MessageDigest.getInstance("SHA-256"); } catch (Exception e) { throw new IllegalStateException(e); }
        md.update(Ids.TRANSCRIPT_PREFIX);
    }
    public void add(int tag, byte[] value) {
        if (tag <= last) throw new IllegalStateException("transcript order: T" + Integer.toHexString(tag) + " after T" + Integer.toHexString(last));
        if (value.length > 0xFFFF) throw new IllegalArgumentException("item too long");
        last = tag;
        md.update((byte) tag); md.update(Bytes.u16(value.length)); md.update(value);
        items.add(new Object[] {tag, value.clone()});
    }
    /** Hash of everything added so far; the running state continues (the spec's "clone after T10"). */
    public byte[] hash() {
        try { return ((MessageDigest) md.clone()).digest(); } catch (CloneNotSupportedException e) { throw new IllegalStateException(e); }
    }
}
