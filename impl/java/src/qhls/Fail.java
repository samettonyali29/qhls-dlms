// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
package qhls;

/** A failed protocol check. {@code check} names the §9.1 check (V1..V11) or another spec rule. */
public final class Fail extends RuntimeException {
    public final String check;
    public Fail(String check, String detail) { super(check + ": " + detail); this.check = check; }
}
