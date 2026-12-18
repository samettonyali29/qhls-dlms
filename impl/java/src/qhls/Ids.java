// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
package qhls;

/** Provisional identifiers and constants (spec §3). All in one place, as the spec requires. */
public final class Ids {
    private Ids() {}
    public static final byte[] MECH_QHLS = Bytes.unhex("608574050802 7F".replace(" ", ""));   // 2.16.756.5.8.2.127, provisional
    public static final byte[] CTX_LN_CIPHER = Bytes.unhex("60857405080103");                // LN referencing with ciphering
    public static final int VER = 0x00;
    public static final int T_MSG1 = 0x01, T_MSG2 = 0x02, T_MSG3 = 0x03, T_MSG4 = 0x04, T_MSG5 = 0x05;
    public static final int T_B1 = 0x11, T_B2 = 0x12, T_HINT = 0x1E;
    public static final int CARRIAGE_A = 0x0A, CARRIAGE_B = 0x0B;
    public static final int SC_QHLS = 0x3F;                    // authenticated encryption | suite 0xF (rule S1, S4)
    public static final int NONCE = 16, KID = 8, PT = 64, MAC = 16, TAG = 12;
    public static final int Q_AUTH_MAX_B = 2560, Q_AUTH_MAX_A = 128;
    public static final byte[] TRANSCRIPT_PREFIX = ascii("DLMS-QHLS-v0 transcript");
    public static final byte[] L_S_FIN = ascii("DLMS-QHLS-v0 s finished"), L_C_FIN = ascii("DLMS-QHLS-v0 c finished"),
            L_DED = ascii("DLMS-QHLS-v0 ded key"), L_AK = ascii("DLMS-QHLS-v0 auth key"), L_EXP = ascii("DLMS-QHLS-v0 exporter");
    // Association LN 0.0.40.0.0.255, class 15, method 1 (reply_to_HLS_authentication), spec §6.3
    public static final byte[] ASSOC_LN = {0, 0, 40, 0, 0, (byte) 255};
    // ACSE diagnostics (acse-service-user) and results, rule table §1 / Gurux enums.h
    public static final int DIAG_NO_REASON = 1, DIAG_MECH_NOT_RECOGNISED = 11, DIAG_AUTH_FAILURE = 13, DIAG_AUTH_REQUIRED = 14;
    public static final int RESULT_ACCEPTED = 0, RESULT_REJ_PERMANENT = 1, RESULT_REJ_TRANSIENT = 2;
    public static final int ACTION_RW_DENIED = 3;

    static byte[] ascii(String s) { return s.getBytes(java.nio.charset.StandardCharsets.US_ASCII); }
}
