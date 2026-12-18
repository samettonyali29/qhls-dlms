// SPDX-License-Identifier: GPL-2.0-only
// Copyright (c) 2026 Samet Tonyalı
/* Q-HLS glue for the Gurux simple server example (spec QHLS_spec_v0 §14).
 * The impl/c module runs the handshake (AARQ/AARE, msg3/msg4, msg5/msg6). On ASSOCIATED it hands
 * K_ded, AK_sess and ST_C to the Gurux cipher layer (svr_qhlsAccept), which then protects the
 * xDLMS APDUs with suite 0xF and serves the real object model. */
#ifdef DLMS_QHLS
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <string.h>
#include <time.h>
#ifdef QHLS_BAREMETAL
/* Firmware build (impl/fw/gurux_meter): hardware RNG, cycle-counter clock, key file text linked into flash. */
#include "board.h"
#define RAND_OK(out, n) (board_rng((out), (n)) == 0)
#else
#include <openssl/rand.h>
#define RAND_OK(out, n) (RAND_bytes((out), (int)(n)) == 1)
#endif
#include "../../development/include/server.h"
#include "../../development/include/serverevents.h"
#include "qhls_glue.h"
#include "qhls_keyfile.h"

static struct {
    int ready;
    qhls_keyfile kf;
    qhls_meter_cfg cfg;
    qhls_meter m;
    gxAssociationLogicalName *association;
    uint8_t out[QHLS_APDU_MAX];
    double ms[3];                 /* server time for AARQ, msg3, msg5 of the current exchange */
    unsigned long accepted, failed;
} g;

#ifdef QHLS_BAREMETAL
#ifndef QHLS_DK_STORE
#define QHLS_DK_STORE 0
#endif
#if QHLS_DK_STORE == 1
static uint8_t dk_cache512[1632], dk_cache768[2400];          /* expanded once at boot from the key file's seeds */
#elif QHLS_DK_STORE >= 2
extern const uint8_t qhls_dk512[1632], qhls_dk768[2400];      /* provisioned expanded keys in flash (dkblob.S) */
#endif
#endif

static int sys_rng(void *ctx, const char *label, uint8_t *out, size_t n)
{
    (void)ctx; (void)label;
    return RAND_OK(out, n) ? 0 : -1;
}

/* The Q-HLS library build defines DLMS_SECURE_RANDOM_GENERATOR (rule N1): Gurux challenges use this. */
int gx_secureRandomBytes(unsigned char *buffer, unsigned short size)
{
    return RAND_OK(buffer, size) ? 0 : DLMS_ERROR_CODE_HARDWARE_FAULT;
}

static double now_ms(void)
{
#ifdef QHLS_BAREMETAL
    return board_ms();
#else
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e3 + t.tv_nsec / 1e6;
#endif
}

/* Gurux keeps conformance as 1 << bit; the InitiateRequest/Response bit string puts bit 0 in the MSB. */
static uint32_t conformance_swap(uint32_t v)
{
    uint32_t r = 0;
    int i;
    for (i = 0; i < 24; i++) if (v & (1UL << i)) r |= 1UL << (23 - i);
    return r;
}

static void wipe(void *p, size_t n)
{
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
}

int qhls_glue_init(dlmsServerSettings *settings, const char *keyfile, gxAssociationLogicalName *association)
{
#ifdef QHLS_BAREMETAL
    {   /* keyfile = the text. Key storage (spec §4.3) from QHLS_DK_STORE: 0 seed, 1 RAM cache, 2 expanded in flash,
         * 3 expanded in flash with the FIPS 203 §7.3 check before every use. */
        qhls_dk_store st;
        memset(&st, 0, sizeof st);
#if QHLS_DK_STORE == 1
        st.cache[0] = dk_cache512; st.cache[1] = dk_cache768;
#elif QHLS_DK_STORE >= 2
        st.dk[0] = qhls_dk512; st.dk[1] = qhls_dk768; st.check_each_use = QHLS_DK_STORE == 3;
#endif
        if (qhls_keyfile_parse_store(keyfile, &g.kf, &st) != 0) { fprintf(stderr, "qhls: malformed key file\n"); return -1; }
    }
#else
    if (qhls_keyfile_load(keyfile, &g.kf) != 0) return -1;
#endif
    if (association == NULL || association->clientSAP != g.kf.client.sap) {
        fprintf(stderr, "qhls: key file hes_sap %u does not match the Q-HLS association\n", g.kf.client.sap);
        return -1;
    }
#ifndef DLMS_IGNORE_MALLOC
    if (settings->base.cipher.systemTitle.size != 8) {
        fprintf(stderr, "qhls: server system title must be 8 bytes\n");
        return -1;
    }
    memcpy(settings->base.cipher.systemTitle.data, g.kf.st_s, 8);
#else
    memcpy(settings->base.cipher.systemTitle, g.kf.st_s, 8);   /* a fixed 8-byte array in the no-malloc build */
#endif /*DLMS_IGNORE_MALLOC */
    memcpy(g.cfg.st_s, g.kf.st_s, 8);
    g.cfg.bundles = g.kf.own; g.cfg.n_bundles = g.kf.n_own;
    g.cfg.clients = &g.kf.client; g.cfg.n_clients = 1;
    g.cfg.allowed[0] = 1; g.cfg.allowed[1] = 2; g.cfg.allowed[2] = 3; g.cfg.allowed[3] = 4; g.cfg.n_allowed = 4;
    g.cfg.carriage_b = 1;
    g.cfg.conformance = conformance_swap((uint32_t)association->xDLMSContextInfo.conformance);
    g.cfg.max_pdu = association->xDLMSContextInfo.maxSendPduSize;
    g.cfg.rng = sys_rng;
    g.association = association;
    qhls_meter_init(&g.m, &g.cfg);
    g.ready = 1;
    printf("qhls: client SAP %u, LDA %u, %d meter bundle(s), conformance (bit string) %06lX, max PDU %u\n", g.kf.client.sap,
           g.kf.lda, (int)g.kf.n_own, (unsigned long)g.cfg.conformance, g.cfg.max_pdu);
    return 0;
}

unsigned char svr_qhlsIsClient(dlmsServerSettings *settings)
{
    return g.ready && settings->base.clientAddress == g.kf.client.sap;
}

void svr_qhlsReset(dlmsServerSettings *settings)
{
    (void)settings;
    if (!g.ready) return;
    if (g.m.state != QHLS_IDLE) qhls_meter_init(&g.m, &g.cfg);   /* erases a pending exchange */
    g.association->associationStatus = DLMS_ASSOCIATION_STATUS_NON_ASSOCIATED;
}

int svr_qhlsHandle(dlmsServerSettings *settings, DLMS_COMMAND command, gxByteBuffer *data)
{
    size_t n;
    int ret, step = command == DLMS_COMMAND_AARQ ? 0 : g.m.state == QHLS_AARE_SENT ? 1 : 2;
    unsigned char wasActive = settings->qhlsActive;
    double t0 = now_ms();
    if (step == 0) g.ms[0] = g.ms[1] = g.ms[2] = 0;   /* carriage (b) has no separate msg3 step */
    /* LDA_S (T04): the wrapper destination wPort, or the HDLC upper (logical) address. Gurux decodes a
     * 1-byte HDLC address to the upper address, 2 bytes to upper << 7 | lower, 4 bytes to upper << 14 | lower. */
    uint32_t sa = settings->base.serverAddress;
    uint16_t lda = (uint16_t)(settings->base.interfaceType != DLMS_INTERFACE_TYPE_HDLC ? sa
                              : sa >= 0x4000 ? sa >> 14 : sa >= 0x80 ? sa >> 7 : sa);
    if (qhls_meter_handle(&g.m, data->data, data->size, (uint16_t)settings->base.clientAddress, lda,
                          g.out, sizeof g.out, &n) != 0) {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    g.ms[step] = now_ms() - t0;
    if (g.m.state == QHLS_ASSOCIATED) {
        uint8_t kd[32], ak[32], stc[8];
        unsigned sel = g.m.sel->code, car = g.m.carriage;
        qhls_meter_take_session(&g.m, kd, ak, stc);
        ret = svr_qhlsAccept(settings, kd, ak, stc, conformance_swap(g.m.conf_neg), g.m.client_max_pdu);
        wipe(kd, sizeof kd); wipe(ak, sizeof ak);
        if (ret != 0) {
            svr_qhlsEnd(settings);
            return ret;
        }
        g.association->associationStatus = DLMS_ASSOCIATION_STATUS_ASSOCIATED;
        g.association->authenticationMechanismName.mechanismId = DLMS_AUTHENTICATION_QHLS;
        g.association->applicationContextName.contextId = DLMS_APPLICATION_CONTEXT_NAME_LOGICAL_NAME_WITH_CIPHERING;
        g.accepted++;
        printf("qhls: ASSOCIATED #%lu profile %02X carriage %c; meter time AARQ %.2f ms, msg3 %.2f ms, msg5 %.3f ms\n",
               g.accepted, sel, car == 0x0B ? 'b' : 'a', g.ms[0], g.ms[1], g.ms[2]);
        fflush(stdout);
    } else if (g.m.last_fail != NULL) {
        g.failed++;
        printf("qhls: exchange refused at check %s\n", g.m.last_fail);
        fflush(stdout);
        g.m.last_fail = NULL;
        if (wasActive) svr_qhlsEnd(settings);   /* single attempt: an unexpected request ends the association */
    }
    bb_clear(data);
    return bb_set(data, g.out, (uint32_t)n);
}
#else
typedef int qhls_glue_unused;   /* ISO C forbids an empty translation unit */
#endif
