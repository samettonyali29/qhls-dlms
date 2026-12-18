// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
/* Gurux Q-HLS meter on the STM32F407G-DISC1: GuruxDLMS.c server (with the DLMS_QHLS and DLMS_HDLC_ARQ patches),
 * HDLC on USART2, Q-HLS handshake in impl/c on the Cortex-M4 backend (impl/fw/qhls_m4), session protected by
 * Gurux's own ded-ciphering (suite 0xF). Replaces the UART relay: the head-end now talks to a real meter.
 *
 * Object model: the subset of GuruxDLMSSimpleServerExample that the head-ends use, with the same logical
 * names, client SAPs, keys and access rules:
 *   0.0.40.0.1.255 Association LN, no security, SAP 0x10      0.0.42.0.0.255 Logical Device Name
 *   0.0.40.0.4.255 Association LN, HLS-GMAC, SAP 1            0.0.1.0.0.255  Clock
 *   0.0.40.0.5.255 Association LN, Q-HLS, SAP 0x30            0.0.22.0.0.255 IEC HDLC setup (info field INFO)
 *   0.0.43.0.2.255 Security setup for HLS-GMAC (suite 0)      0.0.43.1.0.255 Invocation counter
 * HLS-GMAC keys are those of the PC meter (security.raw): BK 000102..0F, AK EE2AB908..6D6A, KEK 31..31.
 * Q-HLS keys: the TEST key file linked into flash (keys.S, Makefile KEYS=).
 * Log (RTT channel 0): one line per reply frame (cycles spent on the request that produced it) and per
 * association (Q-HLS step times from the glue, heap and stack peaks). */
#ifndef QHLS_DK_STORE
#define QHLS_DK_STORE 0
#endif
#define DK_FORM_NAME (QHLS_DK_STORE == 0 ? "seed form" : QHLS_DK_STORE == 1 ? "expanded, RAM cache" : \
                      QHLS_DK_STORE == 2 ? "expanded in flash" : "expanded in flash, checked before each use")
#include "board.h"
#include "../../../_work/gurux-c-base/development/include/server.h"
#include "../../../_work/gurux-c-base/development/include/serverevents.h"
#include "../../../_work/gurux-c-base/development/include/cosem.h"
#include "../../../_work/gurux-c-base/development/include/gxset.h"
#include "../../../_work/gurux-c-base/development/include/gxmem.h"
#include "../../../_work/gurux-c-base/GuruxDLMSSimpleServerExample/src/qhls_glue.h"
#include <stdio.h>
#include <string.h>

#ifndef INFO
#define INFO 128
#endif
#define PDU_BUFFER_SIZE 2560
#define FRAME_BUFFER_SIZE (8 + PDU_BUFFER_SIZE)
/* 2026-12-16 00:00:00 UTC; the board has no RTC, so the clock starts here at every reset */
#define EPOCH_START 1797379200u

extern const char qhls_keys_txt[];
static const uint32_t SERIAL_NUMBER = 123456;

static unsigned char frameBuff[FRAME_BUFFER_SIZE], pduBuff[PDU_BUFFER_SIZE], replyFrame[FRAME_BUFFER_SIZE];
static unsigned char C2S_CHALLENGE[64], S2C_CHALLENGE[64];
static unsigned char SERVER_SYSTEM_TITLE[8], CLIENT_SYSTEM_TITLE[8];
static unsigned char BK[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F};
static unsigned char AK[16] = {0xEE, 0x2A, 0xB9, 0x08, 0xE5, 0xB7, 0x8C, 0xF1, 0x57, 0x66, 0x07, 0xE0, 0x62, 0x4F, 0x6D, 0x6A};
static unsigned char KEK[16] = {0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31};
static gxByteBuffer reply;
static dlmsServerSettings settings;
#ifdef DLMS_IGNORE_MALLOC
/* Static storage the malloc build takes from the heap (as in Gurux's NordicSemiconductor no-malloc example). */
static gxValueEventArg events[10];                  /* the targets of one request */
static unsigned char PASSWORD[20], CIPHERING_INFO[64], LDN[16];
#endif

static gxData ldn, invocationCounter;
static gxClock clock1;
static gxIecHdlcSetup hdlc;
static gxAssociationLogicalName associationNone, associationHighGMac, associationQhls;
static gxSecuritySetup securitySetupHighGMac;
static gxObject *ALL_OBJECTS[] = {BASE(associationNone), BASE(associationHighGMac), BASE(associationQhls),
                                  BASE(securitySetupHighGMac), BASE(ldn), BASE(invocationCounter), BASE(clock1), BASE(hdlc)};

uint32_t time_current(void) { return EPOCH_START + board_millis() / 1000u; }
uint32_t time_elapsed(void) { return board_millis(); }

static void time_now(gxtime *value)
{
    time_initUnix(value, time_current());
    clock_utcToMeterTime(&clock1, value);
}

/* ---------------------------------------------------------------- objects */
#define FULL_CONFORMANCE (DLMS_CONFORMANCE)(DLMS_CONFORMANCE_BLOCK_TRANSFER_WITH_ACTION | \
    DLMS_CONFORMANCE_BLOCK_TRANSFER_WITH_SET_OR_WRITE | DLMS_CONFORMANCE_BLOCK_TRANSFER_WITH_GET_OR_READ | \
    DLMS_CONFORMANCE_SET | DLMS_CONFORMANCE_SELECTIVE_ACCESS | DLMS_CONFORMANCE_ACTION | \
    DLMS_CONFORMANCE_MULTIPLE_REFERENCES | DLMS_CONFORMANCE_GET)

static int create_objects(void)
{
    static const unsigned char lnNone[6] = {0, 0, 40, 0, 1, 255}, lnGmac[6] = {0, 0, 40, 0, 4, 255},
        lnQhls[6] = {0, 0, 40, 0, 5, 255}, lnSec[6] = {0, 0, 43, 0, 2, 255}, lnLdn[6] = {0, 0, 42, 0, 0, 255},
        lnIc[6] = {0, 0, 43, 1, 0, 255}, lnClock[6] = {0, 0, 1, 0, 0, 255}, lnHdlc[6] = {0, 0, 22, 0, 0, 255};
    char tmp[20];
    int ret;
    OA_ATTACH(settings.base.objects, ALL_OBJECTS);
    if ((ret = INIT_OBJECT(ldn, DLMS_OBJECT_TYPE_DATA, lnLdn)) != 0) return ret;
    snprintf(tmp, sizeof tmp, "GRX%.13lu", (unsigned long)SERIAL_NUMBER);
#ifdef DLMS_IGNORE_MALLOC
    memcpy(LDN, tmp, 16);
    GX_OCTET_STRING(ldn.value, LDN, 16);
#else
    var_addBytes(&ldn.value, (unsigned char *)tmp, 16);
#endif

    if ((ret = INIT_OBJECT(securitySetupHighGMac, DLMS_OBJECT_TYPE_SECURITY_SETUP, lnSec)) != 0) return ret;
    BB_ATTACH(securitySetupHighGMac.serverSystemTitle, SERVER_SYSTEM_TITLE, 8);
    BB_ATTACH(securitySetupHighGMac.clientSystemTitle, CLIENT_SYSTEM_TITLE, 8);
    securitySetupHighGMac.securityPolicy = DLMS_SECURITY_POLICY_AUTHENTICATED_ENCRYPTED;
    securitySetupHighGMac.securitySuite = DLMS_SECURITY_SUITE_V0;
    securitySetupHighGMac.minimumInvocationCounter = 1;

    if ((ret = INIT_OBJECT(invocationCounter, DLMS_OBJECT_TYPE_DATA, lnIc)) != 0) return ret;
    GX_UINT32_BYREF(invocationCounter.value, securitySetupHighGMac.minimumInvocationCounter);

    if ((ret = INIT_OBJECT(clock1, DLMS_OBJECT_TYPE_CLOCK, lnClock)) != 0) return ret;
    time_init(&clock1.begin, -1, 3, -1, 2, 0, 0, 0, 0);
    clock1.begin.extraInfo = DLMS_DATE_TIME_EXTRA_INFO_LAST_DAY;
    time_init(&clock1.end, -1, 10, -1, 3, 0, 0, 0, 0);
    clock1.end.extraInfo = DLMS_DATE_TIME_EXTRA_INFO_LAST_DAY;
    clock1.timeZone = 0;
    clock1.deviation = 60;
    clock1.clockBase = DLMS_CLOCK_BASE_FREQUENCY_50;

    if ((ret = INIT_OBJECT(associationNone, DLMS_OBJECT_TYPE_ASSOCIATION_LOGICAL_NAME, lnNone)) != 0) return ret;
    OA_ATTACH(associationNone.objectList, ALL_OBJECTS);
    associationNone.authenticationMechanismName.mechanismId = DLMS_AUTHENTICATION_NONE;
    associationNone.clientSAP = 0x10;
    associationNone.xDLMSContextInfo.maxSendPduSize = associationNone.xDLMSContextInfo.maxReceivePduSize = PDU_BUFFER_SIZE / 2;
    associationNone.xDLMSContextInfo.conformance = DLMS_CONFORMANCE_GET;

    if ((ret = INIT_OBJECT(associationHighGMac, DLMS_OBJECT_TYPE_ASSOCIATION_LOGICAL_NAME, lnGmac)) != 0) return ret;
    associationHighGMac.authenticationMechanismName.mechanismId = DLMS_AUTHENTICATION_HIGH_GMAC;
    OA_ATTACH(associationHighGMac.objectList, ALL_OBJECTS);
    associationHighGMac.clientSAP = 0x1;
    associationHighGMac.xDLMSContextInfo.maxSendPduSize = associationHighGMac.xDLMSContextInfo.maxReceivePduSize = PDU_BUFFER_SIZE;
    associationHighGMac.xDLMSContextInfo.conformance = FULL_CONFORMANCE;
    associationHighGMac.securitySetup = &securitySetupHighGMac;
#ifdef DLMS_IGNORE_MALLOC
    BB_ATTACH(associationHighGMac.xDLMSContextInfo.cypheringInfo, CIPHERING_INFO, 0);
#endif

    if ((ret = INIT_OBJECT(associationQhls, DLMS_OBJECT_TYPE_ASSOCIATION_LOGICAL_NAME, lnQhls)) != 0) return ret;
    associationQhls.authenticationMechanismName.mechanismId = DLMS_AUTHENTICATION_QHLS;
    associationQhls.applicationContextName.contextId = DLMS_APPLICATION_CONTEXT_NAME_LOGICAL_NAME_WITH_CIPHERING;
    OA_ATTACH(associationQhls.objectList, ALL_OBJECTS);
    associationQhls.clientSAP = 0x30;
    associationQhls.xDLMSContextInfo.maxSendPduSize = associationQhls.xDLMSContextInfo.maxReceivePduSize = PDU_BUFFER_SIZE;
    associationQhls.xDLMSContextInfo.conformance = FULL_CONFORMANCE;

    if ((ret = INIT_OBJECT(hdlc, DLMS_OBJECT_TYPE_IEC_HDLC_SETUP, lnHdlc)) != 0) return ret;
    hdlc.communicationSpeed = BAUD == 19200 ? DLMS_BAUD_RATE_19200 : DLMS_BAUD_RATE_9600;
    hdlc.windowSizeReceive = hdlc.windowSizeTransmit = 1;
    hdlc.maximumInfoLengthTransmit = hdlc.maximumInfoLengthReceive = INFO;
    hdlc.inactivityTimeout = 120;
    hdlc.deviceAddress = 0x10;
    settings.hdlc = &hdlc;
    if ((ret = oa_verify(&settings.base.objects)) != 0) return ret;
    return svr_initialize(&settings);
}

/* ---------------------------------------------------------------- server events */
int svr_findObject(dlmsSettings *s, DLMS_OBJECT_TYPE objectType, int sn, unsigned char *ln, gxValueEventArg *e)
{
    (void)sn; (void)ln;
    if (objectType == DLMS_OBJECT_TYPE_ASSOCIATION_LOGICAL_NAME) {
        gxAssociationLogicalName *a[3] = {&associationNone, &associationHighGMac, &associationQhls};
        int i;
        for (i = 0; i < 3; i++)
            if (a[i]->clientSAP == s->clientAddress && a[i]->authenticationMechanismName.mechanismId == s->authentication) {
                e->target = (gxObject *)a[i];
                break;
            }
    }
    return 0;
}

void svr_preRead(dlmsSettings *s, gxValueEventCollection *args)
{
    gxValueEventArg *e;
    int pos;
    (void)s;
    for (pos = 0; pos != args->size; ++pos) {
        if (vec_getByIndex(args, pos, &e) != 0) return;
        if (e->target == BASE(clock1) && e->index == 2) {
            gxtime dt;
            time_now(&dt);
#ifndef DLMS_IGNORE_MALLOC                              /* no-malloc: the library lends byteArr */
            if (e->value.byteArr == NULL) {
                e->value.byteArr = (gxByteBuffer *)gxmalloc(sizeof(gxByteBuffer));
                bb_init(e->value.byteArr);
            }
#endif
            e->error = cosem_setDateTimeAsOctetString(e->value.byteArr, &dt);
            e->value.vt = DLMS_DATA_TYPE_OCTET_STRING;
            e->handled = 1;
        }
    }
}
void svr_preWrite(dlmsSettings *s, gxValueEventCollection *a) { (void)s; (void)a; }
void svr_preAction(dlmsSettings *s, gxValueEventCollection *a) { (void)s; (void)a; }
void svr_postRead(dlmsSettings *s, gxValueEventCollection *a) { (void)s; (void)a; }
void svr_postWrite(dlmsSettings *s, gxValueEventCollection *a) { (void)s; (void)a; }
void svr_postAction(dlmsSettings *s, gxValueEventCollection *a) { (void)s; (void)a; }
void svr_preGet(dlmsSettings *s, gxValueEventCollection *a) { (void)s; (void)a; }
void svr_postGet(dlmsSettings *s, gxValueEventCollection *a) { (void)s; (void)a; }

/* Same rules as the PC example: association by client SAP; server address = logical 1, broadcast or serial. */
unsigned char svr_isTarget(dlmsSettings *s, uint32_t serverAddress, uint32_t clientAddress)
{
    gxAssociationLogicalName *a[3] = {&associationNone, &associationHighGMac, &associationQhls};
    unsigned char broadcast;
    int i;
    for (i = 0; i < 3; i++) {
        if ((uint32_t)(unsigned char)a[i]->clientSAP != clientAddress) continue;
        s->proposedConformance = a[i]->xDLMSContextInfo.conformance;
        s->expectedClientSystemTitle = NULL;
        s->expectedInvocationCounter = NULL;
        s->expectedSecuritySuite = 0;
        s->expectedSecurityPolicy = 0xFF;
        if (a[i]->securitySetup != NULL) {
            if (a[i]->securitySetup->clientSystemTitle.size == 8)
                s->expectedClientSystemTitle = a[i]->securitySetup->clientSystemTitle.data;
            if (a[i]->securitySetup == &securitySetupHighGMac)
                s->expectedInvocationCounter = &securitySetupHighGMac.minimumInvocationCounter;
            s->expectedSecuritySuite = a[i]->securitySetup->securitySuite;
            if (a[i]->securitySetup->securityPolicy != 0) s->expectedSecurityPolicy = a[i]->securitySetup->securityPolicy;
        }
        break;
    }
    if (i == 3) return 0;
    broadcast = (serverAddress & 0x3FFF) == 0x3FFF || (serverAddress & 0x7F) == 0x7F;
    if (broadcast) { s->serverAddress = SERIAL_NUMBER % 10000 + 1000; return 1; }
    return ((serverAddress & 0xFFFFFF00) == 0 && (serverAddress & 0x7F) == 1) ||
           ((serverAddress & 0xFFFF0000) == 0 && (serverAddress & 0x7FFF) == 1) ||
           (serverAddress & 0x3FFF) == SERIAL_NUMBER % 10000 + 1000;
}

DLMS_SOURCE_DIAGNOSTIC svr_validateAuthentication(dlmsServerSettings *s, DLMS_AUTHENTICATION auth, gxByteBuffer *pw)
{
    (void)s; (void)auth; (void)pw;
    return DLMS_SOURCE_DIAGNOSTIC_NONE;          /* no LLS association here; HLS is checked in pass 3/4 */
}

DLMS_ATTRIBUTE_ACCESS svr_getAttributeAccess(dlmsSettings *s, gxObject *obj, unsigned char index)
{
    if (index == 1 || s->authentication == DLMS_AUTHENTICATION_NONE) return DLMS_ACCESS_MODE_READ;
    switch (obj->objectType) {
        case DLMS_OBJECT_TYPE_ASSOCIATION_LOGICAL_NAME: case DLMS_OBJECT_TYPE_DATA: return DLMS_ACCESS_MODE_READ;
        case DLMS_OBJECT_TYPE_IEC_HDLC_SETUP:
            return (index == 2 || index == 7 || index == 8) ? DLMS_ACCESS_MODE_READ_WRITE : DLMS_ACCESS_MODE_READ;
        case DLMS_OBJECT_TYPE_SECURITY_SETUP: return index == 4 ? DLMS_ACCESS_MODE_READ_WRITE : DLMS_ACCESS_MODE_READ;
        default: return DLMS_ACCESS_MODE_READ_WRITE;
    }
}
DLMS_METHOD_ACCESS_MODE svr_getMethodAccess(dlmsSettings *s, gxObject *obj, unsigned char index)
{
    (void)obj; (void)index;
    return s->authentication == DLMS_AUTHENTICATION_NONE ? DLMS_METHOD_ACCESS_MODE_NONE : DLMS_METHOD_ACCESS_MODE_ACCESS;
}

static uint32_t n_assoc;
int svr_connected(dlmsServerSettings *s)
{
    if ((s->base.connected & DLMS_CONNECTION_STATE_DLMS) != 0)
        printf("dlms: associated (client %lu, mechanism %d)\n", (unsigned long)s->base.clientAddress, (int)s->base.authentication);
    return 0;
}
int svr_invalidConnection(dlmsServerSettings *s) { (void)s; printf("dlms: invalid connection\n"); return 0; }
int svr_disconnected(dlmsServerSettings *s)
{
    int rr;
    (void)s;
    n_assoc++;
    rr = rng_reseed();                              /* fresh entropy for the next association */
    printf("mem: disconnect #%lu heap_peak %u stack_peak %u uart_err %lu rx_ovf %lu log_drop %lu\n", (unsigned long)n_assoc,
           (unsigned)board_heap_peak(), (unsigned)board_stack_peak(), (unsigned long)board_uart_errors,
           (unsigned long)board_rx_overflows, (unsigned long)board_log_drops);
#ifdef MALLOC_TRACE
    {
        unsigned i;
        printf("heap: %lu allocations, %lu B requested; callers", (unsigned long)board_alloc_calls, (unsigned long)board_alloc_bytes);
        for (i = 0; i < 8 && board_alloc_caller[i] != 0; i++)
            printf(" %s%08lx", board_alloc_caller[i] >> 31 ? "c:" : "m:", (unsigned long)(board_alloc_caller[i] & 0x7FFFFFFFu));
        printf("\n");
    }
#endif
    printf("rng: reseed %s in %lu cycles; reseeds %lu, rng errors %lu\n", rr == 0 ? "ok" : "FAILED",
           (unsigned long)rng_reseed_cycles, (unsigned long)rng_reseeds, (unsigned long)board_rng_errors);
    return 0;
}
void svr_getDataType(dlmsSettings *s, gxValueEventCollection *a) { (void)s; (void)a; }

/* ---------------------------------------------------------------- main */
int main(void)
{
    uint32_t executeTime = 0;
    int ret;
    board_init();
    setvbuf(stdout, NULL, _IONBF, 0);
#ifdef DLMS_IGNORE_MALLOC
    printf("\ngurux_meter %d MHz, %d Bd, info %d, no-malloc build\n", METER_MHZ, BAUD, INFO);
#else
    printf("\ngurux_meter %d MHz, %d Bd, info %d\n", METER_MHZ, BAUD, INFO);
#endif
    if (rng_init() != 0) { printf("rng: DRBG self-test or instantiation FAILED (rng errors %lu); not serving\n",
                                  (unsigned long)board_rng_errors); for (;;) ; }
    printf("rng: CTR_DRBG AES-256 KAT ok in %lu cycles; instantiated in %lu cycles\n",
           (unsigned long)rng_kat_cycles, (unsigned long)rng_init_cycles);
    memcpy(SERVER_SYSTEM_TITLE, "GRX", 3);
    memcpy(SERVER_SYSTEM_TITLE + 4, &SERIAL_NUMBER, 4);
    bb_attach(&reply, replyFrame, 0, sizeof replyFrame);
    svr_init(&settings, 1, DLMS_INTERFACE_TYPE_HDLC, INFO, PDU_BUFFER_SIZE, frameBuff, sizeof frameBuff, pduBuff, PDU_BUFFER_SIZE);
    BB_ATTACH(settings.base.ctoSChallenge, C2S_CHALLENGE, 0);
    BB_ATTACH(settings.base.stoCChallenge, S2C_CHALLENGE, 0);
#ifdef DLMS_IGNORE_MALLOC
    vec_attach(&settings.transaction.targets, events, 0, sizeof events / sizeof events[0]);
    BB_ATTACH(settings.base.password, PASSWORD, 0);
    settings.base.serializedPdu = &settings.info.data;
#endif
    if ((ret = create_objects()) != 0) { printf("create_objects failed %d\n", ret); for (;;) ; }
#ifdef DLMS_IGNORE_MALLOC
    memcpy(settings.base.cipher.blockCipherKey, BK, 16);
    memcpy(settings.base.cipher.authenticationKey, AK, 16);
    memcpy(settings.base.kek, KEK, 16);
#else
    bb_clear(&settings.base.cipher.blockCipherKey); bb_set(&settings.base.cipher.blockCipherKey, BK, 16);
    bb_clear(&settings.base.cipher.authenticationKey); bb_set(&settings.base.cipher.authenticationKey, AK, 16);
    bb_clear(&settings.base.kek); bb_set(&settings.base.kek, KEK, 16);
#endif
    settings.defaultClock = &clock1;
    {
        uint32_t t0 = board_cycles();
        if (qhls_glue_init(&settings, qhls_keys_txt, &associationQhls) != 0) { printf("qhls_glue_init failed\n"); for (;;) ; }
        printf("boot: key bundles loaded (%s) in %lu cycles; heap %u B, stack %u B\n", DK_FORM_NAME,
               (unsigned long)(board_cycles() - t0), (unsigned)board_heap_peak(), (unsigned)board_stack_peak());
    }
    board_stack_repaint();                          /* peaks below are for associations only */
    printf("ready: SAP 0x10 none, 1 HLS-GMAC, 0x30 Q-HLS; server logical address 1\n");
    for (;;) {
        int c;
        while ((c = board_rx()) >= 0) {
            uint32_t t0 = board_cycles(), dt;
            if (svr_handleRequest3(&settings, (unsigned char)c, &reply) != 0) { bb_clear(&reply); continue; }
            dt = board_cycles() - t0;
            if (reply.size != 0) {
                uint32_t n = reply.size;
                board_tx(reply.data, reply.size);
                bb_clear(&reply);
                if (dt > METER_HZ / 1000u)          /* only requests that took more than 1 ms */
                    printf("frame: reply %lu B after %lu cycles (%lu us)\n", (unsigned long)n, (unsigned long)dt,
                           (unsigned long)(dt / METER_MHZ));
            }
        }
        board_poll();
        (void)board_ms();                           /* keeps the 64-bit cycle clock across wraps */
        if (executeTime <= time_current()) svr_run(&settings, time_current(), &executeTime);
    }
}
