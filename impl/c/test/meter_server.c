// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Samet Tonyalı
/* Q-HLS meter over TCP with the DLMS wrapper (IEC 62056-47: version 0x0001, source wPort, destination wPort,
 * length). The client's source wPort is SAP_C (T03) and the destination wPort is LDA_S (T04).
 * Real randomness (OpenSSL RAND_bytes). Test keys from impl/tools/provision_test_keys.py.
 * usage: meter_server KEYFILE PORT CONNECTIONS   (exits after CONNECTIONS client connections) */
#define _POSIX_C_SOURCE 200809L
#include "qhls_keyfile.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int sys_rng(void *ctx, const char *label, uint8_t *out, size_t n) { (void)ctx; (void)label; return RAND_bytes(out, (int)n) == 1 ? 0 : -1; }
static int read_full(int fd, uint8_t *b, size_t n) { while (n) { ssize_t r = read(fd, b, n); if (r <= 0) return -1; b += r; n -= (size_t)r; } return 0; }
static int write_full(int fd, const uint8_t *b, size_t n) { while (n) { ssize_t r = write(fd, b, n); if (r <= 0) return -1; b += r; n -= (size_t)r; } return 0; }

int main(int argc, char **argv) {
    static qhls_keyfile kf;
    static qhls_meter_cfg cfg;
    static qhls_meter m;
    static uint8_t in[4096], out[QHLS_APDU_MAX + 8];
    int port, conns, ls, one = 1, i;
    uint16_t lda;
    struct sockaddr_in sa;
    if (argc != 4) { fprintf(stderr, "usage: meter_server KEYFILE PORT CONNECTIONS\n"); return 2; }
    if (qhls_keyfile_load(argv[1], &kf) != 0) return 1;
    port = atoi(argv[2]); conns = atoi(argv[3]); lda = kf.lda;
    memcpy(cfg.st_s, kf.st_s, 8);
    cfg.bundles = kf.own; cfg.n_bundles = kf.n_own; cfg.clients = &kf.client; cfg.n_clients = 1;
    cfg.allowed[0] = 1; cfg.allowed[1] = 2; cfg.allowed[2] = 3; cfg.allowed[3] = 4; cfg.n_allowed = 4;
    cfg.carriage_b = 1; cfg.conformance = 0x00181D; cfg.max_pdu = 0x1000; cfg.rng = sys_rng;
    ls = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    memset(&sa, 0, sizeof sa); sa.sin_family = AF_INET; sa.sin_port = htons((uint16_t)port); sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(ls, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(ls, 1) != 0) { perror("bind/listen"); return 1; }
    printf("meter_server: listening on 127.0.0.1:%d, LDA %u, %d bundles\n", port, lda, (int)kf.n_own); fflush(stdout);
    for (i = 0; i < conns; i++) {
        int s = accept(ls, NULL, NULL);
        int apdus = 0;
        if (s < 0) break;
        qhls_meter_init(&m, &cfg);
        for (;;) {
            uint8_t h[8];
            size_t len, ol;
            uint16_t src, dst;
            time_t now = time(NULL); struct tm tm; localtime_r(&now, &tm);
            cfg.clock[0] = (uint8_t)((tm.tm_year + 1900) >> 8); cfg.clock[1] = (uint8_t)(tm.tm_year + 1900);
            cfg.clock[2] = (uint8_t)(tm.tm_mon + 1); cfg.clock[3] = (uint8_t)tm.tm_mday; cfg.clock[4] = (uint8_t)(tm.tm_wday == 0 ? 7 : tm.tm_wday);
            cfg.clock[5] = (uint8_t)tm.tm_hour; cfg.clock[6] = (uint8_t)tm.tm_min; cfg.clock[7] = (uint8_t)tm.tm_sec; cfg.clock[8] = 0;
            cfg.clock[9] = 0x80; cfg.clock[10] = 0x00; cfg.clock[11] = 0x00;
            if (read_full(s, h, 8) != 0) break;
            src = (uint16_t)(h[2] << 8 | h[3]); dst = (uint16_t)(h[4] << 8 | h[5]); len = (size_t)(h[6] << 8 | h[7]);
            if (h[0] != 0 || h[1] != 1 || len > sizeof in || read_full(s, in, len) != 0) break;
            if (dst != lda) break;
            if (qhls_meter_handle(&m, in, len, src, dst, out + 8, QHLS_APDU_MAX, &ol) != 0) break;
            out[0] = 0; out[1] = 1; out[2] = h[4]; out[3] = h[5]; out[4] = h[2]; out[5] = h[3]; out[6] = (uint8_t)(ol >> 8); out[7] = (uint8_t)ol;
            if (write_full(s, out, ol + 8) != 0) break;
            apdus++;
        }
        printf("meter_server: connection %d closed after %d APDUs, state %s, last_fail %s\n", i + 1, apdus,
               m.state == QHLS_ASSOCIATED ? "ASSOCIATED" : m.state == QHLS_IDLE ? "IDLE" : "pending", m.last_fail ? m.last_fail : "-");
        fflush(stdout);
        close(s);
    }
    close(ls);
    return 0;
}
