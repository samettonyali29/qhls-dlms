# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Samet Tonyalı
# Q-HLS meter, x86 build against OpenSSL 3.5.10 (spec §14). Portable parts: src/qhls.c, src/sha256.c.
OSSL   ?= ../../_install/openssl-3.5.10
CC     ?= gcc
CFLAGS ?= -std=c99 -O2 -g -Wall -Wextra -pedantic -Werror
CPPFLAGS += -Isrc -I$(OSSL)/include
LDLIBS = -L$(OSSL)/lib -Wl,-rpath,$(abspath $(OSSL)/lib) -lcrypto
SRC    = src/qhls.c src/sha256.c src/qhls_crypto_openssl.c src/qhls_drbg.c
VEC    = ../../spec/vectors

all: build/test_vectors build/meter_server build/test_drbg build/dk_export

build/test_vectors: $(SRC) test/test_vectors.c src/*.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(SRC) test/test_vectors.c $(LDLIBS)

build/vectors.txt: $(wildcard $(VEC)/*.json) ../tools/vec2flat.py
	mkdir -p build
	python3 -I ../tools/vec2flat.py $@ $(VEC)/qhls_v0_0*.json $(VEC)/qhls_v0_retry_b.json $(VEC)/qhls_v0_negative.json

test: build/test_vectors build/vectors.txt build/test_drbg
	build/test_vectors build/vectors.txt
	build/test_vectors build/vectors.txt --dk ram | tail -1
	build/test_vectors build/vectors.txt --dk flash | tail -1
	build/test_vectors build/vectors.txt --dk flashcheck | tail -1
	build/test_drbg $(VEC)/ctr_drbg_aes256_df.txt

build/dk_export: $(SRC) src/qhls_keyfile.c test/dk_export.c src/*.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(SRC) src/qhls_keyfile.c test/dk_export.c $(LDLIBS)

build/test_drbg: $(SRC) test/test_drbg.c test/drbg_kat.c test/drbg_kat.h src/*.h
	mkdir -p build
	$(CC) $(CPPFLAGS) -Itest $(CFLAGS) -o $@ $(SRC) test/test_drbg.c test/drbg_kat.c $(LDLIBS)

clean:
	rm -rf build
.PHONY: all test clean

build/meter_server: $(SRC) src/qhls_keyfile.c test/meter_server.c src/*.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(SRC) src/qhls_keyfile.c test/meter_server.c $(LDLIBS)
