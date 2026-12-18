# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Samet Tonyalı
# Gurux Q-HLS meter firmware for the STM32F407G-DISC1 (see README.md).
#   make MHZ=24 BAUD=9600 INFO=128      -> gurux_meter_24_9600_128.elf
ROOT    := ../../..
PQM4    ?= $(ROOT)/pqm4
P256    ?= $(ROOT)/_downloads/p256m4/src
BEARSSL ?= $(ROOT)/_downloads/bearssl/src
GURUX   ?= $(ROOT)/_work/gurux-c-base
QHLS    := ../../c/src
M4      := ../qhls_m4
KEYS    ?= $(ROOT)/_work/interop/gurux_keys.txt
VARIANT ?= m4fstack
MHZ     ?= 24
BAUD    ?= 9600
INFO    ?= 128
# key storage of the meter's static ML-KEM keys (spec §4.3): seed | ram | flash | flashcheck
DK      ?= seed
DKNUM   := $(if $(filter seed,$(DK)),0,$(if $(filter ram,$(DK)),1,$(if $(filter flash,$(DK)),2,$(if $(filter flashcheck,$(DK)),3,$(error DK must be seed, ram, flash or flashcheck)))))
DKSFX   := $(if $(filter seed,$(DK)),,_dk$(DK))
DKDIR   := $(ROOT)/_work/interop/dk
# MALLOC=0: Gurux's no-malloc build (DLMS_IGNORE_MALLOC); the library, the Q-HLS hooks and the meter use static buffers only
MALLOC  ?= 1
MSFX    := $(if $(filter 0,$(MALLOC)),_nomalloc,)
# no-malloc builds: name the callers of newlib's allocator in the log (board.c MALLOC_TRACE)
MTRACE  := $(if $(filter 0,$(MALLOC)),-DMALLOC_TRACE,)
comma   := ,
MWRAP   := $(if $(filter 0,$(MALLOC)),-Wl$(comma)--wrap=_malloc_r -Wl$(comma)--wrap=_calloc_r,)
OPENCM3 := $(PQM4)/libopencm3
B       := build/$(MHZ)_$(BAUD)_$(INFO)$(DKSFX)$(MSFX)
C       := build/common
ELF     := gurux_meter_$(MHZ)_$(BAUD)_$(INFO)$(DKSFX)$(MSFX).elf

CC      := arm-none-eabi-gcc
LD      := arm-none-eabi-ld
OBJCOPY := arm-none-eabi-objcopy
ARCH    := -mcpu=cortex-m4 -mthumb -mfloat-abi=hard -mfpu=fpv4-sp-d16
CFLAGS  := $(ARCH) -std=gnu99 -g -Wall -Wextra -ffunction-sections -fdata-sections
# $(GURUX) reaches the sources here, not only the library build: meter.c includes
# <server.h> and <qhls_glue.h> by name so the checkout can live anywhere.
GXINC   := -I$(GURUX)/development/include -I$(GURUX)/GuruxDLMSSimpleServerExample/src
CPPFLAGS := -DSTM32F4 -DSTM32F407VG -I$(OPENCM3)/include -I$(PQM4)/common -I$(PQM4)/mupq/common $(GXINC)
# Gurux: the vendor's microcontroller set (gxignore.h, ESP32/Arduino; DLMS_IGNORE_NOTIFY left out: server.c calls notify_handlePushConfirmation unguarded) + the Q-HLS, ARQ and secure-RNG options
GXDEF   := -DDLMS_QHLS -DDLMS_HDLC_ARQ -DDLMS_SECURE_RANDOM_GENERATOR -DGX_DLMS_MICROCONTROLLER -DDLMS_USE_EPOCH_TIME \
           -DDLMS_IGNORE_IP6_SETUP -DDLMS_IGNORE_HIGH_SHA256 -DDLMS_IGNORE_HIGH_SHA1 -DDLMS_IGNORE_HIGH_MD5 \
           -DDLMS_IGNORE_CLIENT $(if $(filter 0,$(MALLOC)),-DDLMS_IGNORE_MALLOC)
P256DEF := -Dinclude_p256_verify=0 -Dinclude_p256_sign=0 -Dinclude_p256_raw_scalarmult_generic=0 \
           -Dinclude_p256_raw_scalarmult_base=0 -Dinclude_p256_to_octet_string_uncompressed=0 \
           -Dinclude_p256_to_octet_string_compressed=0 -Dinclude_p256_to_octet_string_hybrid=0 \
           -Dinclude_p256_decompress_point=0
LDFLAGS := --specs=nosys.specs -nostartfiles $(ARCH) -Tlink.ld -Wl,--gc-sections -L$(OPENCM3)/lib
LDLIBS  := -lopencm3_stm32f4 -lc -lm -lgcc

GXSRC   := $(wildcard $(GURUX)/development/src/*.c)
GXDIR   := $(C)/gx$(MSFX)
GXOBJ   := $(patsubst $(GURUX)/development/src/%.c,$(GXDIR)/%.o,$(GXSRC))
CRYPTO  := $(QHLS)/qhls.c $(QHLS)/sha256.c $(QHLS)/qhls_keyfile.c $(QHLS)/qhls_drbg.c $(M4)/qhls_crypto_m4.c \
           $(PQM4)/mupq/common/fips202.c $(PQM4)/common/keccakf1600.S \
           $(PQM4)/common/aes.c $(PQM4)/common/aes-encrypt.S $(PQM4)/common/aes-keyschedule.S \
           $(P256)/p256-cortex-m4.c $(P256)/p256-cortex-m4-asm-gcc.S $(BEARSSL)/src/hash/ghash_ctmul.c
cobj = $(C)/$(notdir $(basename $(1))).o
COBJ := $(foreach f,$(CRYPTO),$(call cobj,$(f)))

all: $(ELF)

$(GXDIR)/%.o: $(GURUX)/development/src/%.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(GXDEF) -O2 $(CFLAGS) -Wno-unused-parameter -Wno-sign-compare -Wno-implicit-fallthrough -c -o $@ $<

define crypto
$(call cobj,$(1)): $(1) $(wildcard $(QHLS)/*.h $(M4)/*.h)
	@mkdir -p $(C)
	$(CC) $(CPPFLAGS) -I$(QHLS) -I$(M4) -I$(P256) -I$(BEARSSL)/inc -I$(BEARSSL)/src $(P256DEF) -DQHLS_NO_FILE -O3 $(CFLAGS) -c -o $$@ $$<
endef
$(foreach f,$(CRYPTO),$(eval $(call crypto,$(f))))

define kem
KDIR$(1) := $(PQM4)/crypto_kem/ml-kem-$(1)/$(VARIANT)
KSRC$(1) := $$(filter-out %/kem.c,$$(wildcard $$(KDIR$(1))/*.c)) $$(wildcard $$(KDIR$(1))/*.S)
$(C)/kem$(1).o: $(M4)/mlkem_wrap.c $$(KSRC$(1))
	@mkdir -p $(C)/k$(1)
	set -e; for f in $$(KSRC$(1)) $(M4)/mlkem_wrap.c; do \
	  $(CC) $(CPPFLAGS) -I$$(KDIR$(1)) -DQC_K=$(1) -O3 $(CFLAGS) -c -o $(C)/k$(1)/$$$$(basename $$$$f).o $$$$f; done
	$(LD) -r -o $(C)/k$(1)/all.o $(C)/k$(1)/*.c.o $(C)/k$(1)/*.S.o
	$(OBJCOPY) --keep-global-symbol=qc_mlkem$(1)_keygen --keep-global-symbol=qc_mlkem$(1)_encaps \
	  --keep-global-symbol=qc_mlkem$(1)_decaps \
	  --keep-global-symbol=qc_mlkem$(1)_expand --keep-global-symbol=qc_mlkem$(1)_decaps_dk $(C)/k$(1)/all.o $$@
endef
$(eval $(call kem,512))
$(eval $(call kem,768))

GLUE := $(GURUX)/GuruxDLMSSimpleServerExample/src/qhls_glue.c
$(B)/qhls_glue.o: $(GLUE) $(GURUX)/GuruxDLMSSimpleServerExample/src/qhls_glue.h $(QHLS)/qhls_keyfile.h Makefile
	@mkdir -p $(B)
	$(CC) $(CPPFLAGS) $(GXDEF) -DQHLS_BAREMETAL -DQHLS_DK_STORE=$(DKNUM) -I. -I$(QHLS) -O2 $(CFLAGS) -Wno-unused-parameter -c -o $@ $<
# provisioned expanded keys (flash forms): written from the key file by the x86 tool impl/c/build/dk_export
$(DKDIR)/dk768.bin $(DKDIR)/dk512.bin: $(KEYS)
	$(MAKE) -s -C ../../c build/dk_export
	@mkdir -p $(DKDIR)
	../../c/build/dk_export $(KEYS) $(DKDIR)
$(B)/dkblob.o: dkblob.S $(DKDIR)/dk768.bin $(DKDIR)/dk512.bin
	@mkdir -p $(B)
	$(CC) $(ARCH) -DDK512='"$(abspath $(DKDIR)/dk512.bin)"' -DDK768='"$(abspath $(DKDIR)/dk768.bin)"' -c -o $@ $<
$(C)/keys.o: keys.S $(KEYS)
	@mkdir -p $(C)
	$(CC) $(ARCH) -DKEYFILE='"$(abspath $(KEYS))"' -c -o $@ $<
$(B)/board.o: board.c board.h Makefile
	@mkdir -p $(B)
	$(CC) $(CPPFLAGS) $(MTRACE) -DMETER_MHZ=$(MHZ) -DBAUD=$(BAUD) -O2 $(CFLAGS) -c -o $@ $<
$(B)/rng.o: rng.c board.h drbg_kat_vec.h $(QHLS)/qhls_drbg.h Makefile
	@mkdir -p $(B)
	$(CC) $(CPPFLAGS) -I$(QHLS) -DMETER_MHZ=$(MHZ) -O2 $(CFLAGS) -c -o $@ $<
$(B)/meter.o: meter.c board.h Makefile
	@mkdir -p $(B)
	$(CC) $(CPPFLAGS) $(GXDEF) $(MTRACE) -DQHLS_DK_STORE=$(DKNUM) -DMETER_MHZ=$(MHZ) -DBAUD=$(BAUD) -DINFO=$(INFO) -O2 $(CFLAGS) -Wno-unused-parameter -c -o $@ $<

$(ELF): $(B)/meter.o $(B)/board.o $(B)/rng.o $(B)/qhls_glue.o $(C)/keys.o $(if $(filter 2 3,$(DKNUM)),$(B)/dkblob.o) $(COBJ) $(C)/kem512.o $(C)/kem768.o $(GXOBJ) link.ld
	$(CC) $(LDFLAGS) -Wl,-Map=$(B)/gurux_meter.map -Wl,-y,malloc -Wl,-y,_malloc_r $(MWRAP) -o $@ $(filter %.o,$^) $(LDLIBS) \
	  > $(B)/malloc_refs.txt 2>&1 || { cat $(B)/malloc_refs.txt; exit 1; }
	@echo "objects referencing malloc: $$(grep -v '/arm-none-eabi/lib/\|board.o: reference to _malloc_r' $(B)/malloc_refs.txt | grep -c 'reference to') (list: $(B)/malloc_refs.txt)"
	arm-none-eabi-size $@

clean:
	rm -rf build gurux_meter_*.elf
.PHONY: all clean
