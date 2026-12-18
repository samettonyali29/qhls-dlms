# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Samet Tonyalı
# Q-HLS meter on the STM32F407G-DISC1: on-target KAT + benchmark (see README.md).
#   make                 -> qhls_m4_24.elf (24 MHz, 0 wait states, pqm4's benchmark clock) and qhls_m4_168.elf
#   make VARIANT=m4fspeed  (pqm4 ML-KEM variant; default m4fstack)
#   python3 -I capture.py qhls_m4_24.elf results/m4fstack_24.log
ROOT    := ../../..
PQM4    ?= $(ROOT)/pqm4
P256    ?= $(ROOT)/_downloads/p256m4/src
BEARSSL ?= $(ROOT)/_downloads/bearssl/src
QHLS    := ../../c/src
VECTORS ?= ../../c/build/vectors.txt
VARIANT ?= m4fstack
REPS    ?= 3
BAUD    ?= 115200
OPENCM3 := $(PQM4)/libopencm3
B       := build/$(VARIANT)

CC      := arm-none-eabi-gcc
LD      := arm-none-eabi-ld
OBJCOPY := arm-none-eabi-objcopy
ARCH    := -mcpu=cortex-m4 -mthumb -mfloat-abi=hard -mfpu=fpv4-sp-d16
CFLAGS  := $(ARCH) -O3 -std=gnu99 -g -Wall -Wextra -ffunction-sections -fdata-sections
CPPFLAGS := -DSTM32F4 -DSTM32F4CCM -DSTM32F407VG -DPQM4 -DSERIAL_BAUD=$(BAUD) \
            -I$(OPENCM3)/include -I$(PQM4)/common -I$(PQM4)/mupq/common
P256DEF := -Dinclude_p256_verify=0 -Dinclude_p256_sign=0 -Dinclude_p256_raw_scalarmult_generic=0 \
           -Dinclude_p256_raw_scalarmult_base=0 -Dinclude_p256_to_octet_string_uncompressed=0 \
           -Dinclude_p256_to_octet_string_compressed=0 -Dinclude_p256_to_octet_string_hybrid=0 \
           -Dinclude_p256_decompress_point=0
LDFLAGS := --specs=nosys.specs -nostartfiles -ffreestanding $(ARCH) -T$(PQM4)/ldscripts/stm32f4discovery.ld \
           -Wl,--gc-sections -L$(OPENCM3)/lib \
           $(foreach f,_sbrk _close _isatty _kill _lseek _read _write _fstat _getpid,-Wl,--wrap=$(f))
LDLIBS  := -lopencm3_stm32f4 -lc -lgcc

# third-party and shared sources: name -> object under $(B)
COMMON := $(QHLS)/qhls.c $(QHLS)/sha256.c qhls_crypto_m4.c \
          $(PQM4)/mupq/common/fips202.c $(PQM4)/common/keccakf1600.S \
          $(PQM4)/common/aes.c $(PQM4)/common/aes-encrypt.S $(PQM4)/common/aes-keyschedule.S \
          $(PQM4)/common/hal-opencm3.c $(PQM4)/common/randombytes.c \
          $(P256)/p256-cortex-m4.c $(P256)/p256-cortex-m4-asm-gcc.S \
          $(BEARSSL)/src/hash/ghash_ctmul.c vectors.S \
          $(QHLS)/qhls_drbg.c ../../c/test/drbg_kat.c drbgvec.S
obj = $(B)/$(notdir $(basename $(1))).o
COBJ := $(foreach f,$(COMMON),$(call obj,$(f)))

all: qhls_m4_24.elf qhls_m4_168.elf

define compile
$(call obj,$(1)): $(1) $(wildcard *.h $(QHLS)/*.h) Makefile
	@mkdir -p $(B)
	$(CC) $(CPPFLAGS) $(2) $(CFLAGS) -c -o $$@ $$<
endef
$(eval $(call compile,$(QHLS)/qhls.c,-I$(QHLS)))
$(eval $(call compile,$(QHLS)/sha256.c,-I$(QHLS)))
$(eval $(call compile,qhls_crypto_m4.c,-I$(QHLS) -I$(P256) $(P256DEF)))
$(eval $(call compile,$(PQM4)/mupq/common/fips202.c,))
$(eval $(call compile,$(PQM4)/common/keccakf1600.S,))
$(eval $(call compile,$(PQM4)/common/aes.c,))
$(eval $(call compile,$(PQM4)/common/aes-encrypt.S,))
$(eval $(call compile,$(PQM4)/common/aes-keyschedule.S,))
$(eval $(call compile,$(PQM4)/common/hal-opencm3.c,))
$(eval $(call compile,$(PQM4)/common/randombytes.c,))
$(eval $(call compile,$(P256)/p256-cortex-m4.c,-I$(P256) $(P256DEF)))
$(eval $(call compile,$(P256)/p256-cortex-m4-asm-gcc.S,-I$(P256) $(P256DEF)))
$(eval $(call compile,$(BEARSSL)/src/hash/ghash_ctmul.c,-I$(BEARSSL)/inc -I$(BEARSSL)/src))
$(eval $(call compile,vectors.S,-DVECFILE='"$(abspath $(VECTORS))"'))
$(B)/vectors.o: $(VECTORS)
$(eval $(call compile,$(QHLS)/qhls_drbg.c,-I$(QHLS)))
$(eval $(call compile,../../c/test/drbg_kat.c,-I$(QHLS)))
DRBGVEC ?= ../../../spec/vectors/ctr_drbg_aes256_df.txt
$(eval $(call compile,drbgvec.S,-DDRBGFILE='"$(abspath $(DRBGVEC))"'))
$(B)/drbgvec.o: $(DRBGVEC)

# One relocatable object per ML-KEM parameter set; only the three qc_mlkem<K>_* wrappers stay global.
define kem
KDIR$(1) := $(PQM4)/crypto_kem/ml-kem-$(1)/$(VARIANT)
KSRC$(1) := $$(filter-out %/kem.c,$$(wildcard $$(KDIR$(1))/*.c)) $$(wildcard $$(KDIR$(1))/*.S)
$(B)/kem$(1).o: mlkem_wrap.c $$(KSRC$(1)) Makefile
	@mkdir -p $(B)/k$(1)
	set -e; for f in $$(KSRC$(1)) mlkem_wrap.c; do \
	  $(CC) $(CPPFLAGS) -I$$(KDIR$(1)) -DQC_K=$(1) $(CFLAGS) -c -o $(B)/k$(1)/$$$$(basename $$$$f).o $$$$f; done
	$(LD) -r -o $(B)/k$(1)/all.o $(B)/k$(1)/*.c.o $(B)/k$(1)/*.S.o
	$(OBJCOPY) --keep-global-symbol=qc_mlkem$(1)_keygen --keep-global-symbol=qc_mlkem$(1)_encaps \
	  --keep-global-symbol=qc_mlkem$(1)_decaps \
	  --keep-global-symbol=qc_mlkem$(1)_expand --keep-global-symbol=qc_mlkem$(1)_decaps_dk $(B)/k$(1)/all.o $$@
endef
$(eval $(call kem,512))
$(eval $(call kem,768))

$(B)/main_24.o: main.c $(wildcard *.h $(QHLS)/*.h) Makefile
	@mkdir -p $(B)
	$(CC) $(CPPFLAGS) -I$(QHLS) -DQHLS_CLOCK=CLOCK_BENCHMARK -DREPS=$(REPS) -DVARIANT='"$(VARIANT)"' $(CFLAGS) -c -o $@ $<
$(B)/main_168.o: main.c $(wildcard *.h $(QHLS)/*.h) Makefile
	@mkdir -p $(B)
	$(CC) $(CPPFLAGS) -I$(QHLS) -DQHLS_CLOCK=CLOCK_FAST -DREPS=$(REPS) -DVARIANT='"$(VARIANT)"' $(CFLAGS) -c -o $@ $<

qhls_m4_%.elf: $(B)/main_%.o $(COBJ) $(B)/kem512.o $(B)/kem768.o
	$(CC) $(LDFLAGS) -Wl,-Map=$(B)/$(@:.elf=.map) -o $(B)/$@ $^ $(LDLIBS)
	cp $(B)/$@ $@
	arm-none-eabi-size $@

clean:
	rm -rf build qhls_m4_*.elf
.PHONY: all clean
