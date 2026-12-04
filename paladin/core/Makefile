# Paladin Crypt core -- Linux TEST build only (shared lib for paladin/tests/test_core.py).
# The Windows build integrates these sources into the VeraCrypt projects (Common/Driver); see docs.
VC      := ../../src
OUT     := build
CC      ?= gcc
WARN    := -Wall -Wextra -Wno-unused-parameter
CFLAGS  := -O2 -fPIC -g $(WARN) -DTC_UNIX -DTC_LINUX -DARGON2_NO_THREADS -Ithird_party/oqs-shim -Ithird_party/mlkem-native -Ithird_party/mldsa-native -DPQCHQC_NAMESPACE_PREFIX=PC_HQC5_ -DHQC_ARCH_REF=1 \
           -I. -I$(VC) -I$(VC)/Crypto -I$(VC)/Crypto/Argon2/include
HQCFLAGS:= -DHQC_ARCH_REF=1 -DPQCHQC_NAMESPACE_PREFIX=PC_HQC5_ -DUSE_OQS_RANDOMBYTES -Ithird_party/oqs-shim -I.
MLKFLAGS:= -Ithird_party/mlkem-native -DMLK_CONFIG_FILE='"pc_mlkem_config.h"'

CORE    := pc_keccak.c pc_sym.c pc_core.c pc_vcglue.c pc_testapi.c
HQC     := $(wildcard third_party/hqc5/*.c)
SLH     := third_party/slhdsa-c/slh_dsa.c third_party/slhdsa-c/slh_shake.c third_party/slhdsa-c/sha3_api.c third_party/slhdsa-c/sha3_f1600.c
VCSRC   := $(VC)/Crypto/Aescrypt.c $(VC)/Crypto/Aeskey.c $(VC)/Crypto/Aestab.c $(VC)/Crypto/cpu.c \
           $(VC)/Crypto/Argon2/src/argon2.c $(VC)/Crypto/Argon2/src/core.c $(VC)/Crypto/Argon2/src/ref.c \
           $(VC)/Crypto/Argon2/src/opt_sse2.c $(VC)/Crypto/Argon2/src/selftest.c \
           $(VC)/Crypto/Argon2/src/blake2/blake2b.c $(VC)/Crypto/Sha2Intel.c
VCAVX2  := $(VC)/Crypto/Argon2/src/opt_avx2.c

OBJS := $(CORE:%.c=$(OUT)/core/%.o) $(HQC:third_party/hqc5/%.c=$(OUT)/hqc/%.o) $(OUT)/mlkem.o $(OUT)/mldsa.o $(SLH:third_party/slhdsa-c/%.c=$(OUT)/slh/%.o) \
        $(OUT)/monocypher.o $(VCSRC:$(VC)/%.c=$(OUT)/vc/%.o) $(OUT)/vc/argon2_avx2.o

all: $(OUT)/libpccore.so $(OUT)/test_vectors

$(OUT)/test_vectors: ../tests/c/test_vectors.c $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^

$(OUT)/libpccore.so: $(OBJS)
	$(CC) -shared -o $@ $^

$(OUT)/core/%.o: %.c *.h
	@mkdir -p $(dir $@); $(CC) $(CFLAGS) -c $< -o $@
$(OUT)/hqc/%.o: third_party/hqc5/%.c
	@mkdir -p $(dir $@); $(CC) -O2 -fPIC $(HQCFLAGS) -c $< -o $@
$(OUT)/mlkem.o: third_party/mlkem-native/mlkem_native.c pc_mlkem_config.h
	@mkdir -p $(dir $@); $(CC) -O2 -fPIC -std=c99 -I. $(MLKFLAGS) -c $< -o $@
$(OUT)/mldsa.o: third_party/mldsa-native/mldsa_native.c pc_mldsa_config.h
	@mkdir -p $(dir $@); $(CC) -O2 -fPIC -std=c99 -I. -Ithird_party/mldsa-native -DMLD_CONFIG_FILE='"pc_mldsa_config.h"' -c $< -o $@
$(OUT)/slh/%.o: third_party/slhdsa-c/%.c
	@mkdir -p $(dir $@); $(CC) -O2 -fPIC -Ithird_party/oqs-shim -c $< -o $@
$(OUT)/monocypher.o: third_party/monocypher/monocypher.c
	@mkdir -p $(dir $@); $(CC) -O2 -fPIC -c $< -o $@
$(OUT)/vc/%.o: $(VC)/%.c
	@mkdir -p $(dir $@); $(CC) $(CFLAGS) -msse2 -mssse3 -msse4.1 -maes -mpclmul -msha -Wno-implicit-fallthrough -Wno-type-limits -Wno-strict-aliasing -c $< -o $@

$(OUT)/vc/argon2_avx2.o: $(VCAVX2)
	@mkdir -p $(dir $@); $(CC) $(CFLAGS) -mavx2 -c $< -o $@

clean:
	rm -rf $(OUT)
.PHONY: all clean
