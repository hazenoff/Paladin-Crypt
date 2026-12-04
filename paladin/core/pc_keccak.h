/* Paladin Crypt -- Keccak-f[1600] sponge: SHA3-256/512, SHAKE256, cSHAKE256, KMAC256 (FIPS 202, SP 800-185). */
#ifndef PC_KECCAK_H
#define PC_KECCAK_H
#include "pc_platform.h"

typedef struct {
	uint64_t st[25];
	unsigned rate;     /* bytes */
	unsigned pos;
	uint8_t dsbyte;    /* 0x06 SHA3, 0x1F SHAKE, 0x04 cSHAKE */
	int squeezing;
} pc_keccak;

void pc_kc_init(pc_keccak *c, unsigned rate, uint8_t dsbyte);
void pc_kc_absorb(pc_keccak *c, const uint8_t *in, size_t n);
void pc_kc_finalize(pc_keccak *c);
void pc_kc_squeeze(pc_keccak *c, uint8_t *out, size_t n);

void pc_sha3_256(uint8_t out[32], const uint8_t *in, size_t n);
void pc_sha3_512(uint8_t out[64], const uint8_t *in, size_t n);
#define PC_SHA3_256_RATE 136
#define PC_SHA3_512_RATE 72
#define PC_SHAKE256_RATE 136

/* KMAC256(K, X, L bytes, S) one-shot over up to 3 data parts (NULL parts skipped) */
void pc_kmac256(uint8_t *out, size_t outlen, const uint8_t *key, size_t keylen,
                const uint8_t *custom, size_t customlen,
                const uint8_t *x1, size_t n1, const uint8_t *x2, size_t n2, const uint8_t *x3, size_t n3);

#endif
