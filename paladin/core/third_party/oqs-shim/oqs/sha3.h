/* Paladin Crypt shim: the subset of liboqs <oqs/sha3.h> used by the HQC reference code, mapped to pc_keccak. */
#ifndef PC_OQS_SHIM_SHA3_H
#define PC_OQS_SHIM_SHA3_H
#include "pc_keccak.h"

typedef struct { pc_keccak k; } OQS_SHA3_sha3_256_inc_ctx;
typedef struct { pc_keccak k; } OQS_SHA3_sha3_512_inc_ctx;
typedef struct { pc_keccak k; } OQS_SHA3_shake256_inc_ctx;

static inline void OQS_SHA3_sha3_256_inc_init(OQS_SHA3_sha3_256_inc_ctx *s) { pc_kc_init(&s->k, PC_SHA3_256_RATE, 0x06); }
static inline void OQS_SHA3_sha3_256_inc_absorb(OQS_SHA3_sha3_256_inc_ctx *s, const uint8_t *in, size_t n) { pc_kc_absorb(&s->k, in, n); }
static inline void OQS_SHA3_sha3_256_inc_finalize(uint8_t *out, OQS_SHA3_sha3_256_inc_ctx *s) { pc_kc_finalize(&s->k); pc_kc_squeeze(&s->k, out, 32); }
static inline void OQS_SHA3_sha3_256_inc_ctx_release(OQS_SHA3_sha3_256_inc_ctx *s) { PC_WIPE(s, sizeof(*s)); }

static inline void OQS_SHA3_sha3_512_inc_init(OQS_SHA3_sha3_512_inc_ctx *s) { pc_kc_init(&s->k, PC_SHA3_512_RATE, 0x06); }
static inline void OQS_SHA3_sha3_512_inc_absorb(OQS_SHA3_sha3_512_inc_ctx *s, const uint8_t *in, size_t n) { pc_kc_absorb(&s->k, in, n); }
static inline void OQS_SHA3_sha3_512_inc_finalize(uint8_t *out, OQS_SHA3_sha3_512_inc_ctx *s) { pc_kc_finalize(&s->k); pc_kc_squeeze(&s->k, out, 64); }
static inline void OQS_SHA3_sha3_512_inc_ctx_release(OQS_SHA3_sha3_512_inc_ctx *s) { PC_WIPE(s, sizeof(*s)); }

static inline void OQS_SHA3_shake256_inc_init(OQS_SHA3_shake256_inc_ctx *s) { pc_kc_init(&s->k, PC_SHAKE256_RATE, 0x1F); }
static inline void OQS_SHA3_shake256_inc_absorb(OQS_SHA3_shake256_inc_ctx *s, const uint8_t *in, size_t n) { pc_kc_absorb(&s->k, in, n); }
static inline void OQS_SHA3_shake256_inc_finalize(OQS_SHA3_shake256_inc_ctx *s) { pc_kc_finalize(&s->k); }
static inline void OQS_SHA3_shake256_inc_squeeze(uint8_t *out, size_t n, OQS_SHA3_shake256_inc_ctx *s) { pc_kc_squeeze(&s->k, out, n); }
static inline void OQS_SHA3_shake256_inc_ctx_release(OQS_SHA3_shake256_inc_ctx *s) { PC_WIPE(s, sizeof(*s)); }

#endif
