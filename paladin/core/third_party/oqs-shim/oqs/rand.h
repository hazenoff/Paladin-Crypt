/* Paladin Crypt shim for <oqs/rand.h>: HQC randomness comes from the core RNG (pc_set_rng).
 * pc_kem.c checks the RNG works before every HQC call, so the ignored return here cannot hide a failure
 * that went unnoticed: the KEM step reports PC_ERR_KEM if the RNG was not set. */
#ifndef PC_OQS_SHIM_RAND_H
#define PC_OQS_SHIM_RAND_H
#include "pc_core.h"
static inline void OQS_randombytes(uint8_t *out, size_t n) { (void)pc_random(out, n); }
#endif
