/* Paladin Crypt build config for mldsa-native v2.1.0: ML-DSA-87 only, portable C, core RNG. */
#ifndef PC_MLDSA_CONFIG_H
#define PC_MLDSA_CONFIG_H
#define MLD_CONFIG_PARAMETER_SET 87
#define MLD_CONFIG_NAMESPACE_PREFIX PC_mldsa
#define MLD_CONFIG_CUSTOM_RANDOMBYTES
#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>
int pc_random(uint8_t *out, size_t n);
static inline int mld_randombytes(uint8_t *p, size_t n) { return pc_random(p, n); }
#endif
#include "mldsa_native_config.h"
#endif
