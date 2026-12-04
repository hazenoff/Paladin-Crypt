/* Paladin Crypt build config for mlkem-native v2.1.0: ML-KEM-1024 only, portable C, core RNG. */
#ifndef PC_MLKEM_CONFIG_H
#define PC_MLKEM_CONFIG_H
#define MLK_CONFIG_PARAMETER_SET 1024
#define MLK_CONFIG_NAMESPACE_PREFIX PC_mlkem
#define MLK_CONFIG_CUSTOM_RANDOMBYTES
#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>
int pc_random(uint8_t *out, size_t n);
static inline int mlk_randombytes(uint8_t *p, size_t n) { return pc_random(p, n); }
#endif
#include "mlkem_native_config.h"
#endif
