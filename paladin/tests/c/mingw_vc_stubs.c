/* Paladin Crypt -- MinGW-only link stubs for test_vcmount (Linux cross-build smoke test). They stand in for VeraCrypt
 * ciphers/asm that Common/Crypto.c references but the test never reaches (no AES-NI flag, no Camellia/Kuznyechik);
 * the Windows build links the real Crypto.lib instead. No headers on purpose (signatures do not matter here). */
#include <stdio.h>
#include <stdlib.h>
#define STUB(name) void name (void) { fprintf (stderr, #name ": stub reached\n"); abort (); }
STUB (ChaCha20RngGetBytes) STUB (ChaCha20RngInit) STUB (ChaCha256Encrypt) STUB (ChaCha256Init)
STUB (aes_hw_cpu_decrypt) STUB (aes_hw_cpu_decrypt_32_blocks) STUB (aes_hw_cpu_encrypt) STUB (aes_hw_cpu_encrypt_32_blocks)
STUB (camellia_decrypt) STUB (camellia_encrypt) STUB (camellia_set_key) STUB (fill_segment_avx2)
STUB (kuznyechik_decrypt_block) STUB (kuznyechik_encrypt_block) STUB (kuznyechik_set_key)
STUB (t1ha2_atonce128) STUB (t1ha_selfcheck__t1ha2)
