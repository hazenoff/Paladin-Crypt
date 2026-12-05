#ifndef PC_SYM_H
#define PC_SYM_H
#include "pc_keccak.h"

int  pc_hkdf_sha3_512(uint8_t *out, size_t outlen, const uint8_t *ikm, size_t ikmlen,
                      const uint8_t *salt, size_t saltlen, const uint8_t *info, size_t infolen);
void pc_shake256_parts(uint8_t *out, size_t outlen, const uint8_t *a, size_t na, const uint8_t *b, size_t nb,
                       const uint8_t *c, size_t nc);
void pc_xchacha20_xor(uint8_t *buf, size_t n, const uint8_t key[32], const uint8_t nonce[24]);
void pc_aes256_ctr_xor(uint8_t *buf, size_t n, const uint8_t key[32], const uint8_t ctr0[16]);

/* AES block primitive: provided by pc_vcglue.c (VeraCrypt Crypto/Aes*) */
typedef struct { uint8_t opaque[512]; } pc_aes_ctx;
void pc_aes256_setkey(pc_aes_ctx *c, const uint8_t key[32]);
void pc_aes256_block(const pc_aes_ctx *c, const uint8_t in[16], uint8_t out[16]);

/* data-cascade block ciphers (0x40 AES, 0x41 Twofish, 0x42 Serpent): provided by pc_vcglue.c (VeraCrypt Crypto/) */
size_t pc_vc_ks_size(uint8_t lid);
int    pc_vc_cipher_init(uint8_t lid, const uint8_t key[32], void *ks);
void   pc_vc_cipher_blocks(uint8_t lid, void *ks, uint8_t *buf, size_t nblocks, int encrypt);

/* Argon2id: provided by pc_vcglue.c (VeraCrypt Crypto/Argon2). Returns 0 on success. */
int pc_argon2id(uint8_t out[64], const uint8_t *pwd, size_t pwdlen, const uint8_t *salt, size_t saltlen,
                uint32_t t_cost, uint32_t m_cost_kib);

#endif
