/* Paladin Crypt -- glue to VeraCrypt's own AES and Argon2id implementations (same code the volume path uses). */
#include "pc_sym.h"
#include "Crypto/Aes.h"
#include "argon2.h"

typedef char pc_aes_ctx_fits[(sizeof(aes_encrypt_ctx) <= sizeof(pc_aes_ctx)) ? 1 : -1];

void pc_aes256_setkey(pc_aes_ctx *c, const uint8_t key[32])
{
	aes_encrypt_key256(key, (aes_encrypt_ctx *)c->opaque);
}

void pc_aes256_block(const pc_aes_ctx *c, const uint8_t in[16], uint8_t out[16])
{
	aes_encrypt(in, out, (const aes_encrypt_ctx *)c->opaque);
}

int pc_argon2id(uint8_t out[64], const uint8_t *pwd, size_t pwdlen, const uint8_t *salt, size_t saltlen,
                uint32_t t_cost, uint32_t m_cost_kib)
{
	/* parallelism 1, as VeraCrypt derive_key_argon2 (Common/Pkcs5.c) */
	return argon2id_hash_raw(t_cost, m_cost_kib, 1, pwd, pwdlen, salt, saltlen, out, 64, NULL) == ARGON2_OK ? 0 : -1;
}
