/* Paladin Crypt -- glue to VeraCrypt's own AES and Argon2id implementations (same code the volume path uses). */
#include "pc_sym.h"
#include "Crypto/Aes.h"
#include "Crypto/Twofish.h"
#include "Crypto/SerpentFast.h"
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

/* ---------------------------------------------------------------- data-cascade block ciphers (spec 4a)
 * VeraCrypt's own AES / Twofish / Serpent code (Crypto/), the code the volume path uses. One schedule holds
 * the encrypt and decrypt state. XTS itself is in pc_layers.c. */
typedef struct { aes_encrypt_ctx e; aes_decrypt_ctx d; } pc_vc_aes;
#define PC_SERPENT_KS (140 * 4)       /* Common/Crypto.h SERPENT_KS */

size_t pc_vc_ks_size(uint8_t lid)
{
	switch (lid) {
	case 0x40: return sizeof(pc_vc_aes);
	case 0x41: return sizeof(TwofishInstance);
	case 0x42: return PC_SERPENT_KS;
	default: return 0;
	}
}

int pc_vc_cipher_init(uint8_t lid, const uint8_t key[32], void *ks)
{
	switch (lid) {
	case 0x40:
		if (aes_encrypt_key256(key, &((pc_vc_aes *)ks)->e) != EXIT_SUCCESS) return -1;
		if (aes_decrypt_key256(key, &((pc_vc_aes *)ks)->d) != EXIT_SUCCESS) return -1;
		return 0;
	case 0x41: twofish_set_key((TwofishInstance *)ks, (const u4byte *)key); return 0;
	case 0x42: serpent_set_key(key, (unsigned __int8 *)ks); return 0;
	default: return -1;
	}
}

void pc_vc_cipher_blocks(uint8_t lid, void *ks, uint8_t *buf, size_t nblocks, int encrypt)
{
	size_t i;
	switch (lid) {
	case 0x40:
		for (i = 0; i < nblocks; i++, buf += 16) {
			if (encrypt) aes_encrypt(buf, buf, &((pc_vc_aes *)ks)->e);
			else aes_decrypt(buf, buf, &((pc_vc_aes *)ks)->d);
		}
		break;
	case 0x41:
		for (i = 0; i < nblocks; i++, buf += 16) {
			if (encrypt) twofish_encrypt((TwofishInstance *)ks, (void *)buf, (void *)buf);
			else twofish_decrypt((TwofishInstance *)ks, (void *)buf, (void *)buf);
		}
		break;
	case 0x42:
		if (encrypt) serpent_encrypt_blocks(buf, buf, nblocks, (unsigned __int8 *)ks);
		else serpent_decrypt_blocks(buf, buf, nblocks, (unsigned __int8 *)ks);
		break;
	}
}
