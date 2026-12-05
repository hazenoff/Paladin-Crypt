/* Paladin Crypt -- symmetric helpers: HMAC/HKDF-SHA3-512, SHAKE256 over parts, XChaCha20, AES-256-CTR. */
#include "pc_sym.h"

/* ---------------------------------------------------------------- HMAC-SHA3-512 (block = rate = 72) */
static void hmac_sha3_512(uint8_t out[64], const uint8_t *key, size_t keylen,
                          const uint8_t *m1, size_t n1, const uint8_t *m2, size_t n2, const uint8_t *m3, size_t n3)
{
	uint8_t k[PC_SHA3_512_RATE], pad[PC_SHA3_512_RATE], inner[64];
	pc_keccak c;
	unsigned i;

	memset(k, 0, sizeof(k));
	if (keylen > PC_SHA3_512_RATE) pc_sha3_512(k, key, keylen);
	else if (keylen) memcpy(k, key, keylen);

	for (i = 0; i < sizeof(pad); i++) pad[i] = (uint8_t)(k[i] ^ 0x36);
	pc_kc_init(&c, PC_SHA3_512_RATE, 0x06);
	pc_kc_absorb(&c, pad, sizeof(pad));
	if (m1) pc_kc_absorb(&c, m1, n1);
	if (m2) pc_kc_absorb(&c, m2, n2);
	if (m3) pc_kc_absorb(&c, m3, n3);
	pc_kc_finalize(&c);
	pc_kc_squeeze(&c, inner, 64);

	for (i = 0; i < sizeof(pad); i++) pad[i] = (uint8_t)(k[i] ^ 0x5c);
	pc_kc_init(&c, PC_SHA3_512_RATE, 0x06);
	pc_kc_absorb(&c, pad, sizeof(pad));
	pc_kc_absorb(&c, inner, 64);
	pc_kc_finalize(&c);
	pc_kc_squeeze(&c, out, 64);

	PC_WIPE(k, sizeof(k)); PC_WIPE(pad, sizeof(pad)); PC_WIPE(inner, sizeof(inner)); PC_WIPE(&c, sizeof(c));
}

int pc_hkdf_sha3_512(uint8_t *out, size_t outlen, const uint8_t *ikm, size_t ikmlen,
                     const uint8_t *salt, size_t saltlen, const uint8_t *info, size_t infolen)
{
	uint8_t prk[64], t[64];
	size_t done = 0, tl = 0, k;
	uint8_t ctr = 1;

	if (outlen > 255 * 64) return -1;
	hmac_sha3_512(prk, salt, saltlen, ikm, ikmlen, NULL, 0, NULL, 0);   /* empty salt == 64 zero bytes */
	while (done < outlen) {
		hmac_sha3_512(t, prk, 64, tl ? t : NULL, tl, info, infolen, &ctr, 1);
		tl = 64;
		k = outlen - done < 64 ? outlen - done : 64;
		memcpy(out + done, t, k);
		done += k;
		ctr++;
	}
	PC_WIPE(prk, sizeof(prk)); PC_WIPE(t, sizeof(t));
	return 0;
}

void pc_shake256_parts(uint8_t *out, size_t outlen, const uint8_t *a, size_t na, const uint8_t *b, size_t nb,
                       const uint8_t *c3, size_t nc)
{
	pc_keccak c;
	pc_kc_init(&c, PC_SHAKE256_RATE, 0x1F);
	if (a) pc_kc_absorb(&c, a, na);
	if (b) pc_kc_absorb(&c, b, nb);
	if (c3) pc_kc_absorb(&c, c3, nc);
	pc_kc_finalize(&c);
	pc_kc_squeeze(&c, out, outlen);
	PC_WIPE(&c, sizeof(c));
}

/* ---------------------------------------------------------------- AES-256-CTR (128-bit big-endian counter) */
void pc_aes256_ctr_xor(uint8_t *buf, size_t n, const uint8_t key[32], const uint8_t ctr0[16])
{
	pc_aes_ctx ctx;
	uint8_t ctr[16], ks[16];
	size_t i, k;
	int j;

	pc_aes256_setkey(&ctx, key);
	memcpy(ctr, ctr0, 16);
	while (n) {
		pc_aes256_block(&ctx, ctr, ks);
		k = n < 16 ? n : 16;
		for (i = 0; i < k; i++) buf[i] ^= ks[i];
		buf += k;
		n -= k;
		for (j = 15; j >= 0; j--) if (++ctr[j]) break;
	}
	PC_WIPE(&ctx, sizeof(ctx)); PC_WIPE(ctr, sizeof(ctr)); PC_WIPE(ks, sizeof(ks));
}
