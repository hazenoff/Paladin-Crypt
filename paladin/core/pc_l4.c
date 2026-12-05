/* Paladin Crypt -- L4 data layers (SPEC-FORMAT-v1 section 4b). Depends only on pc_chacha.c, so the driver
 * compiles it too (Common/Crypto.c applies L4 in EncryptDataUnits). Threefish-1024 (0x43), XChaCha20 (0x44).
 *
 * Threefish-1024 per Skein 1.3 (1 Oct 2010) sections 3.3.1-3.3.2, key-schedule constant C240; 80 rounds,
 * rotation table R_{d,j} (Nw = 16) and word permutation pi from Tables 3-4. Written from the specification and
 * checked against the Skein reference code (pyskein) by paladin/tests/test_core.py; vectors V6/V7.
 *
 * Data unit = 512 bytes, numbered as VeraCrypt XTS data units (absolute byte offset / 512).
 *   0x43: key = K[128] || TB[16]; block j (0..3) of unit u: tweak = TB XOR (LE64(u) || LE64(j)).
 *   0x44: key[32]; unit u XOR XChaCha20(key, nonce = LE64(u) || 0^16, counter 0).
 */
#include <string.h>
#include "pc_core.h"
#include "pc_sym.h"
#include "pc_platform.h"

#define TF_W 16
#define TF_ROUNDS 80
#define C240 0x1BD11BDAA9FC1A22ULL

static const uint8_t R[8][8] = {
	{ 24, 13,  8, 47,  8, 17, 22, 37 }, { 38, 19, 10, 55, 49, 18, 23, 52 },
	{ 33,  4, 51, 13, 34, 41, 59, 17 }, {  5, 20, 48, 41, 47, 28, 16, 25 },
	{ 41,  9, 37, 31, 12, 47, 44, 30 }, { 16, 34, 56, 51,  4, 53, 42, 41 },
	{ 31, 44, 47, 46, 19, 42, 44, 25 }, {  9, 48, 35, 52, 23, 31, 37, 20 } };
static const uint8_t PI[16] = { 0, 9, 2, 13, 6, 11, 4, 15, 10, 7, 12, 3, 14, 5, 8, 1 };

static uint64_t ld64(const uint8_t *p)
{
	uint64_t v = 0;
	int i;
	for (i = 7; i >= 0; i--) v = (v << 8) | p[i];
	return v;
}

static void st64(uint8_t *p, uint64_t v)
{
	int i;
	for (i = 0; i < 8; i++) { p[i] = (uint8_t)v; v >>= 8; }
}

static uint64_t rotl(uint64_t x, unsigned r) { return (x << r) | (x >> (64 - r)); }
static uint64_t rotr(uint64_t x, unsigned r) { return (x >> r) | (x << (64 - r)); }

typedef struct { uint64_t k[TF_W + 1]; uint64_t t[3]; } tf_ctx;

static void tf_init(tf_ctx *c, const uint8_t key[128], const uint8_t tweak[16])
{
	int i;
	c->k[TF_W] = C240;
	for (i = 0; i < TF_W; i++) { c->k[i] = ld64(key + 8 * i); c->k[TF_W] ^= c->k[i]; }
	c->t[0] = ld64(tweak);
	c->t[1] = ld64(tweak + 8);
	c->t[2] = c->t[0] ^ c->t[1];
}

static uint64_t subkey(const tf_ctx *c, unsigned s, unsigned i)
{
	uint64_t v = c->k[(s + i) % (TF_W + 1)];
	if (i == 13) v += c->t[s % 3];
	else if (i == 14) v += c->t[(s + 1) % 3];
	else if (i == 15) v += s;
	return v;
}

void pc_threefish1024_encrypt(const uint8_t key[128], const uint8_t tweak[16], const uint8_t in[128], uint8_t out[128])
{
	tf_ctx c;
	uint64_t v[TF_W], f[TF_W], y0;
	unsigned d, i, j;
	tf_init(&c, key, tweak);
	for (i = 0; i < TF_W; i++) v[i] = ld64(in + 8 * i);
	for (d = 0; d < TF_ROUNDS; d++) {
		if (d % 4 == 0)
			for (i = 0; i < TF_W; i++) v[i] += subkey(&c, d / 4, i);
		for (j = 0; j < 8; j++) {
			y0 = v[2 * j] + v[2 * j + 1];
			f[2 * j] = y0;
			f[2 * j + 1] = rotl(v[2 * j + 1], R[d % 8][j]) ^ y0;
		}
		for (i = 0; i < TF_W; i++) v[i] = f[PI[i]];
	}
	for (i = 0; i < TF_W; i++) st64(out + 8 * i, v[i] + subkey(&c, TF_ROUNDS / 4, i));
	PC_WIPE(&c, sizeof(c)); PC_WIPE(v, sizeof(v)); PC_WIPE(f, sizeof(f));
}

void pc_threefish1024_decrypt(const uint8_t key[128], const uint8_t tweak[16], const uint8_t in[128], uint8_t out[128])
{
	tf_ctx c;
	uint64_t v[TF_W], f[TF_W], x1;
	unsigned d, i, j;
	tf_init(&c, key, tweak);
	for (i = 0; i < TF_W; i++) v[i] = ld64(in + 8 * i) - subkey(&c, TF_ROUNDS / 4, i);
	for (d = TF_ROUNDS; d-- > 0;) {
		for (i = 0; i < TF_W; i++) f[PI[i]] = v[i];
		for (j = 0; j < 8; j++) {
			x1 = rotr(f[2 * j + 1] ^ f[2 * j], R[d % 8][j]);
			v[2 * j] = f[2 * j] - x1;
			v[2 * j + 1] = x1;
		}
		if (d % 4 == 0)
			for (i = 0; i < TF_W; i++) v[i] -= subkey(&c, d / 4, i);
	}
	for (i = 0; i < TF_W; i++) st64(out + 8 * i, v[i]);
	PC_WIPE(&c, sizeof(c)); PC_WIPE(v, sizeof(v)); PC_WIPE(f, sizeof(f));
}

static int l4_crypt(uint8_t lid, const uint8_t *key, size_t keylen, uint64_t unit, uint8_t *buf, size_t len, int enc)
{
	uint8_t tw[16], nonce[24], blk[128];
	size_t n, units;
	unsigned j;
	if ((!buf && len) || len % PC_DATA_UNIT) return PC_ERR_ARG;
	units = len / PC_DATA_UNIT;
	if (units && unit > UINT64_MAX - (uint64_t)(units - 1)) return PC_ERR_ARG;   /* unit numbers must not wrap */
	if (lid == PC_L4_THREEFISH) {
		if (!key || keylen != PC_L4_THREEFISH_KEY) return PC_ERR_ARG;
	} else if (lid == PC_L4_XCHACHA) {
		if (!key || keylen != PC_L4_XCHACHA_KEY) return PC_ERR_ARG;
	} else
		return PC_ERR_UNKNOWN_ALG;
	for (n = 0; n < units; n++, unit++, buf += PC_DATA_UNIT) {
		if (lid == PC_L4_XCHACHA) {
			memset(nonce, 0, sizeof(nonce));
			st64(nonce, unit);
			pc_xchacha20_xor(buf, PC_DATA_UNIT, key, nonce);   /* XOR: same for both directions */
			continue;
		}
		for (j = 0; j < PC_DATA_UNIT / 128; j++) {
			unsigned b;
			memcpy(tw, key + 128, 16);
			for (b = 0; b < 8; b++) { tw[b] ^= (uint8_t)(unit >> (8 * b)); tw[8 + b] ^= (uint8_t)((uint64_t)j >> (8 * b)); }
			if (enc) pc_threefish1024_encrypt(key, tw, buf + 128 * j, blk);
			else pc_threefish1024_decrypt(key, tw, buf + 128 * j, blk);
			memcpy(buf + 128 * j, blk, 128);
		}
	}
	PC_WIPE(tw, sizeof(tw)); PC_WIPE(blk, sizeof(blk));
	return PC_OK;
}

int pc_l4_encrypt(uint8_t lid, const uint8_t *key, size_t keylen, uint64_t unit, uint8_t *buf, size_t len)
{
	return l4_crypt(lid, key, keylen, unit, buf, len, 1);
}

int pc_l4_decrypt(uint8_t lid, const uint8_t *key, size_t keylen, uint64_t unit, uint8_t *buf, size_t len)
{
	return l4_crypt(lid, key, keylen, unit, buf, len, 0);
}

