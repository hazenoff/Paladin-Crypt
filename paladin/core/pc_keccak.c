/* Paladin Crypt -- Keccak-f[1600] and FIPS 202 / SP 800-185 constructions.
 * Byte-oriented lane access (endian-independent). Verified against Python hashlib / pycryptodome
 * by paladin/tests/test_core.py. */
#include "pc_keccak.h"

static const uint64_t RC[24] = {
	0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
	0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
	0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
	0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
	0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
	0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL };
static const unsigned ROTC[24] = { 1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44 };
static const unsigned PILN[24] = { 10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1 };

#define ROTL64(x, y) (((x) << (y)) | ((x) >> (64 - (y))))

static void keccakf(uint64_t s[25])
{
	int i, j, r;
	uint64_t t, bc[5];
	for (r = 0; r < 24; r++) {
		for (i = 0; i < 5; i++) bc[i] = s[i] ^ s[i + 5] ^ s[i + 10] ^ s[i + 15] ^ s[i + 20];
		for (i = 0; i < 5; i++) {
			t = bc[(i + 4) % 5] ^ ROTL64(bc[(i + 1) % 5], 1);
			for (j = 0; j < 25; j += 5) s[j + i] ^= t;
		}
		t = s[1];
		for (i = 0; i < 24; i++) {
			j = (int)PILN[i];
			bc[0] = s[j];
			s[j] = ROTL64(t, ROTC[i]);
			t = bc[0];
		}
		for (j = 0; j < 25; j += 5) {
			for (i = 0; i < 5; i++) bc[i] = s[j + i];
			for (i = 0; i < 5; i++) s[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
		}
		s[0] ^= RC[r];
	}
}

static void xor_byte(uint64_t s[25], unsigned i, uint8_t b) { s[i >> 3] ^= (uint64_t)b << (8 * (i & 7)); }
static uint8_t get_byte(const uint64_t s[25], unsigned i) { return (uint8_t)(s[i >> 3] >> (8 * (i & 7))); }

void pc_kc_init(pc_keccak *c, unsigned rate, uint8_t dsbyte)
{
	memset(c, 0, sizeof(*c));
	c->rate = rate;
	c->dsbyte = dsbyte;
}

void pc_kc_absorb(pc_keccak *c, const uint8_t *in, size_t n)
{
	while (n--) {
		xor_byte(c->st, c->pos++, *in++);
		if (c->pos == c->rate) { keccakf(c->st); c->pos = 0; }
	}
}

void pc_kc_finalize(pc_keccak *c)
{
	xor_byte(c->st, c->pos, c->dsbyte);
	xor_byte(c->st, c->rate - 1, 0x80);
	keccakf(c->st);
	c->pos = 0;
	c->squeezing = 1;
}

void pc_kc_squeeze(pc_keccak *c, uint8_t *out, size_t n)
{
	while (n--) {
		if (c->pos == c->rate) { keccakf(c->st); c->pos = 0; }
		*out++ = get_byte(c->st, c->pos++);
	}
}

static void sha3(uint8_t *out, size_t outlen, unsigned rate, const uint8_t *in, size_t n)
{
	pc_keccak c;
	pc_kc_init(&c, rate, 0x06);
	pc_kc_absorb(&c, in, n);
	pc_kc_finalize(&c);
	pc_kc_squeeze(&c, out, outlen);
	PC_WIPE(&c, sizeof(c));
}

void pc_sha3_256(uint8_t out[32], const uint8_t *in, size_t n) { sha3(out, 32, PC_SHA3_256_RATE, in, n); }
void pc_sha3_512(uint8_t out[64], const uint8_t *in, size_t n) { sha3(out, 64, PC_SHA3_512_RATE, in, n); }

/* SP 800-185 encodings (lengths in bits for encode_string, as specified) */
static size_t left_encode(uint8_t *b, uint64_t x)
{
	uint8_t t[8];
	size_t n = 0, i;
	do { t[n++] = (uint8_t)(x & 0xff); x >>= 8; } while (x && n < 8);
	b[0] = (uint8_t)n;
	for (i = 0; i < n; i++) b[1 + i] = t[n - 1 - i];
	return n + 1;
}

static size_t right_encode(uint8_t *b, uint64_t x)
{
	uint8_t t[8];
	size_t n = 0, i;
	do { t[n++] = (uint8_t)(x & 0xff); x >>= 8; } while (x && n < 8);
	for (i = 0; i < n; i++) b[i] = t[n - 1 - i];
	b[n] = (uint8_t)n;
	return n + 1;
}

static void absorb_encoded_string(pc_keccak *c, const uint8_t *s, size_t n, size_t *total)
{
	uint8_t e[9];
	size_t k = left_encode(e, (uint64_t)n * 8);
	pc_kc_absorb(c, e, k);
	pc_kc_absorb(c, s, n);
	*total += k + n;
}

static void pad_to_rate(pc_keccak *c, size_t total)
{
	static const uint8_t z[1] = { 0 };
	while (total % c->rate) { pc_kc_absorb(c, z, 1); total++; }
}

void pc_kmac256(uint8_t *out, size_t outlen, const uint8_t *key, size_t keylen,
                const uint8_t *custom, size_t customlen,
                const uint8_t *x1, size_t n1, const uint8_t *x2, size_t n2, const uint8_t *x3, size_t n3)
{
	static const uint8_t KMAC_N[4] = { 'K', 'M', 'A', 'C' };
	pc_keccak c;
	uint8_t e[9];
	size_t total, k;

	pc_kc_init(&c, PC_SHAKE256_RATE, 0x04);
	/* bytepad(encode_string(N) || encode_string(S), 136) */
	k = left_encode(e, PC_SHAKE256_RATE);
	pc_kc_absorb(&c, e, k);
	total = k;
	absorb_encoded_string(&c, KMAC_N, sizeof(KMAC_N), &total);
	absorb_encoded_string(&c, custom, customlen, &total);
	pad_to_rate(&c, total);
	/* bytepad(encode_string(K), 136) */
	k = left_encode(e, PC_SHAKE256_RATE);
	pc_kc_absorb(&c, e, k);
	total = k;
	absorb_encoded_string(&c, key, keylen, &total);
	pad_to_rate(&c, total);
	/* X || right_encode(L) */
	if (x1) pc_kc_absorb(&c, x1, n1);
	if (x2) pc_kc_absorb(&c, x2, n2);
	if (x3) pc_kc_absorb(&c, x3, n3);
	k = right_encode(e, (uint64_t)outlen * 8);
	pc_kc_absorb(&c, e, k);
	pc_kc_finalize(&c);
	pc_kc_squeeze(&c, out, outlen);
	PC_WIPE(&c, sizeof(c));
}
