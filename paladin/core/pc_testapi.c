/* Paladin Crypt core -- test-only exports (Linux shared lib). Never linked into the product. */
#include <stdio.h>
#ifdef _WIN32
#  include <windows.h>
#  include <bcrypt.h>
#endif
#include "pc_core.h"
#include "pc_sym.h"

static int rng_urandom(void *ctx, uint8_t *out, size_t n)
{
#ifdef _WIN32
	(void)ctx;
	return BCryptGenRandom(NULL, out, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 ? 0 : -1;
#else
	FILE *f = fopen("/dev/urandom", "rb");
	size_t got;
	(void)ctx;
	if (!f) return -1;
	got = fread(out, 1, n, f);
	fclose(f);
	return got == n ? 0 : -1;
#endif
}

/* deterministic stream identical to paladin/tests/test_ref.py det_rng: SHAKE256(seed || be64(call#)) */
static struct { uint8_t seed[64]; size_t len; uint64_t n; } det;

static int rng_det(void *ctx, uint8_t *out, size_t n)
{
	uint8_t c[8];
	int i;
	(void)ctx;
	det.n++;
	for (i = 0; i < 8; i++) c[i] = (uint8_t)(det.n >> (56 - 8 * i));
	pc_shake256_parts(out, n, det.seed, det.len, c, 8, NULL, 0);
	return 0;
}

void pc_t_rng_urandom(void) { pc_set_rng(rng_urandom, NULL); }
void pc_t_rng_none(void) { pc_set_rng(NULL, NULL); }

int pc_t_rng_det(const uint8_t *seed, size_t len)
{
	if (len > sizeof(det.seed)) return -1;
	memcpy(det.seed, seed, len);
	det.len = len;
	det.n = 0;
	pc_set_rng(rng_det, NULL);
	return 0;
}

size_t pc_t_sizeof_privkey(void) { return sizeof(pc_privkey); }
size_t pc_t_sizeof_pubkey(void) { return sizeof(pc_pubkey); }
size_t pc_t_sizeof_meta(void) { return sizeof(pc_meta); }

void pc_t_sha3_256(uint8_t *o, const uint8_t *i, size_t n) { pc_sha3_256(o, i, n); }
void pc_t_sha3_512(uint8_t *o, const uint8_t *i, size_t n) { pc_sha3_512(o, i, n); }
void pc_t_shake256(uint8_t *o, size_t ol, const uint8_t *i, size_t n) { pc_shake256_parts(o, ol, i, n, NULL, 0, NULL, 0); }
void pc_t_kmac256(uint8_t *o, size_t ol, const uint8_t *k, size_t kl, const uint8_t *s, size_t sl, const uint8_t *x, size_t xl)
{ pc_kmac256(o, ol, k, kl, s, sl, x, xl, NULL, 0, NULL, 0); }
