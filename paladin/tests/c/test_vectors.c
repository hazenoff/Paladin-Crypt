/* Paladin Crypt core -- native vector test (for ASan/UBSan and, later, the Windows build).
 * usage: test_vectors <vectors dir>
 * Needs vectors/recipient1.bin (raw pc_privkey) produced by tests/test_core.py --export-key. */
#include <stdio.h>
#include <stdlib.h>
#include "pc_core.h"

void pc_t_rng_urandom(void);
int pc_t_rng_det(const uint8_t *seed, size_t len);
void pc_sha3_256(uint8_t out[32], const uint8_t *in, size_t n);
#if defined(__x86_64__) || defined(_M_X64)
/* VeraCrypt Crypto/cpu.c: the apps call DetectX86Features() at start-up, which switches Argon2 to AVX2 */
#define PC_X64_DISPATCH 1
void DetectX86Features(void);
extern volatile int g_hasAVX2, g_hasAESNI;
#endif

static int failures;
#define CHECK(c, msg) do { if (!(c)) { printf("FAIL %s\n", msg); failures++; } else printf("PASS %s\n", msg); } while (0)

static uint8_t *slurp(const char *dir, const char *name, size_t want)
{
	char p[1024];
	FILE *f;
	uint8_t *b = malloc(want);
	snprintf(p, sizeof(p), "%s/%s", dir, name);
	f = fopen(p, "rb");
	if (!f || !b || fread(b, 1, want, f) != want) { printf("cannot read %s\n", p); exit(2); }
	fclose(f);
	return b;
}

static void hex(char *o, const uint8_t *b, size_t n) { size_t i; for (i = 0; i < n; i++) sprintf(o + 2 * i, "%02x", b[i]); }

/* values from vectors.json (V1/V3/V4 ms, V1 region sha3) passed on the command line by the runner */
int main(int argc, char **argv)
{
	pc_meta m = { 0, 512, 8u << 20, 131072, (8u << 20) - 262144, { 0x40, 0x41, 0x42, 0 } }, got;
	uint8_t ms[64], region[PC_REGION], h[64];
	char hx[200];
	uint8_t *v1, *v3, *v4;
	pc_privkey *k;
	int r;

	setvbuf(stdout, NULL, _IONBF, 0);
#ifdef PC_X64_DISPATCH
	DetectX86Features();
	printf("cpu: avx2=%d aesni=%d\n", (int)g_hasAVX2, (int)g_hasAESNI);
#endif
	if (argc != 6) { printf("usage: %s dir v1_ms v1_region_sha3 v3_ms v4_ms\n", argv[0]); return 2; }
	v1 = slurp(argv[1], "v1-modeP.bin", PC_REGION);
	v3 = slurp(argv[1], "v3-modePK.bin", PC_REGION);
	v4 = slurp(argv[1], "v4-modeK.bin", PC_REGION);
	k = (pc_privkey *)slurp(argv[1], "recipient1.bin", sizeof(pc_privkey));
	pc_t_rng_urandom();

	r = pc_open_region(v1, (const uint8_t *)"Paladin Crypt V1", 16, NULL, 3, 65536, NULL, &got, ms);
	hex(hx, ms, 64); CHECK(r == 0 && !strcmp(hx, argv[2]), "V1 open");
#ifdef PC_X64_DISPATCH
	{	/* same vector through the other Argon2 fill path (SSE2) so both dispatch targets are proven */
		int avx2 = g_hasAVX2;
		g_hasAVX2 = 0;
		r = pc_open_region(v1, (const uint8_t *)"Paladin Crypt V1", 16, NULL, 3, 65536, NULL, &got, ms);
		g_hasAVX2 = avx2;
		hex(hx, ms, 64); CHECK(r == 0 && !strcmp(hx, argv[2]), "V1 open (Argon2 SSE2 path)");
	}
#endif
	pc_t_rng_det((const uint8_t *)"PC-V1", 5);
	r = pc_seal_region(region, &m, (const uint8_t *)"Paladin Crypt V1", 16, NULL, 3, 65536, NULL, 0, NULL, ms);
	pc_sha3_256(h, region, PC_REGION); hex(hx, h, 32);
	CHECK(r == 0 && !strcmp(hx, argv[3]), "V1 seal byte-exact");
	pc_t_rng_urandom();
	r = pc_open_region(v3, (const uint8_t *)"Paladin Crypt V3", 16, NULL, 3, 65536, k, &got, ms);
	hex(hx, ms, 64); CHECK(r == 0 && !strcmp(hx, argv[4]), "V3 open (P+K)");
	r = pc_open_region(v4, NULL, 0, NULL, 0, 0, k, &got, ms);
	hex(hx, ms, 64); CHECK(r == 0 && !strcmp(hx, argv[5]), "V4 open (K)");
	v1[1000] ^= 1;
	CHECK(pc_open_region(v1, (const uint8_t *)"Paladin Crypt V1", 16, NULL, 3, 65536, NULL, &got, ms) == PC_ERR_AUTH, "V1 tamper refused");
	{
		pc_privkey *k2 = malloc(sizeof(*k2));
		pc_pubkey rc[2];
		CHECK(pc_keygen(k2) == 0, "keygen");
		rc[0] = k->pk; rc[1] = k2->pk;
		r = pc_seal_region(region, &m, (const uint8_t *)"pw", 2, NULL, 3, 65536, rc, 2, NULL, ms);
		CHECK(r == 0, "seal P+K 2 recipients");
		CHECK(pc_open_region(region, (const uint8_t *)"pw", 2, NULL, 3, 65536, k2, &got, h) == 0, "open P+K with new key");
		r = pc_seal_region(region, &m, NULL, 0, NULL, 0, 0, rc, 2, NULL, ms);
		CHECK(r == 0 && pc_open_region(region, NULL, 0, NULL, 0, 0, k2, &got, h) == 0 && !memcmp(h, ms, 64), "seal/open K");
		free(k2);
	}
	{
		pc_sigkey *sk = malloc(sizeof(*sk)), *sk2 = malloc(sizeof(*sk2));
		CHECK(pc_sig_keygen(sk) == 0 && pc_sig_keygen(sk2) == 0, "signer keygen");
		r = pc_seal_region_ex(region, &m, (const uint8_t *)"pw", 2, NULL, 3, 65536, NULL, 0, sk, NULL, ms);
		CHECK(r == 0, "seal signed");
		CHECK(pc_open_region_ex(region, (const uint8_t *)"pw", 2, NULL, 3, 65536, NULL, &sk->pk, &got, h) == 0 && !memcmp(h, ms, 64), "open signed");
		CHECK(pc_open_region_ex(region, (const uint8_t *)"pw", 2, NULL, 3, 65536, NULL, &sk2->pk, &got, h) == PC_ERR_WRONG_SIGNER, "wrong signer refused");
		CHECK(pc_open_region(region, (const uint8_t *)"pw", 2, NULL, 3, 65536, NULL, &got, h) == PC_ERR_NEED_SIGNER, "signer required");
		free(sk); free(sk2);
	}
	free(v1); free(v3); free(v4); free(k);
	printf("%s: %d failure(s)\n", failures ? "FAILED" : "OK", failures);
	return failures ? 1 : 0;
}
