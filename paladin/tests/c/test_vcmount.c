/* Paladin Crypt -- Windows test of the mount crypto path (spec 7b): a CRYPTO_INFO built by PcBuildCryptoInfo from
 * PQV1 data keys and run through VeraCrypt's own EncryptDataUnitsCurrentThread / DecryptDataUnitsCurrentThread
 * (Common/Crypto.c + Xts.c, the code the driver uses) must equal the Paladin data cascade (pc_data_encrypt) for every
 * supported cascade with and without L4, and V10/V11 byte-exact.
 *   usage: test_vcmount <V1 ms hex> <V10 ct sha3> <V11 ct sha3>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "Tcdefs.h"
#include "Crypto.h"
#include "cpu.h"
#include "PaladinVol.h"
#include "pc_core.h"

void pc_sha3_256(uint8_t out[32], const uint8_t *in, size_t n);
void pc_t_rng_urandom(void);

static int failures;
#define CHECK(c, msg) do { if (!(c)) { printf("FAIL %s\n", msg); failures++; } else printf("PASS %s\n", msg); } while (0)

static void hex(char *o, const uint8_t *b, size_t n) { size_t i; for (i = 0; i < n; i++) sprintf(o + 2 * i, "%02x", b[i]); }
static int unhex(uint8_t *o, const char *s, size_t n)
{
	size_t i;
	unsigned v;
	if (strlen(s) != 2 * n) return -1;
	for (i = 0; i < n; i++) { if (sscanf(s + 2 * i, "%2x", &v) != 1) return -1; o[i] = (uint8_t)v; }
	return 0;
}

/* VeraCrypt path for one buffer: keys -> PC_MOUNT_KEYS -> CRYPTO_INFO -> EncryptDataUnitsCurrentThread */
static int vc_crypt(const uint8_t casc[4], const uint8_t ms[64], uint64 unit, uint8_t *buf, size_t len, int enc)
{
	PC_MOUNT_KEYS mk;
	PCRYPTO_INFO ci = NULL;
	UINT64_STRUCT u;
	int r;
	memset(&mk, 0, sizeof(mk));
	memcpy(mk.Cascade, casc, 4);
	if (pc_data_keys(ms, casc, mk.Keys, sizeof(mk.Keys)) < 0) return -1;
	mk.DataOffset = unit * 512;
	mk.DataLength = len;
	mk.SectorSize = 512;
	if ((r = PcBuildCryptoInfo(&mk, &ci)) != ERR_SUCCESS) return r;
	u.Value = unit;
	if (enc) EncryptDataUnitsCurrentThread(buf, &u, len / 512, ci);
	else DecryptDataUnitsCurrentThread(buf, &u, len / 512, ci);
	crypto_close(ci);
	burn(&mk, sizeof(mk));
	return 0;
}

int main(int argc, char **argv)
{
	static const uint8_t xts[8][3] = { { 0x40 }, { 0x42 }, { 0x41 }, { 0x40, 0x41 }, { 0x40, 0x41, 0x42 },
	                                   { 0x42, 0x40 }, { 0x42, 0x41, 0x40 }, { 0x41, 0x42 } };
	static const uint8_t l4[3] = { 0, 0x43, 0x44 };
	uint8_t ms[64], *a = malloc(4096), *b = malloc(4096), *p = malloc(4096), h[32];
	char hx[80], name[64];
	int i, j, ok;
	pc_data_ctx *dc;

	setvbuf(stdout, NULL, _IONBF, 0);
	if (argc != 4 || unhex(ms, argv[1], 64)) { printf("usage: %s v1_ms v10_sha3 v11_sha3\n", argv[0]); return 2; }
	DetectX86Features();
	pc_t_rng_urandom();

	/* V10 / V11 through the VeraCrypt code path */
	for (j = 0; j < 2; j++) {
		uint8_t c[4] = { 0x40, 0x41, 0x42, (uint8_t)(j ? 0x43 : 0) };
		for (i = 0; i < 2048; i++) a[i] = (uint8_t)(i * 13 + 5);
		ok = vc_crypt(c, ms, 256, a, 2048, 1) == 0;
		pc_sha3_256(h, a, 2048); hex(hx, h, 32);
		ok = ok && !strcmp(hx, argv[2 + j]);
		ok = ok && vc_crypt(c, ms, 256, a, 2048, 0) == 0;
		for (i = 0; ok && i < 2048; i++) ok = a[i] == (uint8_t)(i * 13 + 5);
		CHECK(ok, j ? "V11 via VeraCrypt EncryptDataUnits + L4" : "V10 via VeraCrypt EncryptDataUnits");
	}

	/* every supported cascade x L4: VeraCrypt path == Paladin cascade, both directions, unit near 2^32 */
	for (i = 0; i < 8; i++)
		for (j = 0; j < 3; j++) {
			uint8_t c[4] = { xts[i][0], xts[i][1], xts[i][2], l4[j] };
			int k;
			for (k = 0; k < 4096; k++) p[k] = (uint8_t)(k * 7 + i + j);
			memcpy(a, p, 4096); memcpy(b, p, 4096);
			ok = vc_crypt(c, ms, 0xFFFFFFFEull, a, 4096, 1) == 0;
			ok = ok && !pc_data_ctx_new(&dc, c, ms);
			if (ok) { ok = !pc_data_encrypt(dc, 0xFFFFFFFEull, b, 4096); pc_data_ctx_free(dc); }
			ok = ok && !memcmp(a, b, 4096) && memcmp(a, p, 4096);
			ok = ok && vc_crypt(c, ms, 0xFFFFFFFEull, a, 4096, 0) == 0 && !memcmp(a, p, 4096);
			sprintf(name, "cascade %02x %02x %02x L4 %02x: VeraCrypt path == Paladin", c[0], c[1], c[2], c[3]);
			CHECK(ok, name);
		}

	/* refused: unsupported orders and L4 ids */
	{
		static const uint8_t bad[5][4] = { { 0x41, 0x40 }, { 0x40, 0x40 }, { 0, 0x41 }, { 0x40, 0, 0x41 }, { 0x40, 0, 0, 0x40 } };
		ok = 1;
		for (i = 0; i < 5; i++) {
			PC_MOUNT_KEYS mk;
			PCRYPTO_INFO ci = NULL;
			memset(&mk, 0, sizeof(mk));
			memcpy(mk.Cascade, bad[i], 4);
			ok &= PcBuildCryptoInfo(&mk, &ci) == ERR_PARAMETER_INCORRECT && ci == NULL;
		}
		CHECK(ok, "unsupported cascades refused by PcBuildCryptoInfo");
	}

	free(a); free(b); free(p);
	printf("%s: %d failure(s)\n", failures ? "FAILED" : "OK", failures);
	return failures ? 1 : 0;
}
