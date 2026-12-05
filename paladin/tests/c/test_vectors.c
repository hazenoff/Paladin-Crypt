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

/* in-memory container for the create/open round trip */
static uint8_t *g_img;
static size_t g_img_len;
static int mem_write(void *io, uint64_t off, const uint8_t *b, size_t n) { (void)io; if (off + n > g_img_len) return 1; memcpy(g_img + off, b, n); return 0; }
static int mem_read(void *io, uint64_t off, uint8_t *b, size_t n) { (void)io; if (off + n > g_img_len) return 1; memcpy(b, g_img + off, n); return 0; }

static void hex(char *o, const uint8_t *b, size_t n) { size_t i; for (i = 0; i < n; i++) sprintf(o + 2 * i, "%02x", b[i]); }

/* values from vectors.json (V1/V3/V4 ms, V1 region sha3) passed on the command line by the runner */
int main(int argc, char **argv)
{
	pc_meta m = { 0, 512, 8u << 20, 131072, (8u << 20) - 262144, { 0x40, 0x41, 0x42, 0 } }, got;
	uint8_t ms[64], ms_v1[64], region[PC_REGION], h[64];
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
	memcpy(ms_v1, ms, 64);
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
	{	/* L4 layers: values from vectors.json V6/V7 (test_core.py checks they stay in sync) */
		static const char *tf_kat_ct[2] = { "f05c3d0a3d05b304f785ddc7d1e036015c8aa76e2f217b06c6e1544c0bc1a90df0accb9473c24e0fd54fea68057f43329cb454761d6df5cf7b2e9b3614fbd5a20b2e4760b40603540d82eabc5482c171c832afbe68406bc39500367a592943fa9a5b4a43286ca3c4cf46104b443143d560a4b230488311df4feef7e1dfe8391e",
			"a6654ddbd73cc3b05dd777105aa849bce49372eaaffc5568d254771bab85531c94f780e7ffaae430d5d8af8c70eebbe1760f3b42b737a89cb363490d670314bd8aa41ee63c2e1f45fbd477922f8360b388d6125ea6c7af0ad7056d01796e90c83313f4150a5716b30ed5f569288ae974ce2b4347926fce57de44512177dd7cde" };
		static const char *l4_sha3[2] = { "ce023e0434ec294ea84b8efdefe2cdcc7fb415264935b280eebf2a14a17cd3b8", "429eb5c716f5d9a80bfb7c62bc0debf0be696271ae56bb72d6269b327930a5c6" };
		static const uint8_t lids[2] = { PC_L4_THREEFISH, PC_L4_XCHACHA };
		uint8_t key[144], tw[16], pt[128], ct[128], back[128], buf[1024], hh[32];
		char hx2[300];
		int i, t;
		for (t = 0; t < 2; t++) {
			for (i = 0; i < 128; i++) { key[i] = t ? (uint8_t)(0x10 + i) : 0; pt[i] = t ? (uint8_t)(0xFF - i) : 0; }
			for (i = 0; i < 16; i++) tw[i] = t ? (uint8_t)i : 0;
			pc_threefish1024_encrypt(key, tw, pt, ct);
			pc_threefish1024_decrypt(key, tw, ct, back);
			hex(hx2, ct, 128);
			CHECK(!strcmp(hx2, tf_kat_ct[t]) && !memcmp(back, pt, 128), t ? "Threefish-1024 KAT 2" : "Threefish-1024 KAT 1 (zero)");
		}
		for (i = 0; i < 144; i++) key[i] = (uint8_t)i;
		for (t = 0; t < 2; t++) {
			for (i = 0; i < 1024; i++) buf[i] = (uint8_t)(i * 7 + 3);
			r = pc_l4_encrypt(lids[t], key, t ? 32 : 144, 0xFFFFFFFFull, buf, sizeof(buf));
			pc_sha3_256(hh, buf, sizeof(buf)); hex(hx2, hh, 32);
			CHECK(r == 0 && !strcmp(hx2, l4_sha3[t]), t ? "V7 XChaCha20 layer" : "V6 Threefish-1024 layer");
			r = pc_l4_decrypt(lids[t], key, t ? 32 : 144, 0xFFFFFFFFull, buf, sizeof(buf));
			for (i = 0; i < 1024 && buf[i] == (uint8_t)(i * 7 + 3); i++) ;
			CHECK(r == 0 && i == 1024, t ? "V7 decrypt" : "V6 decrypt");
		}
		CHECK(pc_l4_encrypt(PC_L4_XCHACHA, key, 32, ~0ull, buf, 1024) == PC_ERR_ARG
		      && pc_l4_encrypt(PC_L4_THREEFISH, key, 144, 0, buf, 100) == PC_ERR_ARG
		      && pc_l4_encrypt(0x40, key, 64, 0, buf, 512) == PC_ERR_UNKNOWN_ALG, "L4 bad input refused");
	}
	{	/* PQK1 key files: V8 (private, deterministic salt) and V9 (public); sha3 values from vectors.json */
		const char *v8_sha3 = "6271d9836585d0f4c0d3aafc9a8dcbd4e0176356b0a7c6f7742472da9d974772", *v9_sha3 = "756695e7467c750a86924fb621408e6d3a031f914fb3318643189d630e9e376e";
		uint8_t *f8 = slurp(argv[1], "v8-recipient1.pqk", PC_KF_RPUB + PC_KF_RSEC + 128 + PC_TAG);
		uint8_t *f9 = slurp(argv[1], "v9-recipient1-public.pqk", PC_KF_RPUB + 64);
		uint8_t *w = malloc(PC_KF_RPUB + PC_KF_RSEC + 128 + PC_TAG), hh[32];
		pc_privkey *rk = malloc(sizeof(*rk));
		pc_pubkey *rp = malloc(sizeof(*rp));
		int kind = 0, n8 = pc_keyfile_size(PC_KF_RECIPIENT_PRIV), n9 = pc_keyfile_size(PC_KF_RECIPIENT_PUB);
		char hx3[80];
		r = pc_keyfile_read(f8, (size_t)n8, (const uint8_t *)"Paladin Crypt V8", 16, &kind, rk, sizeof(*rk));
		CHECK(r == 0 && kind == PC_KF_RECIPIENT_PRIV && !memcmp(rk, k, sizeof(*rk)), "V8 key file read (recipient private)");
		CHECK(pc_keyfile_read(f8, (size_t)n8, (const uint8_t *)"wrong", 5, &kind, rk, sizeof(*rk)) == PC_ERR_AUTH, "V8 wrong password refused");
		pc_t_rng_det((const uint8_t *)"PC-V8", 5);
		r = pc_keyfile_write(w, (size_t)n8, PC_KF_RECIPIENT_PRIV, k, sizeof(*k), (const uint8_t *)"Paladin Crypt V8", 16, 3, 65536);
		pc_t_rng_urandom();
		pc_sha3_256(hh, w, (size_t)n8); hex(hx3, hh, 32);
		CHECK(r == n8 && !strcmp(hx3, v8_sha3) && !memcmp(w, f8, (size_t)n8), "V8 key file write byte-exact");
		r = pc_keyfile_read(f9, (size_t)n9, NULL, 0, &kind, rp, sizeof(*rp));
		pc_sha3_256(hh, f9, (size_t)n9); hex(hx3, hh, 32);
		CHECK(r == 0 && kind == PC_KF_RECIPIENT_PUB && !memcmp(rp, &k->pk, sizeof(*rp)) && !strcmp(hx3, v9_sha3), "V9 public key file");
		free(f8); free(f9); free(w); free(rk); free(rp);
	}
	{	/* data cascade: VeraCrypt Tests.c TestSectorBufEncryption CRCs (single-layer XTS, VeraCrypt array order) and
		   V10/V11 (whole cascade from V1's MS, values from vectors.json) */
		static const uint8_t key1[96] = {
			0x27,0x18,0x28,0x18,0x28,0x45,0x90,0x45,0x23,0x53,0x60,0x28,0x74,0x71,0x35,0x26,0x62,0x49,0x77,0x57,0x24,0x70,0x93,0x69,0x99,0x59,0x57,0x49,0x66,0x96,0x76,0x27,
			0x31,0x41,0x59,0x26,0x53,0x58,0x97,0x93,0x23,0x84,0x62,0x64,0x33,0x83,0x27,0x95,0x02,0x88,0x41,0x97,0x16,0x93,0x99,0x37,0x51,0x05,0x82,0x09,0x74,0x94,0x45,0x92,
			0x00,0x00,0x00,0xff,0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x00,0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10,0x11,0x12,0x13 };
		static const struct { const char *name; uint8_t ids[3]; uint32_t crc[4]; } kat[] = {
			{ "AES", { 0x40 }, { 0x888f2990, 0xea28ea34, 0xe058f5a2, 0x10473dc9 } },
			{ "Serpent", { 0x42 }, { 0x7edfecb3, 0x357baaaa, 0xc7b9fca5, 0xb5263e0c } },
			{ "Twofish", { 0x41 }, { 0x91525124, 0x2895cc47, 0x6bee346d, 0xb1c45759 } },
			{ "AES-Twofish-Serpent", { 0x42, 0x41, 0x40 }, { 0xa2d7d82a, 0xdbf76412, 0xdf0ea03e, 0xdadedff7 } },
			{ "Serpent-Twofish-AES", { 0x40, 0x41, 0x42 }, { 0xe536daf8, 0x3ae89e7f, 0x2cc1301a, 0xcac7bdc7 } } };
		static const char *dsha[2] = { "9e92ab80fe96b4ccc37cb5803349289c993d9e1f9415266208b1a60c7fd81fc5", "4753a26404698920ae7501fdb0d6c4d6f56c51a25a8c0f4ca4501a30da711747" };
		static const uint8_t dcasc[2][4] = { { 0x40, 0x41, 0x42, 0 }, { 0x40, 0x41, 0x42, 0x43 } };
		uint8_t key2[96], *db = malloc(2048), hh[32];
		char nm[96], hx4[80];
		unsigned kk, c, i, l, ok;
		uint32_t crc;
		pc_data_ctx *ctx;
		for (i = 0; i < 96; i++) key2[i] = (uint8_t)i;
		memcpy(key2, key1 + 32, 32);                           /* IEEE 1619 vector 14 key2 over the first 32 bytes */
		for (kk = 0; kk < sizeof(kat) / sizeof(kat[0]); kk++) {
			ok = 1;
			for (c = 0; c < 4; c++) {
				for (i = 0; i < 2048; i++) db[i] = (uint8_t)i;
				for (l = 0; l < 3 && kat[kk].ids[l]; l++)
					ok &= pc_xts_crypt(kat[kk].ids[l], key1 + 32 * l, key2 + 32 * l, 0xFFFFFFFFFFull - c, db, 2048, 1) == 0;
				crc = 0xFFFFFFFFu;
				for (i = 0; i < 2048; i++) { unsigned b; crc ^= db[i]; for (b = 0; b < 8; b++) crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1))); }
				ok &= (crc ^ 0xFFFFFFFFu) == kat[kk].crc[c];
			}
			snprintf(nm, sizeof(nm), "VeraCrypt sector KAT %s", kat[kk].name);
			CHECK(ok, nm);
		}
		for (c = 0; c < 2; c++) {
			for (i = 0; i < 2048; i++) db[i] = (uint8_t)(i * 13 + 5);
			r = pc_data_ctx_new(&ctx, dcasc[c], ms_v1);
			if (!r) r = pc_data_encrypt(ctx, 256, db, 2048);
			pc_sha3_256(hh, db, 2048); hex(hx4, hh, 32);
			ok = r == 0 && !strcmp(hx4, dsha[c]);
			if (!r) r = pc_data_decrypt(ctx, 256, db, 2048);
			for (i = 0; i < 2048 && db[i] == (uint8_t)(i * 13 + 5); i++) ;
			if (ctx) pc_data_ctx_free(ctx);
			CHECK(ok && r == 0 && i == 2048, c ? "V11 data cascade + Threefish L4" : "V10 data cascade (AES-Twofish-Serpent)");
		}
		free(db);
	}
	{	/* container create/open round trip (outer + hidden, default cascade + Threefish L4), in memory */
		static const uint8_t casc[4] = { 0x40, 0x41, 0x42, 0x43 };
		pc_secret so, sh;
		pc_meta cm;
		uint8_t oms[64], hms[64], got[64], *blk = malloc(4096);
		int which = -1, ok;
		unsigned i;
		g_img_len = 768 * 1024; g_img = calloc(1, g_img_len);
		memset(&so, 0, sizeof(so)); memset(&sh, 0, sizeof(sh));
		so.password = (const uint8_t *)"outer"; so.pwlen = 5; so.t_cost = 3; so.m_cost_kib = 65536;
		sh = so; sh.password = (const uint8_t *)"hidden"; sh.pwlen = 6;
		r = pc_create_container(mem_write, NULL, g_img_len, 512, casc, &so, &sh, 128 * 1024, PC_FILL_ENCRYPTED, NULL, NULL, oms, hms);
		CHECK(r == 0, "container create (outer + hidden)");
		r = pc_open_container(mem_read, NULL, g_img_len, &so, NULL, NULL, 0, &which, &cm, got);
		ok = r == 0 && which == 0 && !memcmp(got, oms, 64) && (cm.flags & PC_F_L4) && !memcmp(cm.cascade, casc, 4);
		if (ok) {                                             /* first outer data units decrypt to zeros */
			pc_data_ctx *dc;
			memcpy(blk, g_img + cm.data_offset, 4096);
			ok = !pc_data_ctx_new(&dc, cm.cascade, got) && !pc_data_decrypt(dc, cm.data_offset / 512, blk, 4096);
			pc_data_ctx_free(dc);
			for (i = 0; ok && i < 4096; i++) ok = blk[i] == 0;
		}
		CHECK(ok, "container open outer + data decrypts to zeros");
		r = pc_open_container(mem_read, NULL, g_img_len, &sh, NULL, NULL, 1, &which, &cm, got);
		CHECK(r == 0 && which == 1 && !memcmp(got, hms, 64) && (cm.flags & PC_F_HIDDEN), "container open hidden from backup header");
		free(g_img); free(blk);
	}
	free(v1); free(v3); free(v4); free(k);
	printf("%s: %d failure(s)\n", failures ? "FAILED" : "OK", failures);
	return failures ? 1 : 0;
}
