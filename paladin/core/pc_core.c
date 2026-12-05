/* Paladin Crypt core -- header regions (modes P, P+K, K), hybrid KEM keyslots, data keys.
 * Normative reference: paladin/ref/pcref.py. Every step below mirrors a line there. */
#include "pc_core.h"
#include "pc_sym.h"
#include "third_party/monocypher/monocypher.h"

/* ML-KEM-1024 (mlkem-native, namespace PC_mlkem) */
#define MLK_CONFIG_FILE "pc_mlkem_config.h"
#include "third_party/mlkem-native/mlkem_native.h"
/* HQC-5 (reference, namespace PC_HQC5_) */
#include "third_party/hqc5/api.h"

/* ML-DSA-87 (mldsa-native, namespace PC_mldsa): prototypes from the library's own header, never hand-written */
#define MLD_CONFIG_FILE "pc_mldsa_config.h"
#include "third_party/mldsa-native/mldsa_native.h"
/* SLH-DSA (slhdsa-c) */
#include "third_party/slhdsa-c/slh_dsa.h"

/* library sizes must equal the format constants (compile-time) */
typedef char sz_h[(CRYPTO_CIPHERTEXTBYTES == PC_H_CT && CRYPTO_PUBLICKEYBYTES == PC_H_PK && CRYPTO_SECRETKEYBYTES == PC_H_SK) ? 1 : -1];
typedef char sz_m[(MLKEM_CIPHERTEXTBYTES(1024) == PC_M_CT && MLKEM_PUBLICKEYBYTES(1024) == PC_M_PK && MLKEM_SECRETKEYBYTES(1024) == PC_M_SK) ? 1 : -1];
typedef char sz_d[(MLDSA_BYTES(87) == PC_D_SIG && MLDSA_PUBLICKEYBYTES(87) == PC_D_PK && MLDSA_SECRETKEYBYTES(87) == PC_D_SK) ? 1 : -1];

static const uint8_t MAGIC[4] = { 'P', 'Q', 'V', '1' };
#define FORMAT_VERSION 1
#define MIN_PROGRAM_VERSION 1
#define LBL(s) ((const uint8_t *)(s)), (sizeof(s) - 1)

/* ---------------------------------------------------------------- RNG */
static pc_rng_fn g_rng;
static void *g_rng_ctx;
void pc_set_rng(pc_rng_fn fn, void *ctx) { g_rng = fn; g_rng_ctx = ctx; }
int pc_random(uint8_t *out, size_t n) { return g_rng ? g_rng(g_rng_ctx, out, n) : -1; }

/* ---------------------------------------------------------------- small helpers */
static void be16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void be32(uint8_t *p, uint32_t v) { be16(p, v >> 16); be16(p + 2, v & 0xffff); }
static void be64(uint8_t *p, uint64_t v) { be32(p, (uint32_t)(v >> 32)); be32(p + 4, (uint32_t)v); }
static uint32_t rd16(const uint8_t *p) { return ((uint32_t)p[0] << 8) | p[1]; }
static uint32_t rd32(const uint8_t *p) { return (rd16(p) << 16) | rd16(p + 2); }
static uint64_t rd64(const uint8_t *p) { return ((uint64_t)rd32(p) << 32) | rd32(p + 4); }

static int layer_len(uint8_t id)
{
	switch (id) {
	case 0x40: case 0x41: case 0x42: return 64;   /* AES / Twofish / Serpent XTS */
	case 0x43: return 144;                        /* Threefish-1024 key + tweak base */
	case 0x44: return 32;                         /* XChaCha20 */
	default: return -1;
	}
}

void pc_argon2_params(int pim, uint32_t *t_cost, uint32_t *m_cost_kib)
{
	int m;
	if (pim < 0) pim = 0;
	if (pim == 0) pim = 12;
	m = 64 + (pim - 1) * 32;
	if (m > 1024) m = 1024;
	*m_cost_kib = (uint32_t)m * 1024u;
	*t_cost = (uint32_t)(pim <= 31 ? 3 + (pim - 1) / 3 : 13 + (pim - 31));
}

static int k_pw(uint8_t out[64], const uint8_t *pw, size_t pwlen, const uint8_t *kf, const uint8_t *salt,
                uint32_t t, uint32_t m)
{
	size_t n = pwlen + (kf ? 64 : 0);
	uint8_t *s;
	int r;
	if (!n) return PC_ERR_ARG;
	s = (uint8_t *)PC_ALLOC(n);
	if (!s) return PC_ERR_NOMEM;
	if (pwlen) memcpy(s, pw, pwlen);
	if (kf) memcpy(s + pwlen, kf, 64);
	r = pc_argon2id(out, s, n, salt, PC_SALT, t, m) ? PC_ERR_KDF : PC_OK;
	PC_WIPE(s, n);
	PC_FREE(s);
	return r;
}

typedef struct { uint8_t k_aes[32], ctr0[16], k_xc[32], n_xc[24], k_mac[64]; } hdr_keys;
typedef char hdr_keys_is_168[(sizeof(hdr_keys) == 168) ? 1 : -1];

static void header_keys(hdr_keys *k, const uint8_t ikm[64], const uint8_t salt[PC_SALT])
{
	pc_hkdf_sha3_512((uint8_t *)k, sizeof(*k), ikm, 64, salt, PC_SALT, LBL("PQV1 hdr"));
}

static void header_crypt(const hdr_keys *k, uint8_t *buf, size_t n)
{
	pc_aes256_ctr_xor(buf, n, k->k_aes, k->ctr0);
	pc_xchacha20_xor(buf, n, k->k_xc, k->n_xc);
}

/* decrypt is xor in the reverse order; both are stream ciphers so the same calls in reverse */
static void header_decrypt(const hdr_keys *k, uint8_t *buf, size_t n)
{
	pc_xchacha20_xor(buf, n, k->k_xc, k->n_xc);
	pc_aes256_ctr_xor(buf, n, k->k_aes, k->ctr0);
}

static void header_tag(uint8_t tag[PC_TAG], const hdr_keys *k, const uint8_t *a, size_t na, const uint8_t *b, size_t nb)
{
	pc_kmac256(tag, PC_TAG, k->k_mac, 64, LBL("PQV1 hdr"), a, na, b, nb, NULL, 0);
}

int pc_data_keys(const uint8_t ms[PC_MS], const uint8_t cascade[4], uint8_t *out, size_t outcap)
{
	uint8_t info[11];
	size_t used = 0;
	int i, l;
	memcpy(info, "PQV1 data", 9);
	for (i = 0; i < 4; i++) {
		if (!cascade[i]) continue;
		l = layer_len(cascade[i]);
		if (l < 0) return PC_ERR_UNKNOWN_ALG;
		if (used + (size_t)l > outcap) return PC_ERR_ARG;
		info[9] = (uint8_t)i;
		info[10] = cascade[i];
		pc_hkdf_sha3_512(out + used, (size_t)l, ms, PC_MS, NULL, 0, info, sizeof(info));
		used += (size_t)l;
	}
	return (int)used;
}

/* ---------------------------------------------------------------- hybrid KEM */
void pc_combine(uint8_t ss[64], const uint8_t ss_x[32], const uint8_t ss_m[32], const uint8_t ss_h[32],
                const pc_pubkey *pk, const uint8_t *ct_x, const uint8_t *ct_m, const uint8_t *ct_h)
{
	pc_keccak c;
	pc_kc_init(&c, PC_SHA3_512_RATE, 0x06);
	pc_kc_absorb(&c, LBL("PQV1-KEM"));
	pc_kc_absorb(&c, ss_x, 32); pc_kc_absorb(&c, ss_m, 32); pc_kc_absorb(&c, ss_h, 32);
	pc_kc_absorb(&c, pk->x, PC_X_PK); pc_kc_absorb(&c, ct_x, 32);
	pc_kc_absorb(&c, pk->m, PC_M_PK); pc_kc_absorb(&c, ct_m, PC_M_CT);
	pc_kc_absorb(&c, pk->h, PC_H_PK); pc_kc_absorb(&c, ct_h, PC_H_CT);
	pc_kc_finalize(&c);
	pc_kc_squeeze(&c, ss, 64);
	PC_WIPE(&c, sizeof(c));
}

static void fingerprint(uint8_t out[32], const pc_pubkey *pk)
{
	pc_keccak c;
	pc_kc_init(&c, PC_SHA3_256_RATE, 0x06);
	pc_kc_absorb(&c, pk->x, PC_X_PK); pc_kc_absorb(&c, pk->m, PC_M_PK); pc_kc_absorb(&c, pk->h, PC_H_PK);
	pc_kc_finalize(&c);
	pc_kc_squeeze(&c, out, 32);
}

static void check_value(uint8_t out[32], const uint8_t secret[64])
{
	pc_keccak c;
	pc_kc_init(&c, PC_SHA3_256_RATE, 0x06);
	pc_kc_absorb(&c, LBL("PQV1 chk"));
	pc_kc_absorb(&c, secret, 64);
	pc_kc_finalize(&c);
	pc_kc_squeeze(&c, out, 32);
}

static int all_zero(const uint8_t *p, size_t n) { uint8_t d = 0; while (n--) d |= *p++; return d == 0; }

int pc_keygen(pc_privkey *k)
{
	if (pc_random(k->x, PC_X_SK)) return PC_ERR_KEM;
	crypto_x25519_public_key(k->pk.x, k->x);
	if (PC_mlkem_keypair(k->pk.m, k->m)) return PC_ERR_KEM;
	if (pc_random(k->pk.h, 1)) return PC_ERR_KEM;             /* RNG liveness check before HQC */
	if (PC_HQC5_crypto_kem_keypair(k->pk.h, k->h)) return PC_ERR_KEM;
	return PC_OK;
}

/* slot layout offsets */
#define S_TYPE 0
#define S_CTX  1
#define S_CTM  (S_CTX + 32)
#define S_CTH  (S_CTM + PC_M_CT)
#define S_FPR  (S_CTH + PC_H_CT)
#define S_WRAP (S_FPR + 32)
#define S_CHK  (S_WRAP + 64)
typedef char slot_size_ok[(S_CHK + 32 == PC_KEYSLOT) ? 1 : -1];

static int make_slot(uint8_t *slot, const pc_pubkey *pk, const uint8_t secret[64],
                     const uint8_t *label, size_t labellen, const uint8_t *extra, size_t extralen)
{
	uint8_t e[32], ss_x[32], ss_m[32], ss_h[32], ss[64], pad[64];
	int i, r = PC_ERR_KEM;

	slot[S_TYPE] = 1;
	if (pc_random(e, 32)) goto out;
	crypto_x25519_public_key(slot + S_CTX, e);
	crypto_x25519(ss_x, e, pk->x);
	if (all_zero(ss_x, 32)) goto out;
	if (PC_mlkem_enc(slot + S_CTM, ss_m, pk->m)) goto out;
	if (pc_random(pad, 1)) goto out;                           /* RNG liveness check before HQC */
	if (PC_HQC5_crypto_kem_enc(slot + S_CTH, ss_h, pk->h)) goto out;
	pc_combine(ss, ss_x, ss_m, ss_h, pk, slot + S_CTX, slot + S_CTM, slot + S_CTH);
	fingerprint(slot + S_FPR, pk);
	pc_shake256_parts(pad, 64, label, labellen, ss, 64, extra, extralen);
	for (i = 0; i < 64; i++) slot[S_WRAP + i] = (uint8_t)(secret[i] ^ pad[i]);
	check_value(slot + S_CHK, secret);
	r = PC_OK;
out:
	PC_WIPE(e, 32); PC_WIPE(ss_x, 32); PC_WIPE(ss_m, 32); PC_WIPE(ss_h, 32); PC_WIPE(ss, 64); PC_WIPE(pad, 64);
	return r;
}

static int try_slots(uint8_t secret[64], const uint8_t *slots, int n, const pc_privkey *key,
                     const uint8_t *label, size_t labellen, const uint8_t *extra, size_t extralen)
{
	uint8_t fpr[32], ss_x[32], ss_m[32], ss_h[32], ss[64], pad[64], chk[32];
	int s, i, r = PC_ERR_NO_SLOT;

	fingerprint(fpr, &key->pk);
	for (s = 0; s < n && r != PC_OK; s++) {
		const uint8_t *slot = slots + (size_t)s * PC_KEYSLOT;
		if (slot[S_TYPE] != 1 || pc_ct_neq(slot + S_FPR, fpr, 32)) continue;
		crypto_x25519(ss_x, key->x, slot + S_CTX);
		if (PC_mlkem_dec(ss_m, slot + S_CTM, key->m)) continue;
		if (PC_HQC5_crypto_kem_dec(ss_h, slot + S_CTH, key->h)) continue;
		pc_combine(ss, ss_x, ss_m, ss_h, &key->pk, slot + S_CTX, slot + S_CTM, slot + S_CTH);
		pc_shake256_parts(pad, 64, label, labellen, ss, 64, extra, extralen);
		for (i = 0; i < 64; i++) secret[i] = (uint8_t)(slot[S_WRAP + i] ^ pad[i]);
		check_value(chk, secret);
		if (!pc_ct_neq(chk, slot + S_CHK, 32)) r = PC_OK;
	}
	if (r != PC_OK) PC_WIPE(secret, 64);
	PC_WIPE(ss_x, 32); PC_WIPE(ss_m, 32); PC_WIPE(ss_h, 32); PC_WIPE(ss, 64); PC_WIPE(pad, 64);
	return r;
}

/* ---------------------------------------------------------------- header signatures */
static int slh_rbg(uint8_t *x, size_t n) { return pc_random(x, n) ? -1 : 0; }

int pc_sig_keygen(pc_sigkey *k)
{
	uint8_t probe;
	if (PC_mldsa_keypair(k->pk.d, k->d)) return PC_ERR_KEM;
	if (pc_random(&probe, 1)) return PC_ERR_KEM;                 /* slh_keygen ignores rbg failures */
	if (slh_keygen(k->s, k->pk.s, slh_rbg, &slh_dsa_shake_256s)) return PC_ERR_KEM;
	return PC_OK;
}

static void signer_fpr(uint8_t out[32], const pc_sigpub *p)
{
	pc_keccak c;
	pc_kc_init(&c, PC_SHA3_256_RATE, 0x06);
	pc_kc_absorb(&c, p->d, PC_D_PK);
	pc_kc_absorb(&c, p->s, PC_S_PK);
	pc_kc_finalize(&c);
	pc_kc_squeeze(&c, out, 32);
}

/* message = "PQV1 sig" || body[0 .. o) */
static uint8_t *sig_message(const uint8_t *b, size_t o, size_t *mlen)
{
	uint8_t *m = (uint8_t *)PC_ALLOC(8 + o);
	if (!m) return NULL;
	memcpy(m, "PQV1 sig", 8);
	memcpy(m + 8, b, o);
	*mlen = 8 + o;
	return m;
}

static int sign_body(uint8_t *b, size_t o, const pc_sigkey *k)
{
	uint8_t addrnd[32];
	size_t mlen, sl;
	uint8_t *m = sig_message(b, o, &mlen);
	int r = PC_ERR_KEM;
	if (!m) return PC_ERR_NOMEM;
	signer_fpr(b + o, &k->pk);
	if (PC_mldsa_signature(b + o + 32, m, mlen, NULL, 0, k->d)) goto out;
	if (pc_random(addrnd, 32)) goto out;                         /* hedged SLH-DSA, as liboqs */
	sl = slh_sign(b + o + 32 + PC_D_SIG, m, mlen, NULL, 0, k->s, addrnd, &slh_dsa_shake_256s);
	if (sl != PC_S_SIG) goto out;
	r = PC_OK;
out:
	PC_WIPE(m, mlen);
	PC_FREE(m);
	return r;
}

static int verify_body(const uint8_t *b, size_t o, const pc_sigpub *p)
{
	uint8_t fpr[32];
	size_t mlen;
	uint8_t *m;
	int r = PC_ERR_BAD_SIG;
	if (!p) return PC_ERR_NEED_SIGNER;
	signer_fpr(fpr, p);
	if (pc_ct_neq(fpr, b + o, 32)) return PC_ERR_WRONG_SIGNER;
	m = sig_message(b, o, &mlen);
	if (!m) return PC_ERR_NOMEM;
	if (PC_mldsa_verify(b + o + 32, m, mlen, NULL, 0, p->d) == 0 &&
	    slh_verify(m, mlen, b + o + 32 + PC_D_SIG, PC_S_SIG, NULL, 0, p->s, &slh_dsa_shake_256s) != 0)
		r = PC_OK;
	PC_WIPE(m, mlen);
	PC_FREE(m);
	return r;
}

/* ---------------------------------------------------------------- body */
/* L1..Lk = one of VeraCrypt's XTS cascades (outer -> inner), rest of L1..L3 zero; L4 0x43/0x44/0 (spec 4a) */
static const uint8_t XTS_CASCADES[8][3] = {
	{ 0x40, 0, 0 }, { 0x42, 0, 0 }, { 0x41, 0, 0 }, { 0x40, 0x41, 0 }, { 0x40, 0x41, 0x42 },
	{ 0x42, 0x40, 0 }, { 0x42, 0x41, 0x40 }, { 0x41, 0x42, 0 } };

int pc_cascade_check(const uint8_t c[4])
{
	int i;
	for (i = 0; i < 4; i++) if (c[i] && layer_len(c[i]) < 0) return PC_ERR_UNKNOWN_ALG;
	if (!c[0] && !c[1] && !c[2]) return PC_ERR_FORMAT;
	if (c[3] && c[3] != PC_L4_THREEFISH && c[3] != PC_L4_XCHACHA) return PC_ERR_UNKNOWN_ALG;
	for (i = 0; i < 8; i++) if (!memcmp(c, XTS_CASCADES[i], 3)) return PC_OK;
	return PC_ERR_UNKNOWN_ALG;
}
#define cascade_ok pc_cascade_check

static int body_pack(uint8_t *b, size_t size, const pc_meta *m, uint32_t flags, const uint8_t ms_field[64],
                     const uint8_t *slots, int n, const pc_sigkey *signer)
{
	size_t o = PC_FIXED + (size_t)n * PC_KEYSLOT;
	int r;
	if ((r = cascade_ok(m->cascade))) return r;
	flags = m->cascade[3] ? (flags | PC_F_L4) : (flags & ~PC_F_L4);        /* L4 flag always matches the cascade */
	if (o > size || ((flags & PC_F_SIGNED) && o + PC_SIGBLOCK > size)) return PC_ERR_FIT;
	if (pc_random(b, size)) return PC_ERR_ARG;
	memcpy(b, MAGIC, 4);
	be16(b + 4, FORMAT_VERSION);
	be16(b + 6, MIN_PROGRAM_VERSION);
	be32(b + 8, flags);
	be32(b + 12, m->sector_size);
	be64(b + 16, m->volume_size);
	be64(b + 24, m->data_offset);
	be64(b + 32, m->data_length);
	memcpy(b + 40, m->cascade, 4);
	memset(b + 44, 0, 20);
	memcpy(b + 64, ms_field, 64);
	be16(b + 128, (uint32_t)n);
	be16(b + 130, 0);
	if (n) memcpy(b + PC_FIXED, slots, (size_t)n * PC_KEYSLOT);
	return (flags & PC_F_SIGNED) ? sign_body(b, o, signer) : PC_OK;
}

static int body_unpack(const uint8_t *b, size_t size, pc_meta *m, uint32_t *nslots, const pc_sigpub *signer)
{
	int i;
	if (memcmp(b, MAGIC, 4)) return PC_ERR_FORMAT;
	if (rd16(b + 4) != FORMAT_VERSION || rd16(b + 6) > MIN_PROGRAM_VERSION) return PC_ERR_VERSION;
	m->flags = rd32(b + 8);
	m->sector_size = rd32(b + 12);
	m->volume_size = rd64(b + 16);
	m->data_offset = rd64(b + 24);
	m->data_length = rd64(b + 32);
	memcpy(m->cascade, b + 40, 4);
	if (!all_zero(b + 44, 20)) return PC_ERR_FORMAT;
	if ((i = cascade_ok(m->cascade))) return i;
	if (!(m->flags & PC_F_L4) != !m->cascade[3]) return PC_ERR_FORMAT;
	*nslots = rd16(b + 128);
	if (*nslots > PC_MAX_KEYSLOTS) return PC_ERR_FORMAT;
	if (m->flags & PC_F_SIGNED) {
		size_t o = PC_FIXED + (size_t)*nslots * PC_KEYSLOT;
		if (o + PC_SIGBLOCK > size) return PC_ERR_FORMAT;
		return verify_body(b, o, signer);
	}
	return PC_OK;
}

/* ---------------------------------------------------------------- seal / open */
int pc_seal_region(uint8_t region[PC_REGION], const pc_meta *meta,
                   const uint8_t *password, size_t pwlen, const uint8_t *keyfile_hash,
                   uint32_t t_cost, uint32_t m_cost_kib,
                   const pc_pubkey *recipients, int nrecipients,
                   const uint8_t *ms_in, uint8_t ms_out[PC_MS])
{
	return pc_seal_region_ex(region, meta, password, pwlen, keyfile_hash, t_cost, m_cost_kib, recipients, nrecipients,
	                         NULL, ms_in, ms_out);
}

int pc_seal_region_ex(uint8_t region[PC_REGION], const pc_meta *meta,
                      const uint8_t *password, size_t pwlen, const uint8_t *keyfile_hash,
                      uint32_t t_cost, uint32_t m_cost_kib, const pc_pubkey *recipients, int nrecipients,
                      const pc_sigkey *signer, const uint8_t *ms_in, uint8_t ms_out[PC_MS])
{
	uint8_t ms[64], kp[64], hk[64], zero[64];
	uint8_t *slots = NULL, *salt = region;
	hdr_keys k;
	uint32_t flags = meta->flags;
	int i, r;

	if (signer) flags |= PC_F_SIGNED;
	else flags &= ~PC_F_SIGNED;
	if (nrecipients < 0 || nrecipients > PC_MAX_KEYSLOTS || (nrecipients && !recipients)) return PC_ERR_ARG;
	memset(zero, 0, sizeof(zero));
	if (ms_in) memcpy(ms, ms_in, 64);                 /* order of RNG draws matches pcref.seal_region */
	else if (pc_random(ms, 64)) return PC_ERR_ARG;
	if (pc_random(salt, PC_SALT)) return PC_ERR_ARG;
	if (nrecipients) {
		slots = (uint8_t *)PC_ALLOC((size_t)nrecipients * PC_KEYSLOT);
		if (!slots) return PC_ERR_NOMEM;
	}

	if (pwlen || keyfile_hash) {
		r = k_pw(kp, password, pwlen, keyfile_hash, salt, t_cost, m_cost_kib);
		if (r) goto out;
		if (nrecipients) {
			flags |= PC_F_KEYSLOTS;
			for (i = 0; i < nrecipients; i++)
				if ((r = make_slot(slots + (size_t)i * PC_KEYSLOT, &recipients[i], ms, LBL("PQV1 wrapPK"), kp, 64))) goto out;
		}
		r = body_pack(region + PC_SALT, PC_BODY, meta, flags, nrecipients ? zero : ms, slots, nrecipients, signer);
		if (r) goto out;
		header_keys(&k, kp, salt);
		header_crypt(&k, region + PC_SALT, PC_BODY);
		header_tag(region + PC_REGION - PC_TAG, &k, salt, PC_SALT, region + PC_SALT, PC_BODY);
	} else {
		size_t table = 2 + (size_t)nrecipients * PC_KEYSLOT, body = PC_BODY - table;
		r = PC_ERR_ARG;
		if (!nrecipients) goto out;
		r = PC_ERR_HIDDEN_NEEDS_PW;
		if (flags & PC_F_HIDDEN) goto out;
		flags |= PC_F_KEYPAIR_ONLY;
		r = PC_ERR_ARG;
		if (pc_random(hk, 64)) goto out;
		for (i = 0; i < nrecipients; i++)
			if ((r = make_slot(slots + (size_t)i * PC_KEYSLOT, &recipients[i], hk, LBL("PQV1 wrapK"), NULL, 0))) goto out;
		be16(region + PC_SALT, (uint32_t)nrecipients);
		memcpy(region + PC_SALT + 2, slots, (size_t)nrecipients * PC_KEYSLOT);
		r = body_pack(region + PC_SALT + table, body, meta, flags, ms, NULL, 0, signer);
		if (r) goto out;
		header_keys(&k, hk, salt);
		header_crypt(&k, region + PC_SALT + table, body);
		header_tag(region + PC_REGION - PC_TAG, &k, region, PC_SALT + table, region + PC_SALT + table, body);
	}
	memcpy(ms_out, ms, 64);
	r = PC_OK;
out:
	if (r) PC_WIPE(region, PC_REGION);
	if (slots) { PC_WIPE(slots, (size_t)nrecipients * PC_KEYSLOT); PC_FREE(slots); }
	PC_WIPE(ms, 64); PC_WIPE(kp, 64); PC_WIPE(hk, 64); PC_WIPE(&k, sizeof(k));
	return r;
}

int pc_open_region(const uint8_t region[PC_REGION],
                   const uint8_t *password, size_t pwlen, const uint8_t *keyfile_hash,
                   uint32_t t_cost, uint32_t m_cost_kib, const pc_privkey *key,
                   pc_meta *meta_out, uint8_t ms_out[PC_MS])
{
	return pc_open_region_ex(region, password, pwlen, keyfile_hash, t_cost, m_cost_kib, key, NULL, meta_out, ms_out);
}

int pc_open_region_ex(const uint8_t region[PC_REGION],
                      const uint8_t *password, size_t pwlen, const uint8_t *keyfile_hash,
                      uint32_t t_cost, uint32_t m_cost_kib, const pc_privkey *key, const pc_sigpub *signer,
                      pc_meta *meta_out, uint8_t ms_out[PC_MS])
{
	uint8_t kp[64], hk[64], tag[PC_TAG];
	uint8_t *body = NULL;
	const uint8_t *salt = region;
	hdr_keys k;
	uint32_t n = 0;
	size_t blen = PC_BODY, boff = PC_SALT;
	int r;

	memset(&k, 0, sizeof(k));
	body = (uint8_t *)PC_ALLOC(PC_BODY);
	if (!body) return PC_ERR_NOMEM;

	if (pwlen || keyfile_hash) {
		r = k_pw(kp, password, pwlen, keyfile_hash, salt, t_cost, m_cost_kib);
		if (r) goto out;
		header_keys(&k, kp, salt);
		header_tag(tag, &k, salt, PC_SALT, region + PC_SALT, PC_BODY);
		r = PC_ERR_AUTH;
		if (pc_ct_neq(tag, region + PC_REGION - PC_TAG, PC_TAG)) goto out;
		memcpy(body, region + PC_SALT, PC_BODY);
		header_decrypt(&k, body, PC_BODY);
		if ((r = body_unpack(body, PC_BODY, meta_out, &n, signer))) goto out;
		if (meta_out->flags & PC_F_KEYSLOTS) {
			r = PC_ERR_NEED_KEY;
			if (!key) goto out;
			r = try_slots(ms_out, body + PC_FIXED, (int)n, key, LBL("PQV1 wrapPK"), kp, 64);
		} else {
			memcpy(ms_out, body + 64, 64);
			r = PC_OK;
		}
	} else {
		r = PC_ERR_ARG;
		if (!key) goto out;
		n = rd16(region + PC_SALT);
		r = PC_ERR_FORMAT;
		if (n == 0 || n > PC_MAX_KEYSLOTS) goto out;
		boff = PC_SALT + 2 + (size_t)n * PC_KEYSLOT;
		blen = PC_REGION - PC_TAG - boff;
		if ((r = try_slots(hk, region + PC_SALT + 2, (int)n, key, LBL("PQV1 wrapK"), NULL, 0))) goto out;
		header_keys(&k, hk, salt);
		header_tag(tag, &k, region, boff, region + boff, blen);
		r = PC_ERR_AUTH;
		if (pc_ct_neq(tag, region + PC_REGION - PC_TAG, PC_TAG)) goto out;
		memcpy(body, region + boff, blen);
		header_decrypt(&k, body, blen);
		if ((r = body_unpack(body, blen, meta_out, &n, signer))) goto out;
		r = PC_ERR_FORMAT;
		if (!(meta_out->flags & PC_F_KEYPAIR_ONLY)) goto out;
		memcpy(ms_out, body + 64, 64);
		r = PC_OK;
	}
out:
	if (r) { PC_WIPE(ms_out, 64); memset(meta_out, 0, sizeof(*meta_out)); }
	PC_WIPE(body, PC_BODY);
	PC_FREE(body);
	PC_WIPE(kp, 64); PC_WIPE(hk, 64); PC_WIPE(&k, sizeof(k));
	return r;
}

/* ---------------------------------------------------------------- key files (PQK1, spec 5.4) */
typedef char kf_rpub[(sizeof(pc_pubkey) == PC_KF_RPUB) ? 1 : -1];
typedef char kf_rpriv[(sizeof(pc_privkey) == PC_KF_RPUB + PC_KF_RSEC) ? 1 : -1];
typedef char kf_spub[(sizeof(pc_sigpub) == PC_KF_SPUB) ? 1 : -1];
typedef char kf_spriv[(sizeof(pc_sigkey) == PC_KF_SPUB + PC_KF_SSEC) ? 1 : -1];

static int kf_lens(int kind, size_t *pub, size_t *sec)
{
	switch (kind) {
	case PC_KF_RECIPIENT_PRIV: *pub = PC_KF_RPUB; *sec = PC_KF_RSEC; return 0;
	case PC_KF_RECIPIENT_PUB:  *pub = PC_KF_RPUB; *sec = 0; return 0;
	case PC_KF_SIGNER_PRIV:    *pub = PC_KF_SPUB; *sec = PC_KF_SSEC; return 0;
	case PC_KF_SIGNER_PUB:     *pub = PC_KF_SPUB; *sec = 0; return 0;
	default: return -1;
	}
}

int pc_keyfile_size(int kind)
{
	size_t p, s;
	if (kf_lens(kind, &p, &s)) return PC_ERR_ARG;
	return (int)(64 + p + (s ? PC_SALT + s + PC_TAG : 0));
}

static int kf_cost_ok(uint32_t t, uint32_t m) { return t >= 1 && t <= PC_KF_T_MAX && m >= PC_KF_M_MIN && m <= PC_KF_M_MAX; }

static void sha3_256_buf(uint8_t out[32], const uint8_t *in, size_t n)
{
	pc_keccak c;
	pc_kc_init(&c, PC_SHA3_256_RATE, 0x06);
	pc_kc_absorb(&c, in, n);
	pc_kc_finalize(&c);
	pc_kc_squeeze(&c, out, 32);
}

int pc_keyfile_write(uint8_t *out, size_t outcap, int kind, const void *key, size_t keysize,
                     const uint8_t *pw, size_t pwlen, uint32_t t, uint32_t m)
{
	size_t p, s, total;
	uint8_t kp[64];
	hdr_keys hk;
	int r;
	if (!out || !key || kf_lens(kind, &p, &s) || keysize != p + s) return PC_ERR_ARG;
	total = (size_t)pc_keyfile_size(kind);
	if (outcap < total) return PC_ERR_ARG;
	if (s && (!pw || !pwlen || !kf_cost_ok(t, m))) return PC_ERR_ARG;
	if (!s) t = m = 0;
	memset(out, 0, 32);
	memcpy(out, "PQK1", 4);
	be16(out + 4, PC_KF_VERSION);
	be16(out + 6, (uint32_t)kind);
	be32(out + 8, t);
	be32(out + 12, m);
	memcpy(out + 32, key, p);
	sha3_256_buf(out + 32 + p, out + 32, p);
	if (!s) return (int)total;
	if (pc_random(out + 64 + p, PC_SALT)) return PC_ERR_KEM;
	if ((r = k_pw(kp, pw, pwlen, NULL, out + 64 + p, t, m))) return r;
	pc_hkdf_sha3_512((uint8_t *)&hk, sizeof(hk), kp, 64, out + 64 + p, PC_SALT, LBL("PQK1 key"));
	memcpy(out + 128 + p, (const uint8_t *)key + p, s);
	header_crypt(&hk, out + 128 + p, s);
	pc_kmac256(out + 128 + p + s, PC_TAG, hk.k_mac, 64, LBL("PQK1 key"), out, 128 + p + s, NULL, 0, NULL, 0);
	PC_WIPE(kp, sizeof(kp)); PC_WIPE(&hk, sizeof(hk));
	return (int)total;
}

int pc_keyfile_read(const uint8_t *in, size_t len, const uint8_t *pw, size_t pwlen,
                    int *kind_out, void *key_out, size_t keysize)
{
	size_t p, s, i;
	uint32_t ver, kind, t, m;
	uint8_t fp[32], kp[64], tag[PC_TAG];
	hdr_keys hk;
	int r;
	if (!in || !kind_out) return PC_ERR_ARG;
	if (len < 32 || memcmp(in, "PQK1", 4)) return PC_ERR_FORMAT;
	ver = rd16(in + 4); kind = rd16(in + 6); t = rd32(in + 8); m = rd32(in + 12);
	if (ver > PC_KF_VERSION) return PC_ERR_VERSION;
	if (kf_lens((int)kind, &p, &s)) return PC_ERR_FORMAT;
	for (i = 16; i < 32; i++) if (in[i]) return PC_ERR_FORMAT;
	if (len != (size_t)pc_keyfile_size((int)kind)) return PC_ERR_FORMAT;
	sha3_256_buf(fp, in + 32, p);
	if (pc_ct_neq(fp, in + 32 + p, 32)) return PC_ERR_FORMAT;
	*kind_out = (int)kind;
	if (!key_out || keysize != p + s) return PC_ERR_ARG;      /* caller passed the wrong key type */
	if (!s) {
		if (t || m) return PC_ERR_FORMAT;
		memcpy(key_out, in + 32, p);
		return PC_OK;
	}
	if (!kf_cost_ok(t, m)) return PC_ERR_FORMAT;
	if (!pw || !pwlen) return PC_ERR_ARG;
	if ((r = k_pw(kp, pw, pwlen, NULL, in + 64 + p, t, m))) return r;
	pc_hkdf_sha3_512((uint8_t *)&hk, sizeof(hk), kp, 64, in + 64 + p, PC_SALT, LBL("PQK1 key"));
	pc_kmac256(tag, PC_TAG, hk.k_mac, 64, LBL("PQK1 key"), in, 128 + p + s, NULL, 0, NULL, 0);
	if (pc_ct_neq(tag, in + 128 + p + s, PC_TAG)) { r = PC_ERR_AUTH; goto out; }
	memcpy(key_out, in + 32, p);
	memcpy((uint8_t *)key_out + p, in + 128 + p, s);
	header_decrypt(&hk, (uint8_t *)key_out + p, s);
	r = PC_OK;
out:
	PC_WIPE(kp, sizeof(kp)); PC_WIPE(&hk, sizeof(hk));
	return r;
}

const char *pc_strerror(int e)
{
	switch (e) {
	case PC_OK: return "ok";
	case PC_ERR_ARG: return "bad argument";
	case PC_ERR_AUTH: return "wrong password/keyfiles/key or damaged header";
	case PC_ERR_FORMAT: return "not a Paladin Crypt v1 header or corrupt fields";
	case PC_ERR_VERSION: return "volume needs a newer Paladin Crypt";
	case PC_ERR_UNKNOWN_ALG: return "unknown cipher layer";
	case PC_ERR_NEED_KEY: return "this volume also needs a private key";
	case PC_ERR_NO_SLOT: return "no keyslot opens with this key";
	case PC_ERR_UNSUPPORTED: return "not supported by this build";
	case PC_ERR_NOMEM: return "out of memory";
	case PC_ERR_KDF: return "key derivation failed";
	case PC_ERR_KEM: return "key encapsulation failed";
	case PC_ERR_FIT: return "keyslots do not fit in the header";
	case PC_ERR_HIDDEN_NEEDS_PW: return "hidden volumes need a password";
	case PC_ERR_NEED_SIGNER: return "volume is signed: trusted signer public keys required";
	case PC_ERR_WRONG_SIGNER: return "volume is signed by a different key";
	case PC_ERR_BAD_SIG: return "header signature invalid";
	case PC_ERR_IO: return "read or write failed";
	case PC_ERR_CANCELLED: return "cancelled";
	default: return "unknown error";
	}
}
