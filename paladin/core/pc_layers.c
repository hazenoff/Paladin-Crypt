/* Paladin Crypt -- XTS data layers and the whole data cascade (spec 4a/4b); L4 is in pc_l4.c. */
#include <string.h>
#include "pc_core.h"
#include "pc_sym.h"
#include "pc_platform.h"

static void st64(uint8_t *p, uint64_t v)
{
	int i;
	for (i = 0; i < 8; i++) { p[i] = (uint8_t)v; v >>= 8; }
}

/* ---------------------------------------------------------------- XTS layers + whole data cascade (spec 4a/4b)
 * IEEE 1619 XTS over 512-byte units as VeraCrypt Common/Xts.c: T = E_K2(LE64(u) || 0^8), T *= alpha per block.
 * XTS layer data key (64 bytes) = K1 (data) || K2 (tweak). */
struct pc_data_ctx {
	uint8_t ids[4];
	void *ks1[3], *ks2[3];
	size_t kslen[3];
	uint8_t l4key[PC_L4_THREEFISH_KEY];
	size_t l4len;
};

static void gf_double(uint8_t t[16])
{
	unsigned i, c = 0, n;
	for (i = 0; i < 16; i++) { n = t[i] >> 7; t[i] = (uint8_t)((t[i] << 1) | c); c = n; }
	if (c) t[0] ^= 0x87;
}

static void xts_unit(uint8_t lid, void *ks1, void *ks2, uint64_t unit, uint8_t *buf, int enc)
{
	uint8_t t[16], tw[PC_DATA_UNIT];
	unsigned j, b;
	memset(t, 0, sizeof(t));
	st64(t, unit);
	pc_vc_cipher_blocks(lid, ks2, t, 1, 1);
	for (j = 0; j < PC_DATA_UNIT / 16; j++) { memcpy(tw + 16 * j, t, 16); gf_double(t); }
	for (b = 0; b < PC_DATA_UNIT; b++) buf[b] ^= tw[b];
	pc_vc_cipher_blocks(lid, ks1, buf, PC_DATA_UNIT / 16, enc);
	for (b = 0; b < PC_DATA_UNIT; b++) buf[b] ^= tw[b];
	PC_WIPE(t, sizeof(t)); PC_WIPE(tw, sizeof(tw));
}

static int is_xts(uint8_t id) { return id == 0x40 || id == 0x41 || id == 0x42; }

void pc_data_ctx_free(pc_data_ctx *c)
{
	int i;
	if (!c) return;
	for (i = 0; i < 3; i++) {
		if (c->ks1[i]) { PC_WIPE(c->ks1[i], c->kslen[i]); PC_FREE(c->ks1[i]); }
		if (c->ks2[i]) { PC_WIPE(c->ks2[i], c->kslen[i]); PC_FREE(c->ks2[i]); }
	}
	PC_WIPE(c, sizeof(*c));
	PC_FREE(c);
}

int pc_data_ctx_new(pc_data_ctx **out, const uint8_t cascade[4], const uint8_t ms[PC_MS])
{
	uint8_t keys[3 * 64 + PC_L4_THREEFISH_KEY];
	pc_data_ctx *c;
	size_t off = 0;
	int i, r;
	if (!out || !cascade || !ms) return PC_ERR_ARG;
	*out = NULL;
	if ((r = pc_cascade_check(cascade))) return r;
	if ((r = pc_data_keys(ms, cascade, keys, sizeof(keys))) < 0) return r;
	c = (pc_data_ctx *)PC_ALLOC(sizeof(*c));
	if (!c) { PC_WIPE(keys, sizeof(keys)); return PC_ERR_NOMEM; }
	memset(c, 0, sizeof(*c));
	memcpy(c->ids, cascade, 4);
	for (i = 0; i < 3; i++) {
		if (!cascade[i]) continue;
		c->kslen[i] = pc_vc_ks_size(cascade[i]);
		c->ks1[i] = PC_ALLOC(c->kslen[i]);
		c->ks2[i] = PC_ALLOC(c->kslen[i]);
		if (!c->ks1[i] || !c->ks2[i]) { r = PC_ERR_NOMEM; goto fail; }
		if (pc_vc_cipher_init(cascade[i], keys + off, c->ks1[i]) || pc_vc_cipher_init(cascade[i], keys + off + 32, c->ks2[i])) {
			r = PC_ERR_KDF; goto fail;
		}
		off += 64;
	}
	if (cascade[3]) {
		c->l4len = cascade[3] == PC_L4_THREEFISH ? PC_L4_THREEFISH_KEY : PC_L4_XCHACHA_KEY;
		memcpy(c->l4key, keys + off, c->l4len);
	}
	PC_WIPE(keys, sizeof(keys));
	*out = c;
	return PC_OK;
fail:
	PC_WIPE(keys, sizeof(keys));
	pc_data_ctx_free(c);
	return r;
}

static int data_crypt(pc_data_ctx *c, uint64_t unit, uint8_t *buf, size_t len, int enc)
{
	size_t n, units;
	int i, r;
	if (!c || (!buf && len) || len % PC_DATA_UNIT) return PC_ERR_ARG;
	units = len / PC_DATA_UNIT;
	if (units && unit > UINT64_MAX - (uint64_t)(units - 1)) return PC_ERR_ARG;
	if (enc && c->ids[3] && (r = pc_l4_encrypt(c->ids[3], c->l4key, c->l4len, unit, buf, len))) return r;
	for (n = 0; n < units; n++) {
		if (enc) {
			for (i = 2; i >= 0; i--)
				if (c->ids[i]) xts_unit(c->ids[i], c->ks1[i], c->ks2[i], unit + n, buf + n * PC_DATA_UNIT, 1);
		} else {
			for (i = 0; i < 3; i++)
				if (c->ids[i]) xts_unit(c->ids[i], c->ks1[i], c->ks2[i], unit + n, buf + n * PC_DATA_UNIT, 0);
		}
	}
	if (!enc && c->ids[3] && (r = pc_l4_decrypt(c->ids[3], c->l4key, c->l4len, unit, buf, len))) return r;
	return PC_OK;
}

int pc_data_encrypt(pc_data_ctx *c, uint64_t unit, uint8_t *buf, size_t len) { return data_crypt(c, unit, buf, len, 1); }
int pc_data_decrypt(pc_data_ctx *c, uint64_t unit, uint8_t *buf, size_t len) { return data_crypt(c, unit, buf, len, 0); }

/* single XTS layer with explicit keys (known-answer tests against VeraCrypt Tests.c) */
int pc_xts_crypt(uint8_t lid, const uint8_t key1[32], const uint8_t key2[32], uint64_t unit, uint8_t *buf, size_t len, int enc)
{
	void *k1, *k2;
	size_t n, units, ksl = pc_vc_ks_size(lid);
	if (!is_xts(lid)) return PC_ERR_UNKNOWN_ALG;
	if ((!buf && len) || len % PC_DATA_UNIT) return PC_ERR_ARG;
	units = len / PC_DATA_UNIT;
	if (units && unit > UINT64_MAX - (uint64_t)(units - 1)) return PC_ERR_ARG;
	k1 = PC_ALLOC(ksl); k2 = PC_ALLOC(ksl);
	if (!k1 || !k2) { if (k1) PC_FREE(k1); if (k2) PC_FREE(k2); return PC_ERR_NOMEM; }
	pc_vc_cipher_init(lid, key1, k1);
	pc_vc_cipher_init(lid, key2, k2);
	for (n = 0; n < units; n++) xts_unit(lid, k1, k2, unit + n, buf + n * PC_DATA_UNIT, enc);
	PC_WIPE(k1, ksl); PC_WIPE(k2, ksl); PC_FREE(k1); PC_FREE(k2);
	return PC_OK;
}
