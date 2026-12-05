/* Paladin Crypt core -- container header format v1 (paladin/docs/SPEC-FORMAT-v1.md draft 0.3).
 * Must reproduce paladin/vectors (golden vectors from the reference implementation paladin/ref/pcref.py). */
#ifndef PC_CORE_H
#define PC_CORE_H
#include "pc_platform.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PC_REGION        65536
#define PC_SALT          64
#define PC_TAG           64
#define PC_BODY          (PC_REGION - PC_SALT - PC_TAG)   /* 65,408 */
#define PC_FIXED         132
#define PC_KEYSLOT       16150
#define PC_MAX_KEYSLOTS  3
#define PC_SIGBLOCK      34451
#define PC_MS            64

#define PC_F_HIDDEN       1u
#define PC_F_KEYSLOTS     2u
#define PC_F_SIGNED       4u
#define PC_F_L4           8u
#define PC_F_KEYPAIR_ONLY 16u

#define PC_X_PK 32
#define PC_X_SK 32
#define PC_M_PK 1568
#define PC_M_SK 3168
#define PC_M_CT 1568
#define PC_H_PK 7237
#define PC_H_SK 7333
#define PC_H_CT 14421
#define PC_D_PK 2592
#define PC_D_SK 4896
#define PC_D_SIG 4627
#define PC_S_PK 64
#define PC_S_SK 128
#define PC_S_SIG 29792

enum {
	PC_OK = 0,
	PC_ERR_ARG = -1,          /* bad argument / size */
	PC_ERR_AUTH = -2,         /* wrong password/keyfiles/key or damaged header (MAC) */
	PC_ERR_FORMAT = -3,       /* bad magic, reserved bits, flag mismatch */
	PC_ERR_VERSION = -4,      /* format/program version too new */
	PC_ERR_UNKNOWN_ALG = -5,  /* unknown cascade layer id */
	PC_ERR_NEED_KEY = -6,     /* P+K volume opened without a private key */
	PC_ERR_NO_SLOT = -7,      /* no keyslot opens with this key */
	PC_ERR_UNSUPPORTED = -8,  /* SIGNED headers: C core v0 refuses (reference implements) */
	PC_ERR_NOMEM = -9,
	PC_ERR_KDF = -10,
	PC_ERR_KEM = -11,
	PC_ERR_FIT = -12,         /* keyslots/signature do not fit */
	PC_ERR_HIDDEN_NEEDS_PW = -13,
	PC_ERR_NEED_SIGNER = -14, /* signed header: trusted signer public keys required */
	PC_ERR_WRONG_SIGNER = -15,/* signed by a different key */
	PC_ERR_BAD_SIG = -16,     /* a signature does not verify */
	PC_ERR_IO = -17,          /* read/write callback failed */
	PC_ERR_CANCELLED = -18    /* progress callback asked to stop */
};

typedef struct {
	uint32_t flags;
	uint32_t sector_size;
	uint64_t volume_size;
	uint64_t data_offset;
	uint64_t data_length;
	uint8_t cascade[4];
} pc_meta;

typedef struct { uint8_t x[PC_X_PK]; uint8_t m[PC_M_PK]; uint8_t h[PC_H_PK]; } pc_pubkey;
typedef struct { pc_pubkey pk; uint8_t x[PC_X_SK]; uint8_t m[PC_M_SK]; uint8_t h[PC_H_SK]; } pc_privkey;
/* header signer: ML-DSA-87 + SLH-DSA-SHAKE-256s (both must verify) */
typedef struct { uint8_t d[PC_D_PK]; uint8_t s[PC_S_PK]; } pc_sigpub;
typedef struct { pc_sigpub pk; uint8_t d[PC_D_SK]; uint8_t s[PC_S_SK]; } pc_sigkey;

/* RNG used for salts, MS, body fill, KEM randomness. Must be a CSPRNG in production (VeraCrypt RandgetBytes). */
typedef int (*pc_rng_fn)(void *ctx, uint8_t *out, size_t n);
void pc_set_rng(pc_rng_fn fn, void *ctx);
int  pc_random(uint8_t *out, size_t n);

/* VeraCrypt PIM -> Argon2id cost (identical to Common/Pkcs5.c get_argon2_params) */
void pc_argon2_params(int pim, uint32_t *t_cost, uint32_t *m_cost_kib);

int pc_keygen(pc_privkey *k);
int pc_sig_keygen(pc_sigkey *k);

/* Seal a header region. password/keyfile_hash may be NULL/0 (then recipients required: mode K).
 * ms_in NULL -> random MS. ms_out receives MS. */
int pc_seal_region(uint8_t region[PC_REGION], const pc_meta *meta,
                   const uint8_t *password, size_t pwlen, const uint8_t *keyfile_hash /* 64 or NULL */,
                   uint32_t t_cost, uint32_t m_cost_kib,
                   const pc_pubkey *recipients, int nrecipients,
                   const uint8_t *ms_in, uint8_t ms_out[PC_MS]);

int pc_open_region(const uint8_t region[PC_REGION],
                   const uint8_t *password, size_t pwlen, const uint8_t *keyfile_hash,
                   uint32_t t_cost, uint32_t m_cost_kib, const pc_privkey *key,
                   pc_meta *meta_out, uint8_t ms_out[PC_MS]);

/* as above, with an optional header signer (seal) / trusted signer (open). NULL = unsigned. */
int pc_seal_region_ex(uint8_t region[PC_REGION], const pc_meta *meta,
                      const uint8_t *password, size_t pwlen, const uint8_t *keyfile_hash,
                      uint32_t t_cost, uint32_t m_cost_kib, const pc_pubkey *recipients, int nrecipients,
                      const pc_sigkey *signer, const uint8_t *ms_in, uint8_t ms_out[PC_MS]);
int pc_open_region_ex(const uint8_t region[PC_REGION],
                      const uint8_t *password, size_t pwlen, const uint8_t *keyfile_hash,
                      uint32_t t_cost, uint32_t m_cost_kib, const pc_privkey *key, const pc_sigpub *signer,
                      pc_meta *meta_out, uint8_t ms_out[PC_MS]);

/* concatenated data keys for the non-zero layers of cascade; returns bytes written or <0 */
int pc_data_keys(const uint8_t ms[PC_MS], const uint8_t cascade[4], uint8_t *out, size_t outcap);

/* L4 data layers (spec 4b). Whole 512-byte data units, `unit` = number of the first unit (absolute byte
 * offset in the volume / 512, as VeraCrypt XTS). In place. PC_ERR_ARG on bad length/key size or unit-number
 * wrap, PC_ERR_UNKNOWN_ALG for an id that is not an L4 layer. On write L4 is applied FIRST (innermost). */
#define PC_DATA_UNIT          512
#define PC_L4_THREEFISH       0x43
#define PC_L4_XCHACHA         0x44
#define PC_L4_THREEFISH_KEY   144   /* K[128] || tweak base[16] */
#define PC_L4_XCHACHA_KEY     32
int pc_l4_encrypt(uint8_t lid, const uint8_t *key, size_t keylen, uint64_t unit, uint8_t *buf, size_t len);
int pc_l4_decrypt(uint8_t lid, const uint8_t *key, size_t keylen, uint64_t unit, uint8_t *buf, size_t len);
void pc_threefish1024_encrypt(const uint8_t key[128], const uint8_t tweak[16], const uint8_t in[128], uint8_t out[128]);
void pc_threefish1024_decrypt(const uint8_t key[128], const uint8_t tweak[16], const uint8_t in[128], uint8_t out[128]);

/* Data cascade (spec 4a/4b): L1..Lk = one of VeraCrypt's XTS cascades of 0x40 AES / 0x41 Twofish / 0x42 Serpent
 * (outer -> inner, rest zero), L4 0x43/0x44/0. Keys come from MS (pc_data_keys) and stay inside the context. Whole 512-byte units,
 * `unit` = absolute byte offset / 512. Write: L4, L3, L2, L1; read: reverse. */
typedef struct pc_data_ctx pc_data_ctx;
int  pc_cascade_check(const uint8_t cascade[4]);   /* PC_OK, PC_ERR_UNKNOWN_ALG, PC_ERR_FORMAT (no XTS layer) */
int  pc_data_ctx_new(pc_data_ctx **out, const uint8_t cascade[4], const uint8_t ms[PC_MS]);
int  pc_data_encrypt(pc_data_ctx *c, uint64_t unit, uint8_t *buf, size_t len);
int  pc_data_decrypt(pc_data_ctx *c, uint64_t unit, uint8_t *buf, size_t len);
void pc_data_ctx_free(pc_data_ctx *c);
int  pc_xts_crypt(uint8_t lid, const uint8_t key1[32], const uint8_t key2[32], uint64_t unit, uint8_t *buf, size_t len, int enc);

/* Containers (spec 3). I/O through callbacks (0 = success). Secrets: password/keyfile_hash and/or recipients
 * (mode P, P+K, K as pc_seal_region); a hidden volume needs a password. fill: PC_FILL_ENCRYPTED (zeros through the
 * data cascade, like a VeraCrypt full format; default), PC_FILL_RANDOM (RNG output), PC_FILL_QUICK (outer data area
 * not written -- only for media already full of random data, else free space is visible; hidden area always written).
 * progress returns non-zero to cancel. */
typedef int (*pc_io_write)(void *io, uint64_t off, const uint8_t *buf, size_t len);
typedef int (*pc_io_read)(void *io, uint64_t off, uint8_t *buf, size_t len);
typedef int (*pc_progress_fn)(void *ctx, uint64_t done, uint64_t total);
typedef struct {
	const uint8_t *password; size_t pwlen; const uint8_t *keyfile_hash;   /* keyfile_hash: 64 bytes or NULL */
	uint32_t t_cost, m_cost_kib;                                           /* Argon2id (pc_argon2_params(pim)) */
	const pc_pubkey *recipients; int nrecipients;                         /* P+K / K */
	const pc_sigkey *signer;                                               /* seal: optional header signer */
} pc_secret;
#define PC_FILL_ENCRYPTED 0
#define PC_FILL_RANDOM    1
#define PC_FILL_QUICK     2
int pc_container_layout(uint64_t size, uint32_t sector, uint64_t hidden_size, pc_meta *outer, pc_meta *hidden);
int pc_create_container(pc_io_write w, void *io, uint64_t size, uint32_t sector, const uint8_t cascade[4],
                        const pc_secret *outer, const pc_secret *hidden, uint64_t hidden_size, int fill,
                        pc_progress_fn prog, void *pctx, uint8_t outer_ms[PC_MS], uint8_t hidden_ms[PC_MS]);
/* tries the header at 0 then the hidden header at 64 KiB (or the backups); *which = 0 outer, 1 hidden */
int pc_open_container(pc_io_read rd, void *io, uint64_t size, const pc_secret *s, const pc_privkey *key,
                      const pc_sigpub *signer, int use_backup, int *which, pc_meta *meta, uint8_t ms_out[PC_MS]);

/* PQK1 key files (spec 5.4). key/keysize: pc_privkey (1), pc_pubkey (2), pc_sigkey (3), pc_sigpub (4).
 * Private files need a non-empty password; Argon2id cost (t, m KiB) is stored in the file and bounded.
 * write returns the file size (pc_keyfile_size) or <0; read returns PC_OK and sets *kind_out (also on
 * PC_ERR_ARG for a key_out of the wrong size, so a caller can ask first with key_out = NULL). */
#define PC_KF_VERSION          1
#define PC_KF_RECIPIENT_PRIV   1
#define PC_KF_RECIPIENT_PUB    2
#define PC_KF_SIGNER_PRIV      3
#define PC_KF_SIGNER_PUB       4
#define PC_KF_RPUB  (PC_X_PK + PC_M_PK + PC_H_PK)     /* 8837 */
#define PC_KF_RSEC  (PC_X_SK + PC_M_SK + PC_H_SK)     /* 10533 */
#define PC_KF_SPUB  (PC_D_PK + PC_S_PK)               /* 2656 */
#define PC_KF_SSEC  (PC_D_SK + PC_S_SK)               /* 5024 */
#define PC_KF_T_MAX 255u
#define PC_KF_M_MIN 8192u
#define PC_KF_M_MAX (4u << 20)
int pc_keyfile_size(int kind);
int pc_keyfile_write(uint8_t *out, size_t outcap, int kind, const void *key, size_t keysize,
                     const uint8_t *pw, size_t pwlen, uint32_t t, uint32_t m);
int pc_keyfile_read(const uint8_t *in, size_t len, const uint8_t *pw, size_t pwlen,
                    int *kind_out, void *key_out, size_t keysize);

/* hybrid KEM combiner (exposed for vectors) */
void pc_combine(uint8_t ss[64], const uint8_t ss_x[32], const uint8_t ss_m[32], const uint8_t ss_h[32],
                const pc_pubkey *pk, const uint8_t *ct_x, const uint8_t *ct_m, const uint8_t *ct_h);

const char *pc_strerror(int e);

#ifdef __cplusplus
}
#endif

#endif
