/* Paladin Crypt 2.8: pqvtool -- PQV1 container test tool (TEST USE: secrets come from the command line).
 *
 * Builds PQV1 containers with the same core the Mount app uses, and checks the data area byte-exact against a
 * deterministic pattern, so a VM test can prove the kernel driver encrypts/decrypts exactly as the core does:
 *   kernel write -> pqvtool verify-pattern (container decrypted offline)
 *   pqvtool write-pattern -> kernel read -> pqvtool dev-verify (raw volume)
 *
 *   pqvtool create <file> --size N --password P [--pim N] [--cascade 40[,41[,42]]] [--l4 none|threefish|xchacha]
 *                  [--fill encrypted|random|quick] [--sector 512|4096] [--recipient pub.pqk]...
 *                  [--hidden-size N --hidden-password P [--hidden-pim N]] [--force]
 *   pqvtool info <file> (--password P [--pim N] | --key priv.pqk --key-password P) [--backup]
 *   pqvtool write-pattern|verify-pattern <file> <secret as info> --seed S [--offset N] [--length N]
 *   pqvtool pattern-file <out> --seed S --length N [--offset N]
 *   pqvtool dev-write|dev-verify <path> --seed S [--offset N] --length N   (raw file/device; \\.\X: is locked
 *                  and dismounted first on Windows)
 *   pqvtool keygen --out-private F --out-public F --key-password P [--key-pim N]
 *   pqvtool tamper <file> --offset N                                       (flips one byte)
 * Sizes take K/M/G suffixes (1024-based). Offsets/lengths are multiples of 4096 (raw volume I/O alignment).
 * Exit: 0 ok, 1 usage, 2 core/open error, 3 pattern mismatch, 4 I/O error.
 * --password-env VAR / --hidden-password-env VAR / --key-password-env VAR read a secret from the environment. */
#include "pc_core.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <winioctl.h>
#include <bcrypt.h>
typedef HANDLE fh_t;
#define FH_BAD INVALID_HANDLE_VALUE
#else
#include <fcntl.h>
#include <unistd.h>
#include <sys/random.h>
#include <sys/stat.h>
typedef int fh_t;
#define FH_BAD (-1)
#endif

#define PQVTOOL_VERSION "0.2.8"
#define ALIGN 4096u
#define CHUNK (1u << 20)
enum { EX_OK = 0, EX_USAGE = 1, EX_CORE = 2, EX_MISMATCH = 3, EX_IO = 4 };

/* ---------------- platform ---------------- */
static int rng(void *ctx, uint8_t *out, size_t n)
{
	(void)ctx;
#ifdef _WIN32
	while (n) {
		ULONG k = n > 0x10000000u ? 0x10000000u : (ULONG)n;
		if (BCryptGenRandom(NULL, out, k, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) return -1;
		out += k; n -= k;
	}
	return 0;
#else
	while (n) {
		ssize_t k = getrandom(out, n, 0);
		if (k <= 0) return -1;
		out += k; n -= (size_t)k;
	}
	return 0;
#endif
}

static void *abuf(size_t n)
{
#ifdef _WIN32
	return VirtualAlloc(NULL, n, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
#else
	void *p = NULL;
	return posix_memalign(&p, ALIGN, n) ? NULL : p;
#endif
}
static void afree(void *p, size_t n)
{
	if (!p) return;
	memset(p, 0, n);
#ifdef _WIN32
	VirtualFree(p, 0, MEM_RELEASE);
#else
	free(p);
#endif
}

/* mode: 0 read, 1 read/write existing, 2 create new (3 = create, overwrite) */
static fh_t fopen_raw(const char *path, int mode, int *is_volume)
{
#ifdef _WIN32
	DWORD acc = mode ? GENERIC_READ | GENERIC_WRITE : GENERIC_READ;
	DWORD disp = mode == 2 ? CREATE_NEW : mode == 3 ? CREATE_ALWAYS : OPEN_EXISTING;
	HANDLE h;
	*is_volume = strncmp(path, "\\\\.\\", 4) == 0;
	h = CreateFileA(path, acc, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, disp,
	                *is_volume ? FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH : 0, NULL);
	if (h != INVALID_HANDLE_VALUE && *is_volume && mode) {
		DWORD n;
		/* writes to a volume handle need the volume locked (MS: restricted direct volume access) */
		if (!DeviceIoControl(h, FSCTL_LOCK_VOLUME, NULL, 0, NULL, 0, &n, NULL) ||
		    !DeviceIoControl(h, FSCTL_DISMOUNT_VOLUME, NULL, 0, NULL, 0, &n, NULL)) {
			fprintf(stderr, "lock/dismount %s failed (%lu)\n", path, GetLastError());
			CloseHandle(h);
			return INVALID_HANDLE_VALUE;
		}
	}
	return h;
#else
	int fl = mode == 0 ? O_RDONLY : mode == 1 ? O_RDWR : mode == 2 ? O_RDWR | O_CREAT | O_EXCL : O_RDWR | O_CREAT | O_TRUNC;
	*is_volume = 0;
	return open(path, fl | O_CLOEXEC, 0600);
#endif
}
static void fclose_raw(fh_t h)
{
#ifdef _WIN32
	CloseHandle(h);
#else
	close(h);
#endif
}
static int fsize_raw(fh_t h, uint64_t *size)
{
#ifdef _WIN32
	LARGE_INTEGER s;
	GET_LENGTH_INFORMATION li;
	DWORD n;
	if (GetFileSizeEx(h, &s) && s.QuadPart > 0) { *size = (uint64_t)s.QuadPart; return 0; }
	if (!DeviceIoControl(h, IOCTL_DISK_GET_LENGTH_INFO, NULL, 0, &li, sizeof(li), &n, NULL)) return -1;
	*size = (uint64_t)li.Length.QuadPart;
	return 0;
#else
	struct stat st;
	if (fstat(h, &st)) return -1;
	*size = (uint64_t)st.st_size;
	return 0;
#endif
}
static int io_rd(void *io, uint64_t off, uint8_t *buf, size_t len)
{
#ifdef _WIN32
	LARGE_INTEGER o;
	o.QuadPart = (LONGLONG)off;
	while (len) {
		DWORD k = len > 0x40000000u ? 0x40000000u : (DWORD)len, got = 0;
		if (!SetFilePointerEx((HANDLE)io, o, NULL, FILE_BEGIN) || !ReadFile((HANDLE)io, buf, k, &got, NULL) || got != k) return -1;
		o.QuadPart += k; buf += k; len -= k;
	}
	return 0;
#else
	while (len) {
		ssize_t k = pread((int)(intptr_t)io, buf, len, (off_t)off);
		if (k <= 0) return -1;
		off += (uint64_t)k; buf += k; len -= (size_t)k;
	}
	return 0;
#endif
}
static int io_wr(void *io, uint64_t off, const uint8_t *buf, size_t len)
{
#ifdef _WIN32
	LARGE_INTEGER o;
	o.QuadPart = (LONGLONG)off;
	while (len) {
		DWORD k = len > 0x40000000u ? 0x40000000u : (DWORD)len, put = 0;
		if (!SetFilePointerEx((HANDLE)io, o, NULL, FILE_BEGIN) || !WriteFile((HANDLE)io, buf, k, &put, NULL) || put != k) return -1;
		o.QuadPart += k; buf += k; len -= k;
	}
	return 0;
#else
	while (len) {
		ssize_t k = pwrite((int)(intptr_t)io, buf, len, (off_t)off);
		if (k <= 0) return -1;
		off += (uint64_t)k; buf += k; len -= (size_t)k;
	}
	return 0;
#endif
}
static int io_flush(fh_t h)
{
#ifdef _WIN32
	return FlushFileBuffers(h) ? 0 : -1;
#else
	return fsync(h);
#endif
}
#ifdef _WIN32
#define IOH(h) ((void *)(h))
#else
#define IOH(h) ((void *)(intptr_t)(h))
#endif

/* ---------------- pattern: 512-byte block b (absolute pattern offset / 512) = splitmix64 stream of (seed, b) ---- */
static uint64_t smix(uint64_t *s)
{
	uint64_t z = (*s += 0x9E3779B97F4A7C15ull);
	z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
	z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
	return z ^ (z >> 31);
}
static void pattern(uint64_t seed, uint64_t off, uint8_t *buf, size_t len)   /* off, len multiples of 512 */
{
	size_t i, j;
	for (i = 0; i < len; i += 512) {
		uint64_t s = seed ^ ((off + i) / 512) * 0xD1B54A32D192ED03ull;
		for (j = 0; j < 512; j += 8) {
			uint64_t v = smix(&s);
			int k;
			for (k = 0; k < 8; k++) buf[i + j + k] = (uint8_t)(v >> (8 * k));
		}
	}
}

/* ---------------- arguments ---------------- */
typedef struct { int argc; char **argv; } args_t;
static const char *opt(args_t *a, const char *name)
{
	int i;
	for (i = 0; i + 1 < a->argc; i++)
		if (!strcmp(a->argv[i], name)) return a->argv[i + 1];
	return NULL;
}
static int flag(args_t *a, const char *name)
{
	int i;
	for (i = 0; i < a->argc; i++)
		if (!strcmp(a->argv[i], name)) return 1;
	return 0;
}
static int parse_u64(const char *s, uint64_t *v)
{
	char *e;
	unsigned long long x;
	if (!s || !*s || *s == '-') return -1;
	x = strtoull(s, &e, 0);
	if (*e == 'K' || *e == 'k') { x <<= 10; e++; }
	else if (*e == 'M' || *e == 'm') { x <<= 20; e++; }
	else if (*e == 'G' || *e == 'g') { x <<= 30; e++; }
	if (*e) return -1;
	*v = x;
	return 0;
}
static int num(args_t *a, const char *name, uint64_t def, uint64_t *v)
{
	const char *s = opt(a, name);
	if (!s) { *v = def; return 0; }
	if (parse_u64(s, v)) { fprintf(stderr, "bad %s: %s\n", name, s); return -1; }
	return 0;
}
static const char *secret_arg(args_t *a, const char *name)   /* --name P or --name-env VAR */
{
	char envname[64];
	const char *v = opt(a, name);
	if (v) return v;
	snprintf(envname, sizeof(envname), "%s-env", name);
	if ((v = opt(a, envname))) return getenv(v);
	return NULL;
}

static uint8_t *read_file(const char *path, size_t *len)
{
	int vol;
	uint64_t sz;
	uint8_t *b;
	fh_t h = fopen_raw(path, 0, &vol);
	if (h == FH_BAD) return NULL;
	if (fsize_raw(h, &sz) || sz > (1u << 24) || !(b = (uint8_t *)malloc(sz ? (size_t)sz : 1))) { fclose_raw(h); return NULL; }
	if (io_rd(IOH(h), 0, b, (size_t)sz)) { free(b); fclose_raw(h); return NULL; }
	fclose_raw(h);
	*len = (size_t)sz;
	return b;
}
static int write_file(const char *path, const uint8_t *b, size_t len, int force)
{
	int vol, r;
	fh_t h = fopen_raw(path, force ? 3 : 2, &vol);
	if (h == FH_BAD) { fprintf(stderr, "cannot create %s (exists? use --force)\n", path); return EX_IO; }
	r = io_wr(IOH(h), 0, b, len) || io_flush(h) ? EX_IO : EX_OK;
	fclose_raw(h);
	return r;
}

/* secret for open: password (+pim) and/or private key file */
typedef struct { pc_secret s; pc_privkey *key; } opensecret;
static void free_open_secret(opensecret *o)
{
	if (o->key) { memset(o->key, 0, sizeof(*o->key)); free(o->key); }
	memset(o, 0, sizeof(*o));
}
static int load_open_secret(args_t *a, opensecret *o)
{
	const char *pw = secret_arg(a, "--password"), *kf = opt(a, "--key");
	uint64_t pim;
	memset(o, 0, sizeof(*o));
	if (num(a, "--pim", 0, &pim) || pim > 100000) return EX_USAGE;
	if (!pw && !kf) { fprintf(stderr, "need --password or --key\n"); return EX_USAGE; }
	if (pw) {
		o->s.password = (const uint8_t *)pw;
		o->s.pwlen = strlen(pw);
		pc_argon2_params((int)pim, &o->s.t_cost, &o->s.m_cost_kib);
	}
	if (kf) {
		const char *kpw = secret_arg(a, "--key-password");
		size_t len;
		int kind = 0, r;
		uint8_t *b = read_file(kf, &len);
		if (!b) { fprintf(stderr, "cannot read %s\n", kf); return EX_IO; }
		if (!kpw) { free(b); fprintf(stderr, "need --key-password\n"); return EX_USAGE; }
		o->key = (pc_privkey *)malloc(sizeof(pc_privkey));
		r = o->key ? pc_keyfile_read(b, len, (const uint8_t *)kpw, strlen(kpw), &kind, o->key, sizeof(pc_privkey)) : PC_ERR_NOMEM;
		free(b);
		if (r || kind != PC_KF_RECIPIENT_PRIV) {
			fprintf(stderr, "key file: %s\n", r ? pc_strerror(r) : "not a recipient private key");
			free_open_secret(o);
			return EX_CORE;
		}
	}
	return EX_OK;
}

static int open_container(const char *path, int rw, args_t *a, fh_t *h, pc_meta *meta, uint8_t ms[PC_MS], int *which)
{
	opensecret os;
	uint64_t size;
	int vol, r;
	if ((r = load_open_secret(a, &os))) return r;
	*h = fopen_raw(path, rw, &vol);
	if (*h == FH_BAD || fsize_raw(*h, &size)) {
		fprintf(stderr, "cannot open %s\n", path);
		if (*h != FH_BAD) fclose_raw(*h);
		free_open_secret(&os);
		return EX_IO;
	}
	r = pc_open_container(io_rd, IOH(*h), size, &os.s, os.key, NULL, flag(a, "--backup"), which, meta, ms);
	free_open_secret(&os);
	if (r) { fprintf(stderr, "open: %s\n", pc_strerror(r)); fclose_raw(*h); return EX_CORE; }
	return EX_OK;
}

/* ---------------- commands ---------------- */
static int parse_cascade(const char *cs, const char *l4, uint8_t c[4])
{
	unsigned long v;
	char *e;
	int n = 0;
	memset(c, 0, 4);
	if (!cs) cs = "40";
	while (*cs) {
		v = strtoul(cs, &e, 16);
		if (e == cs || v > 0xff || n >= 3) return -1;
		c[n++] = (uint8_t)v;
		if (*e == ',') e++; else if (*e) return -1;
		cs = e;
	}
	if (!l4 || !strcmp(l4, "none")) c[3] = 0;
	else if (!strcmp(l4, "threefish")) c[3] = PC_L4_THREEFISH;
	else if (!strcmp(l4, "xchacha")) c[3] = PC_L4_XCHACHA;
	else return -1;
	return pc_cascade_check(c) ? -1 : 0;
}

static int progress(void *ctx, uint64_t done, uint64_t total)
{
	(void)ctx;
	if (total && (done == total || (done & ((64u << 20) - 1)) == 0))
		fprintf(stderr, "\rfill %llu/%llu MiB", (unsigned long long)(done >> 20), (unsigned long long)(total >> 20));
	if (done == total) fprintf(stderr, "\n");
	return 0;
}

static int cmd_create(const char *path, args_t *a)
{
	uint64_t size, sector, hsize, pim, hpim;
	uint8_t c[4], oms[PC_MS], hms[PC_MS];
	const char *pw = secret_arg(a, "--password"), *hpw = secret_arg(a, "--hidden-password"), *fill = opt(a, "--fill");
	pc_secret outer, hidden;
	pc_pubkey *rec = NULL;
	int nrec = 0, i, vol, r, f;
	fh_t h;

	if (num(a, "--size", 0, &size) || num(a, "--sector", 512, &sector) || num(a, "--hidden-size", 0, &hsize) ||
	    num(a, "--pim", 0, &pim) || num(a, "--hidden-pim", 0, &hpim) || pim > 100000 || hpim > 100000) return EX_USAGE;
	if (!size || parse_cascade(opt(a, "--cascade"), opt(a, "--l4"), c)) { fprintf(stderr, "need --size; bad --cascade/--l4?\n"); return EX_USAGE; }
	f = !fill || !strcmp(fill, "encrypted") ? PC_FILL_ENCRYPTED : !strcmp(fill, "random") ? PC_FILL_RANDOM : !strcmp(fill, "quick") ? PC_FILL_QUICK : -1;
	if (f < 0 || (hsize && !hpw)) { fprintf(stderr, "bad --fill or hidden volume without --hidden-password\n"); return EX_USAGE; }

	memset(&outer, 0, sizeof(outer));
	memset(&hidden, 0, sizeof(hidden));
	for (i = 0; i + 1 < a->argc; i++) if (!strcmp(a->argv[i], "--recipient")) nrec++;
	if (nrec) {
		rec = (pc_pubkey *)calloc((size_t)nrec, sizeof(pc_pubkey));
		if (!rec) return EX_CORE;
		for (i = 0, nrec = 0; i + 1 < a->argc; i++) {
			size_t len;
			int kind = 0;
			uint8_t *b;
			if (strcmp(a->argv[i], "--recipient")) continue;
			if (!(b = read_file(a->argv[i + 1], &len))) { fprintf(stderr, "cannot read %s\n", a->argv[i + 1]); free(rec); return EX_IO; }
			r = pc_keyfile_read(b, len, NULL, 0, &kind, &rec[nrec], sizeof(pc_pubkey));
			free(b);
			if (r || kind != PC_KF_RECIPIENT_PUB) { fprintf(stderr, "%s: %s\n", a->argv[i + 1], r ? pc_strerror(r) : "not a recipient public key"); free(rec); return EX_CORE; }
			nrec++;
		}
	}
	if (!pw && !nrec) { fprintf(stderr, "need --password and/or --recipient\n"); free(rec); return EX_USAGE; }
	if (pw) { outer.password = (const uint8_t *)pw; outer.pwlen = strlen(pw); }
	pc_argon2_params((int)pim, &outer.t_cost, &outer.m_cost_kib);
	outer.recipients = rec; outer.nrecipients = nrec;
	if (hsize) {
		hidden.password = (const uint8_t *)hpw; hidden.pwlen = strlen(hpw);
		pc_argon2_params((int)hpim, &hidden.t_cost, &hidden.m_cost_kib);
	}

	h = fopen_raw(path, flag(a, "--force") ? 3 : 2, &vol);
	if (h == FH_BAD || vol) { fprintf(stderr, "cannot create %s (exists? use --force; devices are refused)\n", path); free(rec); if (h != FH_BAD) fclose_raw(h); return EX_IO; }
	r = pc_create_container(io_wr, IOH(h), size, (uint32_t)sector, c, &outer, hsize ? &hidden : NULL, hsize, f, progress, NULL, oms, hms);
	if (!r && io_flush(h)) r = PC_ERR_IO;
	fclose_raw(h);
	memset(oms, 0, sizeof(oms)); memset(hms, 0, sizeof(hms));
	free(rec);
	if (r) { fprintf(stderr, "create: %s\n", pc_strerror(r)); return r == PC_ERR_IO ? EX_IO : EX_CORE; }
	printf("created=%s size=%llu cascade=%02x,%02x,%02x,%02x hidden_size=%llu\n", path, (unsigned long long)size,
	       c[0], c[1], c[2], c[3], (unsigned long long)hsize);
	return EX_OK;
}

static int cmd_info(const char *path, args_t *a)
{
	pc_meta m;
	uint8_t ms[PC_MS];
	int which, r;
	fh_t h;
	if ((r = open_container(path, 0, a, &h, &m, ms, &which))) return r;
	fclose_raw(h);
	memset(ms, 0, sizeof(ms));
	printf("which=%s flags=0x%x sector=%u volume_size=%llu data_offset=%llu data_length=%llu cascade=%02x,%02x,%02x,%02x\n",
	       which ? "hidden" : "outer", m.flags, m.sector_size, (unsigned long long)m.volume_size,
	       (unsigned long long)m.data_offset, (unsigned long long)m.data_length, m.cascade[0], m.cascade[1], m.cascade[2], m.cascade[3]);
	return EX_OK;
}

/* range [off, off+len) of the pattern, within the data area */
static int range_args(args_t *a, uint64_t avail, uint64_t *seed, uint64_t *off, uint64_t *len)
{
	if (!opt(a, "--seed") || num(a, "--seed", 0, seed) || num(a, "--offset", 0, off) || num(a, "--length", avail, len)) return EX_USAGE;
	if (*off % ALIGN || *len % ALIGN || !*len || *off > avail || *len > avail - *off) {
		fprintf(stderr, "offset/length must be multiples of %u inside %llu bytes\n", ALIGN, (unsigned long long)avail);
		return EX_USAGE;
	}
	return EX_OK;
}

static int cmd_pattern_data(const char *path, args_t *a, int write)
{
	pc_meta m;
	uint8_t ms[PC_MS], *buf = NULL, *want = NULL;
	uint64_t seed, off, len, done;
	pc_data_ctx *ctx = NULL;
	int which, r;
	fh_t h;
	if ((r = open_container(path, write, a, &h, &m, ms, &which))) return r;
	if ((r = range_args(a, m.data_length, &seed, &off, &len))) goto out;
	if ((r = pc_data_ctx_new(&ctx, m.cascade, ms)) != PC_OK) { fprintf(stderr, "keys: %s\n", pc_strerror(r)); r = EX_CORE; goto out; }
	buf = (uint8_t *)abuf(CHUNK);
	want = (uint8_t *)abuf(CHUNK);
	if (!buf || !want) { r = EX_CORE; goto out; }
	for (done = 0; done < len; done += CHUNK) {
		size_t n = len - done < CHUNK ? (size_t)(len - done) : CHUNK;
		uint64_t host = m.data_offset + off + done;
		pattern(seed, off + done, want, n);
		if (write) {
			memcpy(buf, want, n);
			if (pc_data_encrypt(ctx, host / PC_DATA_UNIT, buf, n) || io_wr(IOH(h), host, buf, n)) { r = EX_IO; goto out; }
		} else {
			size_t i;
			if (io_rd(IOH(h), host, buf, n) || pc_data_decrypt(ctx, host / PC_DATA_UNIT, buf, n)) { r = EX_IO; goto out; }
			if (memcmp(buf, want, n)) {
				for (i = 0; buf[i] == want[i]; i++) ;
				fprintf(stderr, "MISMATCH at data offset %llu\n", (unsigned long long)(off + done + i));
				printf("result=mismatch offset=%llu\n", (unsigned long long)(off + done + i));
				r = EX_MISMATCH;
				goto out;
			}
		}
	}
	if (write && io_flush(h)) { r = EX_IO; goto out; }
	printf("result=%s which=%s offset=%llu length=%llu\n", write ? "written" : "match", which ? "hidden" : "outer",
	       (unsigned long long)off, (unsigned long long)len);
	r = EX_OK;
out:
	memset(ms, 0, sizeof(ms));
	if (ctx) pc_data_ctx_free(ctx);
	afree(buf, CHUNK); afree(want, CHUNK);
	fclose_raw(h);
	return r;
}

static int cmd_pattern_file(const char *path, args_t *a)
{
	uint64_t seed, off, len;
	uint8_t *b;
	int r;
	if ((r = range_args(a, ~(uint64_t)0 & ~(uint64_t)(ALIGN - 1), &seed, &off, &len))) return r;
	if (!opt(a, "--length") || len > (256u << 20)) { fprintf(stderr, "--length required, at most 256M\n"); return EX_USAGE; }
	if (!(b = (uint8_t *)malloc((size_t)len))) return EX_CORE;
	pattern(seed, off, b, (size_t)len);
	r = write_file(path, b, (size_t)len, flag(a, "--force"));
	free(b);
	return r;
}

static int cmd_dev(const char *path, args_t *a, int write)
{
	uint64_t seed, off, len, size, done;
	uint8_t *buf, *want;
	int vol, r = EX_OK;
	fh_t h = fopen_raw(path, write, &vol);
	if (h == FH_BAD || fsize_raw(h, &size)) { fprintf(stderr, "cannot open %s\n", path); if (h != FH_BAD) fclose_raw(h); return EX_IO; }
	if (!opt(a, "--length") || (r = range_args(a, size & ~(uint64_t)(ALIGN - 1), &seed, &off, &len))) { fclose_raw(h); return r ? r : EX_USAGE; }
	buf = (uint8_t *)abuf(CHUNK);
	want = (uint8_t *)abuf(CHUNK);
	if (!buf || !want) { r = EX_CORE; goto out; }
	for (done = 0; done < len; done += CHUNK) {
		size_t n = len - done < CHUNK ? (size_t)(len - done) : CHUNK, i;
		pattern(seed, off + done, want, n);
		if (write) {
			if (io_wr(IOH(h), off + done, want, n)) { r = EX_IO; goto out; }
		} else {
			if (io_rd(IOH(h), off + done, buf, n)) { r = EX_IO; goto out; }
			if (memcmp(buf, want, n)) {
				for (i = 0; buf[i] == want[i]; i++) ;
				printf("result=mismatch offset=%llu\n", (unsigned long long)(off + done + i));
				r = EX_MISMATCH;
				goto out;
			}
		}
	}
	if (write && io_flush(h)) { r = EX_IO; goto out; }
	printf("result=%s offset=%llu length=%llu\n", write ? "written" : "match", (unsigned long long)off, (unsigned long long)len);
out:
	afree(buf, CHUNK); afree(want, CHUNK);
	fclose_raw(h);
	if (r == EX_IO) fprintf(stderr, "I/O error on %s\n", path);
	return r;
}

static int cmd_keygen(args_t *a)
{
	const char *priv = opt(a, "--out-private"), *pub = opt(a, "--out-public"), *pw = secret_arg(a, "--key-password");
	uint64_t pim;
	uint32_t t, m;
	pc_privkey *k;
	uint8_t *b;
	int n, r = EX_OK, force = flag(a, "--force");
	if (!priv || !pub || !pw || !*pw || num(a, "--key-pim", 0, &pim) || pim > 100000) { fprintf(stderr, "need --out-private --out-public --key-password\n"); return EX_USAGE; }
	pc_argon2_params((int)pim, &t, &m);
	k = (pc_privkey *)malloc(sizeof(*k));
	b = (uint8_t *)malloc((size_t)pc_keyfile_size(PC_KF_RECIPIENT_PRIV));
	if (!k || !b || pc_keygen(k)) { r = EX_CORE; goto out; }
	if ((n = pc_keyfile_write(b, (size_t)pc_keyfile_size(PC_KF_RECIPIENT_PRIV), PC_KF_RECIPIENT_PRIV, k, sizeof(*k),
	                          (const uint8_t *)pw, strlen(pw), t, m)) < 0) { fprintf(stderr, "%s\n", pc_strerror(n)); r = EX_CORE; goto out; }
	if ((r = write_file(priv, b, (size_t)n, force))) goto out;
	if ((n = pc_keyfile_write(b, (size_t)pc_keyfile_size(PC_KF_RECIPIENT_PRIV), PC_KF_RECIPIENT_PUB, &k->pk, sizeof(k->pk), NULL, 0, 0, 0)) < 0) { r = EX_CORE; goto out; }
	if ((r = write_file(pub, b, (size_t)n, force))) goto out;
	printf("private=%s public=%s\n", priv, pub);
out:
	if (k) { memset(k, 0, sizeof(*k)); free(k); }
	free(b);
	return r;
}

static int cmd_tamper(const char *path, args_t *a)
{
	uint64_t off, size;
	uint8_t b;
	int vol, r;
	fh_t h;
	if (!opt(a, "--offset") || num(a, "--offset", 0, &off)) return EX_USAGE;
	h = fopen_raw(path, 1, &vol);
	if (h == FH_BAD || vol || fsize_raw(h, &size) || off >= size) { fprintf(stderr, "cannot open %s or offset past end\n", path); if (h != FH_BAD) fclose_raw(h); return EX_IO; }
	r = io_rd(IOH(h), off, &b, 1);
	b ^= 0x01;
	r = r || io_wr(IOH(h), off, &b, 1) || io_flush(h);
	fclose_raw(h);
	if (r) return EX_IO;
	printf("tampered=%s offset=%llu\n", path, (unsigned long long)off);
	return EX_OK;
}

static int usage(void)
{
	fprintf(stderr, "pqvtool " PQVTOOL_VERSION " (TEST tool: secrets on the command line)\n"
	        "  create <file> --size N --password P [--pim N] [--cascade 40,41,42] [--l4 none|threefish|xchacha]\n"
	        "         [--fill encrypted|random|quick] [--sector 512|4096] [--recipient pub.pqk]... [--hidden-size N\n"
	        "         --hidden-password P [--hidden-pim N]] [--force]\n"
	        "  info <file> (--password P [--pim N] | --key priv.pqk --key-password P) [--backup]\n"
	        "  write-pattern|verify-pattern <file> <secret> --seed S [--offset N] [--length N]\n"
	        "  pattern-file <out> --seed S --length N [--offset N] [--force]\n"
	        "  dev-write|dev-verify <path> --seed S [--offset N] --length N\n"
	        "  keygen --out-private F --out-public F --key-password P [--key-pim N] [--force]\n"
	        "  tamper <file> --offset N\n"
	        "exit: 0 ok, 1 usage, 2 core/open error, 3 mismatch, 4 I/O\n");
	return EX_USAGE;
}

int main(int argc, char **argv)
{
	args_t a;
	const char *cmd;
	if (argc < 2) return usage();
	pc_set_rng(rng, NULL);
	cmd = argv[1];
	if (!strcmp(cmd, "--version")) { printf("pqvtool %s\n", PQVTOOL_VERSION); return EX_OK; }
	if (!strcmp(cmd, "keygen")) { a.argc = argc - 2; a.argv = argv + 2; return cmd_keygen(&a); }
	if (argc < 3 || argv[2][0] == '-') return usage();
	a.argc = argc - 3; a.argv = argv + 3;
	if (!strcmp(cmd, "create")) return cmd_create(argv[2], &a);
	if (!strcmp(cmd, "info")) return cmd_info(argv[2], &a);
	if (!strcmp(cmd, "write-pattern")) return cmd_pattern_data(argv[2], &a, 1);
	if (!strcmp(cmd, "verify-pattern")) return cmd_pattern_data(argv[2], &a, 0);
	if (!strcmp(cmd, "pattern-file")) return cmd_pattern_file(argv[2], &a);
	if (!strcmp(cmd, "dev-write")) return cmd_dev(argv[2], &a, 1);
	if (!strcmp(cmd, "dev-verify")) return cmd_dev(argv[2], &a, 0);
	if (!strcmp(cmd, "tamper")) return cmd_tamper(argv[2], &a);
	return usage();
}
