/* Paladin Crypt -- container creation and opening (spec section 3 layout, 4a/4b data cascade).
 *
 * Layout (as VeraCrypt): [0, 64K) header | [64K, 128K) hidden header or random | outer data area
 * [128K, size-128K) with the hidden data area at its end | [size-128K, size-64K) backup header |
 * [size-64K, size) backup hidden header or random. Data unit u = absolute byte offset / 512.
 *
 * I/O goes through caller callbacks so the same code serves files, devices (Windows app) and tests (memory).
 */
#include <string.h>
#include "pc_core.h"
#include "pc_platform.h"

#define CHUNK (1u << 20)

static int seal_secret(uint8_t *region, const pc_meta *m, const pc_secret *s, const uint8_t *ms_in, uint8_t ms_out[PC_MS])
{
	return pc_seal_region_ex(region, m, s->password, s->pwlen, s->keyfile_hash, s->t_cost, s->m_cost_kib,
	                         s->recipients, s->nrecipients, s->signer, ms_in, ms_out);
}

int pc_container_layout(uint64_t size, uint32_t sector, uint64_t hidden_size, pc_meta *outer, pc_meta *hidden)
{
	if (!outer || (sector != 512 && sector != 4096) || size % sector || size < 4 * (uint64_t)PC_REGION + 64 * (uint64_t)sector)
		return PC_ERR_ARG;
	memset(outer, 0, sizeof(*outer));
	outer->sector_size = sector;
	outer->volume_size = size;
	outer->data_offset = 2 * (uint64_t)PC_REGION;
	outer->data_length = size - 4 * (uint64_t)PC_REGION;
	if (hidden_size) {
		if (!hidden || hidden_size % sector || hidden_size >= outer->data_length / 2) return PC_ERR_ARG;
		memset(hidden, 0, sizeof(*hidden));
		hidden->flags = PC_F_HIDDEN;
		hidden->sector_size = sector;
		hidden->volume_size = hidden_size;
		hidden->data_offset = size - 2 * (uint64_t)PC_REGION - hidden_size;
		hidden->data_length = hidden_size;
	}
	return PC_OK;
}

/* write [off, off+len) with fill: zeros encrypted by ctx (PC_FILL_ENCRYPTED) or RNG output (PC_FILL_RANDOM) */
static int fill_range(pc_io_write w, void *io, uint8_t *buf, uint64_t off, uint64_t len, pc_data_ctx *ctx, int mode,
                      pc_progress_fn prog, void *pctx, uint64_t *done, uint64_t total)
{
	int r;
	while (len) {
		size_t n = len < CHUNK ? (size_t)len : CHUNK;
		if (mode == PC_FILL_ENCRYPTED) {
			memset(buf, 0, n);
			if ((r = pc_data_encrypt(ctx, off / PC_DATA_UNIT, buf, n))) return r;
		} else if (pc_random(buf, n)) return PC_ERR_ARG;
		if (w(io, off, buf, n)) return PC_ERR_IO;
		off += n; len -= n; *done += n;
		if (prog && prog(pctx, *done, total)) return PC_ERR_CANCELLED;
	}
	return PC_OK;
}

int pc_create_container(pc_io_write w, void *io, uint64_t size, uint32_t sector, const uint8_t cascade[4],
                        const pc_secret *outer, const pc_secret *hidden, uint64_t hidden_size, int fill,
                        pc_progress_fn prog, void *pctx, uint8_t outer_ms[PC_MS], uint8_t hidden_ms[PC_MS])
{
	pc_meta om, hm;
	uint8_t *region = NULL, *buf = NULL, oms[PC_MS], hms[PC_MS];
	pc_data_ctx *oc = NULL, *hc = NULL;
	uint64_t done = 0, total, hid_end;
	int r;

	if (!w || !cascade || !outer || (hidden && !hidden_size) || (!hidden && hidden_size)) return PC_ERR_ARG;
	if (fill != PC_FILL_ENCRYPTED && fill != PC_FILL_RANDOM && fill != PC_FILL_QUICK) return PC_ERR_ARG;
	if (hidden && !hidden->pwlen && !hidden->keyfile_hash) return PC_ERR_HIDDEN_NEEDS_PW;
	if ((r = pc_container_layout(size, sector, hidden_size, &om, &hm))) return r;
	memcpy(om.cascade, cascade, 4);
	memcpy(hm.cascade, cascade, 4);
	if (cascade[3]) { om.flags |= PC_F_L4; hm.flags |= PC_F_L4; }
	region = (uint8_t *)PC_ALLOC(PC_REGION);
	buf = (uint8_t *)PC_ALLOC(CHUNK);
	if (!region || !buf) { r = PC_ERR_NOMEM; goto out; }

	/* headers first: a failure here leaves nothing that looks like a volume */
	if ((r = seal_secret(region, &om, outer, NULL, oms))) goto out;
	if (w(io, 0, region, PC_REGION)) { r = PC_ERR_IO; goto out; }
	if ((r = seal_secret(region, &om, outer, oms, oms))) goto out;                        /* backup: own salt */
	if (w(io, size - 2 * (uint64_t)PC_REGION, region, PC_REGION)) { r = PC_ERR_IO; goto out; }
	if (hidden) {
		if ((r = seal_secret(region, &hm, hidden, NULL, hms))) goto out;
		if (w(io, PC_REGION, region, PC_REGION)) { r = PC_ERR_IO; goto out; }
		if ((r = seal_secret(region, &hm, hidden, hms, hms))) goto out;
		if (w(io, size - PC_REGION, region, PC_REGION)) { r = PC_ERR_IO; goto out; }
	} else {
		if (pc_random(region, PC_REGION) || w(io, PC_REGION, region, PC_REGION)) { r = PC_ERR_IO; goto out; }
		if (pc_random(region, PC_REGION) || w(io, size - PC_REGION, region, PC_REGION)) { r = PC_ERR_IO; goto out; }
	}

	/* data areas: outer, with the hidden area (if any) encrypted under the hidden keys */
	if ((r = pc_data_ctx_new(&oc, cascade, oms))) goto out;
	if (hidden && (r = pc_data_ctx_new(&hc, cascade, hms))) goto out;
	total = om.data_length;
	if (fill == PC_FILL_QUICK) total = hidden ? hm.data_length : 0;   /* quick: only the hidden area is written */
	hid_end = hidden ? hm.data_offset + hm.data_length : 0;
	if (fill != PC_FILL_QUICK) {
		uint64_t outer_len = (hidden ? hm.data_offset : om.data_offset + om.data_length) - om.data_offset;
		if ((r = fill_range(w, io, buf, om.data_offset, outer_len, oc, fill, prog, pctx, &done, total))) goto out;
	}
	if (hidden && (r = fill_range(w, io, buf, hm.data_offset, hid_end - hm.data_offset, hc,
	                              fill == PC_FILL_RANDOM ? PC_FILL_RANDOM : PC_FILL_ENCRYPTED, prog, pctx, &done, total))) goto out;
	if (outer_ms) memcpy(outer_ms, oms, PC_MS);
	if (hidden && hidden_ms) memcpy(hidden_ms, hms, PC_MS);
	r = PC_OK;
out:
	if (oc) pc_data_ctx_free(oc);
	if (hc) pc_data_ctx_free(hc);
	if (region) { PC_WIPE(region, PC_REGION); PC_FREE(region); }
	if (buf) { PC_WIPE(buf, CHUNK); PC_FREE(buf); }
	PC_WIPE(oms, sizeof(oms)); PC_WIPE(hms, sizeof(hms));
	return r;
}

int pc_open_container(pc_io_read rd, void *io, uint64_t size, const pc_secret *s, const pc_privkey *key,
                      const pc_sigpub *signer, int use_backup, int *which, pc_meta *meta, uint8_t ms_out[PC_MS])
{
	uint8_t *region;
	uint64_t spot[2];
	int i, r, best = PC_ERR_AUTH;
	if (!rd || !s || !which || !meta || !ms_out || size < 4 * (uint64_t)PC_REGION) return PC_ERR_ARG;
	spot[0] = use_backup ? size - 2 * (uint64_t)PC_REGION : 0;
	spot[1] = use_backup ? size - PC_REGION : PC_REGION;
	region = (uint8_t *)PC_ALLOC(PC_REGION);
	if (!region) return PC_ERR_NOMEM;
	for (i = 0; i < 2; i++) {
		if (rd(io, spot[i], region, PC_REGION)) { best = PC_ERR_IO; break; }
		r = pc_open_region_ex(region, s->password, s->pwlen, s->keyfile_hash, s->t_cost, s->m_cost_kib, key, signer, meta, ms_out);
		if (r == PC_OK) {
			if ((i == 1) != !!(meta->flags & PC_F_HIDDEN)) { r = PC_ERR_FORMAT; PC_WIPE(ms_out, PC_MS); }
			else if (meta->volume_size == 0 || meta->data_offset + meta->data_length > size) { r = PC_ERR_FORMAT; PC_WIPE(ms_out, PC_MS); }
			else { *which = i; best = PC_OK; break; }
		}
		if (r != PC_ERR_AUTH && best == PC_ERR_AUTH) best = r;   /* a specific error beats a MAC mismatch */
	}
	PC_WIPE(region, PC_REGION);
	PC_FREE(region);
	return best;
}
