/*
 Paladin Crypt -- PQV1 volumes in the VeraCrypt mount path (SPEC-FORMAT-v1 section 7b).

 The app opens the PQV1 header in user mode (Argon2id and the PQ KEMs never run in the kernel) and hands the
 driver the data keys of the volume in MOUNT_STRUCT. Driver and apps then build a VeraCrypt CRYPTO_INFO from
 them: the XTS layers map to the VeraCrypt EA with the same cipher order (pc_cascade_check allows only those),
 and the optional L4 layer is applied by EncryptDataUnits/DecryptDataUnits (Common/Crypto.c).
*/
#ifndef PALADIN_VOL_H
#define PALADIN_VOL_H

#include "Tcdefs.h"
#include "Crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PC_MOUNT_KEYS_MAX	(3 * 64 + 144)	/* XTS layers K1||K2 (64 each) + Threefish L4 key */

typedef struct
{
	unsigned __int8 Cascade[4];		/* L1..L4 layer ids as in the header (spec 4a/4b) */
	unsigned __int8 Keys[PC_MOUNT_KEYS_MAX];	/* pc_data_keys(MS, Cascade): non-zero layers in L1..L4 order */
	uint64 DataOffset;				/* absolute offset of the data area in the host (= first data unit * 512) */
	uint64 DataLength;
	uint32 SectorSize;
	BOOL Hidden;					/* the header opened was the hidden one (at 64 KiB / backup at size - 64 KiB) */
} PC_MOUNT_KEYS;

/* Returns ERR_SUCCESS or a VeraCrypt error code. On success *pci is a new CRYPTO_INFO (crypto_close it). */
int PcBuildCryptoInfo (const PC_MOUNT_KEYS *k, PCRYPTO_INFO *pci);

/* L4 hook for EncryptDataUnitsCurrentThread / DecryptDataUnitsCurrentThread (no-op when ci->PcL4Id == 0) */
void PcApplyL4 (PCRYPTO_INFO ci, unsigned __int8 *buf, uint64 unitNo, TC_LARGEST_COMPILER_UINT nbrUnits, BOOL encrypt);

#ifdef __cplusplus
}
#endif

#endif
