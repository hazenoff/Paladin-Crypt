/*
 Paladin Crypt -- PQV1 volumes in the VeraCrypt mount path (see PaladinVol.h, SPEC-FORMAT-v1 section 7b).
 Compiled into the driver and the user-mode apps (with Common/Crypto.c).
*/
#include "PaladinVol.h"
#include "Crypto.h"
#include "../../paladin/core/pc_core.h"

#ifndef TC_WINDOWS_BOOT

static int PcVcCipher (unsigned __int8 id)
{
	switch (id)
	{
	case 0x40: return AES;
	case 0x41: return TWOFISH;
	case 0x42: return SERPENT;
	default: return 0;
	}
}

int PcBuildCryptoInfo (const PC_MOUNT_KEYS *k, PCRYPTO_INFO *pci)
{
	int arr[3], n = 0, i, j, ea, c, status = ERR_SUCCESS;
	CRYPTOPP_ALIGN_DATA(16) unsigned __int8 primary[96];
	CRYPTOPP_ALIGN_DATA(16) unsigned __int8 secondary[96];
	PCRYPTO_INFO ci;

	if (!k || !pci)
		return ERR_PARAMETER_INCORRECT;
	*pci = NULL;

	/* L1..Ln XTS layers (outer -> inner), the rest of L1..L3 zero */
	while (n < 3 && k->Cascade[n])
		n++;
	for (i = n; i < 3; i++)
		if (k->Cascade[i])
			return ERR_PARAMETER_INCORRECT;
	if (n == 0 || (k->Cascade[3] && k->Cascade[3] != PC_L4_THREEFISH && k->Cascade[3] != PC_L4_XCHACHA))
		return ERR_PARAMETER_INCORRECT;

	/* a VeraCrypt EA lists its ciphers innermost first (encrypted first-to-last, named last-to-first) */
	for (i = 0; i < n; i++)
	{
		arr[i] = PcVcCipher (k->Cascade[n - 1 - i]);
		if (!arr[i])
			return ERR_PARAMETER_INCORRECT;
	}

	for (ea = EAGetFirst (); ea != 0; ea = EAGetNext (ea))
	{
		if (!EAIsModeSupported (ea, XTS))
			continue;
		j = 0;
		for (c = EAGetFirstCipher (ea); c != 0; c = EAGetNextCipher (ea, c))
		{
			if (j >= n || arr[j] != c)
				break;
			j++;
		}
		if (c == 0 && j == n)
			break;
	}
	if (ea == 0)
		return ERR_PARAMETER_INCORRECT;

	/* VeraCrypt key layout: primary keys of the EA ciphers in array order, then the secondary (tweak) keys.
	   Paladin layer Li (i = 0 outermost) holds K1 || K2 at Keys + 64 * i; array position p is layer n - 1 - p. */
	for (i = 0; i < n; i++)
	{
		memcpy (primary + 32 * i, k->Keys + 64 * (n - 1 - i), 32);
		memcpy (secondary + 32 * i, k->Keys + 64 * (n - 1 - i) + 32, 32);
	}

	ci = crypto_open ();
	if (!ci)
	{
		status = ERR_OUTOFMEMORY;
		goto ret;
	}

	ci->ea = ea;
	ci->mode = XTS;
	if (EAInit (ea, primary, ci->ks) == ERR_CIPHER_INIT_FAILURE)
	{
		status = ERR_CIPHER_INIT_FAILURE;
		goto ret;
	}
#ifndef TC_WINDOWS_DRIVER
	memcpy (ci->master_keydata, primary, 32 * n);
	memcpy (ci->master_keydata + 32 * n, secondary, 32 * n);
	memcpy (ci->k2, secondary, 32 * n);
#endif
	if (!EAInitMode (ci, secondary))
	{
		status = ERR_MODE_INIT_FAILED;
		goto ret;
	}

	if (k->Cascade[3])
	{
		ci->PcL4Id = k->Cascade[3];
		memcpy (ci->PcL4Key, k->Keys + 64 * n, k->Cascade[3] == PC_L4_THREEFISH ? PC_L4_THREEFISH_KEY : PC_L4_XCHACHA_KEY);
	}

	ci->hiddenVolume = k->Hidden;
	ci->hiddenVolumeSize = k->Hidden ? k->DataLength : 0;
	ci->EncryptedAreaStart.Value = k->DataOffset;
	ci->EncryptedAreaLength.Value = k->DataLength;
	ci->VolumeSize.Value = k->DataLength;
	ci->SectorSize = k->SectorSize;
	ci->HeaderFlags = 0;
	ci->LegacyVolume = FALSE;
	ci->FirstDataUnitNo.Value = 0;
	ci->bVulnerableMasterKey = (memcmp (primary, secondary, 32 * n) == 0);

	*pci = ci;
	ci = NULL;

ret:
	if (ci)
		crypto_close (ci);
	burn (primary, sizeof (primary));
	burn (secondary, sizeof (secondary));
	return status;
}

void PcApplyL4 (PCRYPTO_INFO ci, unsigned __int8 *buf, uint64 unitNo, TC_LARGEST_COMPILER_UINT nbrUnits, BOOL encrypt)
{
	size_t keylen;
	int r;

	if (!ci->PcL4Id)
		return;
	keylen = ci->PcL4Id == PC_L4_THREEFISH ? PC_L4_THREEFISH_KEY : PC_L4_XCHACHA_KEY;
	r = encrypt
		? pc_l4_encrypt (ci->PcL4Id, ci->PcL4Key, keylen, unitNo, buf, (size_t) nbrUnits * ENCRYPTION_DATA_UNIT_SIZE)
		: pc_l4_decrypt (ci->PcL4Id, ci->PcL4Key, keylen, unitNo, buf, (size_t) nbrUnits * ENCRYPTION_DATA_UNIT_SIZE);
	if (r != PC_OK)
		TC_THROW_FATAL_EXCEPTION;	/* never continue with data that is only partly transformed */
}

#endif /* !TC_WINDOWS_BOOT */
