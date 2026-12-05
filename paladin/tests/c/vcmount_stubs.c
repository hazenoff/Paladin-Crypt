/* Paladin Crypt -- link stubs for test_vcmount (test only). The test calls the *CurrentThread variants
 * directly, so the thread pool is never used; the MinGW-only stubs stand in for VeraCrypt ciphers and asm
 * that Common/Crypto.c references but this test never reaches (the Windows build links the real Crypto.lib). */
#include <stdio.h>
#include <stdlib.h>
#include "Tcdefs.h"
#include "Crypto.h"
#include "EncryptionThreadPool.h"

void EncryptionThreadPoolDoWork (EncryptionThreadPoolWorkType type, uint8 *data, const UINT64_STRUCT *startUnitNo, uint32 unitCount, PCRYPTO_INFO cryptoInfo)
{
	(void) type; (void) data; (void) startUnitNo; (void) unitCount; (void) cryptoInfo;
	fprintf (stderr, "EncryptionThreadPoolDoWork: not available in test_vcmount\n");
	abort ();
}
