/* Paladin Crypt core -- platform shims (user mode, Windows kernel, Linux test builds).
 * The core never calls malloc/free/memset directly: kernel builds map these to pool APIs. */
#ifndef PC_PLATFORM_H
#define PC_PLATFORM_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(TC_WINDOWS_DRIVER) || defined(PC_KERNEL)
#  include <ntddk.h>
#  define PC_ALLOC(n)   ExAllocatePool2(POOL_FLAG_NON_PAGED, (n), 'CraP')
#  define PC_FREE(p)    ExFreePoolWithTag((p), 'CraP')
#  define PC_WIPE(p, n) RtlSecureZeroMemory((p), (n))
#else
#  include <stdlib.h>
#  define PC_ALLOC(n)   malloc(n)
#  define PC_FREE(p)    free(p)
static inline void pc_wipe_(void *p, size_t n) { volatile uint8_t *v = (volatile uint8_t *)p; while (n--) *v++ = 0; }
#  define PC_WIPE(p, n) pc_wipe_((p), (n))
#endif

/* constant-time compare: 0 when equal */
static inline int pc_ct_neq(const uint8_t *a, const uint8_t *b, size_t n)
{
	uint8_t d = 0;
	size_t i;
	for (i = 0; i < n; i++) d |= (uint8_t)(a[i] ^ b[i]);
	return d != 0;
}

#endif
