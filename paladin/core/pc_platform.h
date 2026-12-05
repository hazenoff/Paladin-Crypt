/* Paladin Crypt core -- platform shims (user mode, Windows kernel, Linux test builds).
 * The core never calls malloc/free/memset directly: kernel builds map these to pool APIs. */
#ifndef PC_PLATFORM_H
#define PC_PLATFORM_H

#include <stddef.h>
#include <string.h>

#if defined(TC_WINDOWS_DRIVER) || defined(PC_KERNEL)
#  if !defined(_NTDDK_) && !defined(_NTIFS_)
#    include <ntddk.h>        /* VeraCrypt sources already have ntifs.h (Tcdefs.h); standalone core files need ntddk.h */
#  endif
/* the kernel CRT has no <stdint.h> (the user-mode one breaks a /WX driver build): fixed-width types from MSVC */
#  ifndef PC_HAVE_STDINT
#    define PC_HAVE_STDINT
typedef unsigned __int8 uint8_t;   typedef signed __int8 int8_t;
typedef unsigned __int16 uint16_t; typedef signed __int16 int16_t;
typedef unsigned __int32 uint32_t; typedef signed __int32 int32_t;
typedef unsigned __int64 uint64_t; typedef signed __int64 int64_t;
#    ifndef UINT64_MAX
#      define UINT64_MAX 0xffffffffffffffffui64
#    endif
#  endif
#  define PC_ALLOC(n)   ExAllocatePool2(POOL_FLAG_NON_PAGED, (n), 'CraP')
#  define PC_FREE(p)    ExFreePoolWithTag((p), 'CraP')
#  define PC_WIPE(p, n) RtlSecureZeroMemory((p), (n))
#else
#  include <stdint.h>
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
