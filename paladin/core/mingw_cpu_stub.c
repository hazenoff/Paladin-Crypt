/* MinGW cross-build only (CI sanity build). VeraCrypt's cpu.c supports MSVC and GCC-on-Unix, not MinGW.
 * All features reported absent: Argon2 then uses its SSE2 path (x64 baseline) -- identical output. */
volatile int g_x86DetectionDone = 1, g_hasSSE2 = 1, g_hasISSE, g_hasMMX, g_hasAVX, g_hasAVX2, g_hasBMI2,
	g_hasSSE42, g_hasSSE41, g_hasSSSE3, g_hasAESNI, g_hasCLMUL, g_isP4, g_hasRDRAND, g_hasRDSEED,
	g_hasSHA256, g_isIntel, g_isAMD;
void DetectX86Features(void) {}
