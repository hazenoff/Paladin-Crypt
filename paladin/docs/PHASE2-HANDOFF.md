# Paladin Crypt -- phase 1 status and phase 2 handoff (2026-12-04, updated for 0.2.0 Bastion)

## Phase 1 delivered (container, Linux-verified)
| Item | Where | Evidence |
|---|---|---|
| Format spec draft 0.3 | docs/SPEC-FORMAT-v1.md | matches reference + C core |
| Reference implementation | ref/pcref.py | tests/test_ref.py: 30 tests OK |
| Golden vectors V1-V5 | vectors/ | check-vectors: 5/5 PASS (V1/V2 byte-exact re-seal) |
| C core (modes P, P+K, K) | core/pc_*.c | tests/test_core.py: 25 tests OK (+V2 slow OK) |
| Memory safety | tests/c/test_vectors.c | 9/9 PASS under ASan + UBSan |
| Rebrand planner | tools/rebrand.py, docs/REBRAND-REPORT.md | report only; nothing rewritten yet |

Not done in phase 1 (and why)
- Rebrand applied: needs the Windows compiler to prove each category (regex classification; see report).
- Threefish-1024 / XChaCha20 data layers: ids reserved, keys derived; ciphers not implemented. L4 off.
- Keyfile pool: callers pass a 64-byte keyfile hash; VeraCrypt's pool algorithm not yet wired.

## Architecture decision (measured): KEM and Argon2id run in user mode, never in the driver
`gcc -fstack-usage`: HQC-5 vect_mul 129,792 bytes of stack, hqc_pke_encrypt 43,600, ML-KEM indcpa_enc 19,200.
The Windows x64 kernel stack is far smaller (UNVERIFIED-OWED: exact KERNEL_STACK_SIZE from WDK headers),
so the driver must not decapsulate. VeraCrypt today sends the password to the driver, which derives keys
in kernel (Ntvol.c -> ReadVolumeHeader). Paladin Crypt changes this for PQV1 volumes:

1. Mount app (user mode, 1 MB+ thread stack) reads the 64 KiB region(s), calls pc_open_region.
2. It derives data keys with pc_data_keys and sends {meta, data keys} to the driver in a new IOCTL
   (TC_IOCTL_MOUNT_VOLUME_PQV), then wipes them. The driver only sets up the XTS cascade.
3. Legacy VeraCrypt volumes keep the old path (password to driver) unchanged.
4. Hidden-volume protection: the mount app opens the hidden region with the protection password in user
   mode and sends the hidden data range to the driver (VeraCrypt sends the hidden password today).
Risk to review: key material crosses the user/kernel boundary once per mount (VeraCrypt already holds
the password in user mode). Lock the buffer (VirtualLock) and wipe on every path.

## 0.2.0 Bastion progress (container + CI definition)
| Step | Status |
|---|---|
| 2.0 stock Windows build | PASS (CI run 47408590167, commit fbe9863 = r0001): VeraCrypt.sln Release|x64 0 errors; driver compiles + links (unsigned veracrypt.sys). The solution does not build the driver (repo ships IDRIX-signed .sys); the CI builds it separately with SolutionDir. Runner WDK cannot run InfVerif (x86\InfVerif.dll missing): INF not verified, owed on a real build host |
| 2.3 core on Windows | PASS: MSVC x64 build of paladin/core, pc_test_vectors 14/14 incl. V1 byte-exact seal (same run) |
| 2.4 signed headers in C | DONE: ML-DSA-87 (mldsa-native v2.1.0) + SLH-DSA-SHAKE-256s (slhdsa-c); 5 new interop tests + 5 native checks |
| 2.4 Threefish/XChaCha20 layers | open |
Lesson (recorded): a hand-written ML-DSA prototype (guessed siglen argument) segfaulted in the first signed
test. Fixed by including each library's own header plus compile-time size asserts; never hand-declare
third-party prototypes again.

## 2.1 rebrand -- DONE (0.2.2, 2026-12-04), each category green on Windows CI before the next
| Cat | What | Commit | CI run |
|---|---|---|---|
| 2.1a | kernel object names (\\Device\\PaladinCrypt..., mount-manager ID) | 07532d5 | 47413622831 |
| 2.1b | service/driver/INF/cat names, filter registration; IDRIX-signed .sys removed | eba9e2d | 47414676723 |
| 2.1c | registry keys, uninstall entry, MSI marker, file class, AppUserModelID | bbac214 | 47415651229 |
| 2.1d | mutexes, window classes, messages; legacy service cleanup | 90c6e6f | 47416445781 |
| 2.1e | binary names (exe/dll/msi/lnk, TargetNames, SDK lib) | 2737dce | 47417354497 |
| CI | + Release|Win32 build (Setup/SetupDLL/COMReg/Portable are Win32-only) | c0a9ab6 | 47417913521 |
| 2.1g | COM CLSID/IID/LIBID/AppID + ProgIDs; MSI UpgradeCodes + 729 component GUIDs (GUID-MAP.txt) | f3c7f04 | 47419070062 |
| 2.1f | config/install/start-menu/traveler folders, Run value, cleanup; fixed 2.1e couplings; TC_EXE_BASENAME | 727f09c | 47420767018 |
Guard: paladin/tools/check_rebrand.py (CI step; each block verified to FAIL on the pre-change tree).
Coexistence hazards removed (each would have damaged an installed VeraCrypt): COM rgs ForceRemove of shared
ProgIDs/CLSIDs; shared MSI UpgradeCode/component GUIDs; HKCU Run value overwrite; uninstall MuiCache cleanup
matching 'VeraCrypt'; shared %APPDATA% config; legacy 'VeraCryptService' removal; driver filter/service names.
Bugs caught by review, not by compile: Ntdriver filter search length 9 -> 12; Setup own-file wcsstr; Mount
launching Format/Expander by composed name; TC_APP_NAME + '.exe' compositions.

## 2.2 plan (next)
1. Display name: TC_APP_NAME -> "Paladin Crypt", BUT first add TC_BOOT_LOADER_SIGNATURE "VeraCrypt" and use it
   in BootEncryption.cpp MBR/DCS byte matches (loader binaries still say VeraCrypt).
2. Window titles + instance detection together: Dlgcode.c wcsstr/wcscmp on titles (3614, 12372, 12395),
   Tcformat.c 560 -- today a running VeraCrypt window counts as "another Paladin Crypt instance".
3. .rc CAPTION/version resources (ProductName, FileDescription, CompanyName, LegalTrademarks), Language.xml
   English strings, then Translations/*.xml (proper noun replace; keep URLs/credits; xml-schema root stays
   with the loader).
4. Docs/help names (User Guide .chm/.pdf), shortcuts 'Website.url', rescue disk names, file-type text,
   default volume extension (.hc -> decide, e.g. .pcv).
5. WiX: product Name/Manufacturer, shortcut names; add an MSI build to CI (WiX 3 on runner: UNVERIFIED).
6. Remaining 'VeraCrypt' identifiers in code/comments: leave (attribution) unless user-visible.

## Phase 2 plan (Windows build host: VS 2022 + WDK, signing chain)
| Step | Work | Gate |
|---|---|---|
| 2.0 | Build stock fork on Windows (src/VeraCrypt.sln) + run VeraCrypt's own self-test | builds, self-test passes |
| 2.1 | rebrand apply: device-name, driver-service, registry, binary-name, mutex-class (one per commit) | compiles, installs side by side with VeraCrypt |
| 2.2 | rebrand apply: product-string (UI + Translations); xml-schema with the language loader | UI shows Paladin Crypt |
| 2.3 | Add paladin/core to Common.vcxproj (user-mode projects only), port test_vectors.c to a Win32 console test | same 9/9 PASS on Windows |
| 2.4 | Vendor ML-DSA-87 + SLH-DSA; signed headers in C; Threefish-1024 layer + vectors | reference parity |
| 2.5 | Format wizard: create PQV1 containers (P, P+K, K, hidden); key generation + key file format | create/open round trip |
| 2.6 | Mount path per decision above (new IOCTL, driver cascade from supplied keys) | mount, read/write, hidden protection |
| 2.7 | Data-area vectors: C XTS cascade vs reference (add XTS to pcref via VeraCrypt ciphers) | byte-exact |
| 2.8 | Windows test script (test-first rule): create/mount/write/verify/dismount/tamper per mode, VM only | all PASS before any live machine |
| 2.9 | Signing: EV cert + Partner Center for driver; Paladin-Sign for user-mode binaries | signed install on clean Win11 VM |

## Push
GitHub is linked (2026-12-04 14:12): Claude pushes to main directly; every push runs paladin-ci.

## Push (old, before GitHub link)
No push access from the session (GitHub not linked to Claude). The work is in the git bundle
`paladin-crypt-phase1.bundle` (commits on top of f38c809). On your PC:
```
cd Paladin-Crypt
git fetch <path>\paladin-crypt-phase1.bundle main:main
git push origin main
```
