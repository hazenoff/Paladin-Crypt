# Paladin Crypt -- phase 1 status and phase 2 handoff (2026-12-05, updated for 0.2.8 Bastion)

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
| 2.4 Threefish/XChaCha20 layers | DONE 0.2.5: spec 4b, V6/V7, C = reference = Skein reference code |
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

## 2.2 display name -- DONE (0.2.3, 2026-12-04), commit f7343a4, CI run 47424344293 (all 3 jobs green;
x64 + Win32 + driver built, warning set identical to the 2.1 run)
- TC_APP_NAME "Paladin Crypt"; MBR/DCS byte matches use TC_BOOT_LOADER_SIGNATURE "VeraCrypt".
- Dialog tag TC_DLG_WINDOW_MARKER 'PLDN' (VeraCrypt tags 'VERA', FV-VC-0020): a running VeraCrypt window no
  longer counts as a Paladin Crypt instance. Titles/captions match the instance-detection strings.
- .rc captions/control text/VERSIONINFO; Language.xml + 42 translations via paladin/tools/rebrand_lang.py
  (unit-tested, idempotent). Kept "VeraCrypt" only where the text names unchanged VeraCrypt pre-boot code
  (Boot Loader, Rescue Disk, EFI entries) or the bundled VeraCrypt user guide; translations keep those 87
  keys whole. XML roots stay <VeraCrypt> (loader + config reader, FV-VC-0021). DIST_PACKAGE_CORRUPTED dropped
  from translations (falls back to English, which points to the GitHub releases page).
- Volume extension .hc -> .pcvol (.pcv belongs to Picocrypt/MozBackup, FV-VC-0019).
- WiX: Manufacturer/ProductName/strings/cabinet/website shortcut; MSI output PaladinCrypt_Setup_*.
- TC_HOMEPAGE/TC_APPLINK -> https://github.com/hazenoff/Paladin-Crypt.
Bugs caught (2.1 leftovers the old guard missed, now guarded): WiX wrote memory/screen-protection values into
Services\veracrypt (VeraCrypt's service key); WiX .pcvol/.hc pointed to ProgID VeraCryptVolume; x64/ARM64
ProductCodes and the desktop-shortcut component GUID were upstream's (FV-VC-0022); EXE uninstaller deleted
HKLM\Software\Classes\.hc and every user's FileExts\.hc (VeraCrypt's association).
Deferred (not display-name work): online help links still open veracrypt.jp documentation pages and the
bundled .chm/.pdf guide is VeraCrypt's (Paladin docs = later phase); in-binary VERSION_STRING is still
VeraCrypt's 1.27.x (version scheme in binaries = with 2.3); MSI build in CI not added (WiX v3 on the runner:
UNVERIFIED-OWED, and the MSI needs the signed driver from 2.9); dialog control widths for the longer name not
checked on screen (owed: Windows VM visual check in 2.8).

## 2.3 PQ core in the solution -- DONE (0.2.4, 2026-12-05), commits 1ed8cb5 + 1aeba84, CI run 47559355846
(all 3 jobs green)
- src/PaladinCore/PaladinCore.vcxproj (static lib, x64) = paladin/core + third_party. VeraCrypt's AES, Argon2 and
  cpu.c are NOT recompiled: they come from the solution's Crypto.lib (asm AES, Argon2 with CPU dispatch) -- the
  objects the apps link. Compiler settings mirror Crypto.vcxproj (/MT, /guard:cf, Spectre, /GS).
  There is no Common.vcxproj in VeraCrypt (each app compiles src/Common itself), so a separate lib replaces the
  "add to Common.vcxproj" wording of the plan. The apps get a ProjectReference when they first call pc_* (2.5).
- src/PaladinCore/PaladinCoreTest.vcxproj: test_vectors.c + PaladinCore + Crypto.lib. Run in CI after the
  solution Release|x64 build: 15/15 PASS on the runner (avx2=1 aesni=1), incl. V1 byte-exact seal and V1 open on
  BOTH Argon2 fill paths (AVX2 after DetectX86Features as the apps do, and SSE2 forced).
- Both projects are generated from paladin/core/CMakeLists.txt by paladin/tools/gen_vcxproj.py (CI --check).
- pc_mlkem_unit.c / pc_mldsa_unit.c carry the library config define (no quoted /D in MSBuild).
- New compiler warnings: only in vendored code (HQC gf/gf2x/vector/reed_*: C4146 constant-time masks, C4244/C4267
  narrowing, one C4334 on a 1<<8 array index; SLH-DSA C4244/C4267). None in pc_*.c or the test. Pre-existing
  warning set unchanged. Not silenced (vendored code stays byte-identical to its source).
- x64 only: ARM64 is not built or tested, so no ARM64 configuration is claimed; Win32 apps do not exist in
  VeraCrypt 1.27 (Crypto.lib has no Win32 configuration).

## 2.4 remainder: L4 data layers -- DONE (0.2.5, 2026-12-05), commit cbac30e, CI run 47562637487 (all green)
- Spec DRAFT 0.5 section 4b. Threefish-1024 (0x43) written from Skein 1.3 (FV-PQC-0016) in pcref.py and
  pc_layers.c; oracle pyskein (Skein reference code) checked against Skein 1.3 Appendix C inside the test and
  mandatory in CI. XChaCha20 (0x44) reuses the header XChaCha; documented as the weaker L4 (deterministic
  keystream per data unit). Cascade order as VeraCrypt (FV-VC-0024): L4 innermost, applied first on write.
- Vectors V6 (incl. 2 Threefish KATs) and V7 over data units 0xFFFFFFFF..0x100000000; C vs reference vs pyskein.

## 2.5a key files (PQK1) -- DONE (0.2.5), commit 1319eba, CI run 47563734154 (all green)
- Spec 5.4: recipient/signer, private/public; private part under Argon2id(password) (cost stored, bounded),
  AES-CTR + XChaCha20, KMAC256 tag over the whole file. Reference + C, interop both ways, V8 written
  byte-exact by both, V9 public file. test_vectors.c 26/26 on Linux ASan/UBSan, MSVC CMake and the
  solution build (PaladinCoreTest).

## 2.7 data-area XTS cascade -- DONE (0.2.6, 2026-12-05), commit 86cb6c7, CI run 47568946983 (all green)
- Spec 4a. Reference XTS with ciphers independent of VeraCrypt (paladin/ref/ciphers.py: AES OpenSSL, Twofish =
  Ferguson reference C via PyPI twofish 0.3.0, Serpent = pyserpent 1.2.0, pinned in CI) reproduces ALL of
  VeraCrypt's own Tests.c TestSectorBufEncryption CRCs (8 EAs x 4 cases, FV-VC-0025): the reference is
  byte-identical to VeraCrypt's data-area encryption.
- C: pc_vcglue.c binds VeraCrypt Crypto/ AES/Twofish/Serpent; XTS + pc_data_ctx in pc_layers.c. Linux/CMake use
  the portable cipher C paths; the solution build links Crypto.lib (Twofish x64 asm, Serpent SIMD). All three
  pass the same known answers on CI. Vectors V10/V11.

## 2.5b container creation -- DONE in the C core (0.2.6), commit 031f058, CI run 47569968028 (all green)
- Spec 3a. pc_create_container / pc_open_container (callbacks for I/O): headers + backups, random hidden
  regions, full (encrypted zeros) / random / quick fill, hidden volume, modes P, P+K, K, progress + cancel.
- Header rules: cascade positions per 4a; L4 flag derived on write, mismatch refused (ref + C).
- Gate "create/open round trip": PASS in C, C -> reference, reference -> C; data areas decrypt to zeros.
- test_vectors.c 36/36 on Linux ASan/UBSan, MSVC CMake and the solution build.

## 2.6 mount -- code DONE and CI-verified up to the kernel boundary (0.2.7, 2026-12-05)
Commits 34273e7 (2.6a), 9f768be + 2 fixes (2.6b); last CI run 47576344865 all green.
- Spec DRAFT 0.7: 4a cascade list = VeraCrypt's XTS EAs (no other order exists); 7b mount flow.
- Mount app: PcTryPqv1 (Dlgcode.c PerformMountIoctl, Mount x64 only) opens the header in user mode, mode P with
  the dialog password + PIM, passes PC_MOUNT_KEYS in MOUNT_STRUCT, clears the password; VeraCrypt path otherwise.
- Driver: PcBuildCryptoInfo replaces the header decrypt (Ntvol.c); L4 in Common/Crypto.c EncryptDataUnits;
  keys burned after the IOCTL. Refused: PQV1 + hidden-volume protection, system scope, L4 + RAM encryption.
- PaladinVolTest (Windows CI): VeraCrypt EncryptDataUnits with PcBuildCryptoInfo == Paladin cascade for all
  8 cascades x {none, Threefish, XChaCha}, V10/V11 byte-exact, bad cascades refused: 27/27.
- Data units: the driver numbers them by absolute host offset (EncryptedIoQueue adds volDataAreaOffset /
  hiddenVolumeOffset before dividing by 512, FV-VC-0026) -- the PQV1 definition.
NOT yet verified: an actual kernel mount (needs a Windows VM with test signing: 2.8), PQV1 performance of the
extra Argon2id attempt before legacy volumes (a 416 MiB Argon2id runs first on every mount; to revisit),
keyfiles with PQV1 (the dialog password buffer already has VeraCrypt keyfiles mixed in; spec keyfile pool owed).

## Still open in 2.5 (Windows UI, needs the 2.8 VM to verify)
- 2.5c Format wizard: PQV1 option (mode P / P+K / K, recipients from PQK1 files, signer, L4 choice, PIM),
  calling pc_create_container with Windows file/device callbacks; filesystem inside the volume (VeraCrypt
  writes FAT directly with encrypted sectors -- reuse with pc_data_ctx; NTFS/exFAT need the mount of 2.6).
- Key generation UI (PQK1 files).

## 2.8 VM test -- tooling DONE (0.2.8, 2026-12-05); the VM run itself is Charles's (needs a VM + test signing)
- pqvtool (paladin/pqvtool/pqvtool.c; Linux make target, Windows src/PaladinCore/PqvTool.vcxproj in the sln):
  create (P, P+K, K, hidden, cascade, L4, fill), info, write-/verify-pattern on the decrypted data area,
  dev-write/-verify on a raw file or volume (\\.\X: locked + dismounted first), keygen, tamper.
  TEST tool: secrets on the command line (or --*-env). Exit 0/1 usage/2 core/3 mismatch/4 I/O.
- paladin/tests/test_pqvtool.py: pqvtool against the independent reference (all 24 cascade x L4 both ways,
  encrypted fill = encrypted zeros, hidden/backup/tamper, mode K / P+K, raw I/O, refusals); also under ASan
  (found and fixed a key-buffer leak on the bad-key-password path).
- paladin/tests/vm/Test-PaladinCrypt.ps1 (PS 5.1, ASCII/CRLF, sign before use) + README-VM.md: 10 offline cases
  (CI runs them under Windows PowerShell 5.1 with the solution's pqvtool.exe) and 10 live cases (-ConfirmVM):
  kernel write -> core verify and core write -> kernel read for every cascade x L4, outer + hidden, NTFS file
  hash across remount, wrong password/PIM, damaged primary header + /m headerbak, mode K refused, legacy
  VeraCrypt volume (Format /create SHA-512/AES) still mounts. Exit code = FAIL count.
- CI: parse + PSScriptAnalyzer (errors fail), offline cases, Debug|x64 Mount+Format build, artifact
  paladin-crypt-vmtest-x64 (Debug apps + Release driver unsigned + pqvtool + script + README).
- FOUND (blocks Release apps outside Debug): NDEBUG builds of every app verify their own Authenticode signer
  against the pinned upstream IDRIX certificate (Dlgcode.c VerifyModuleSignature, gpbSha512CodeSignCertFingerprint)
  and abort otherwise; the Release_SkipOsDriverReqCheck (-TESTSIGNING) build refuses Windows 10+. So the VM
  bundle uses Debug apps until 2.9 re-pins the fingerprint to the Paladin certificate (needs its .cer).
- UNRUN here: the PS script (no PowerShell in the container; CI runs the offline half), every live case.

Next: Charles runs the VM test (README-VM.md); all PASS gates 2.5c (wizard + key-file UI). 2.9 must re-pin the
app signature check before any Release build can run.

## Phase 2 plan (Windows build host: VS 2022 + WDK, signing chain)
| Step | Work | Gate |
|---|---|---|
| 2.0 | Build stock fork on Windows (src/VeraCrypt.sln) + run VeraCrypt's own self-test | builds, self-test passes |
| 2.1 | rebrand apply: device-name, driver-service, registry, binary-name, mutex-class (one per commit) | compiles, installs side by side with VeraCrypt |
| 2.2 | rebrand apply: product-string (UI + Translations); xml-schema with the language loader | UI shows Paladin Crypt |
| 2.3 | DONE: src/PaladinCore (lib + console test) linked with the solution Crypto.lib | 15/15 PASS on Windows (CI) |
| 2.4 | DONE: ML-DSA-87 + SLH-DSA signed headers; Threefish-1024 + XChaCha20 L4 layers, V6/V7 | reference parity |
| 2.5 | 2.5a key files DONE; 2.5b create/open in C core DONE; 2.5c wizard UI open | create/open round trip: PASS (core) |
| 2.6 | DONE in code: user-mode open -> PcKeys in MOUNT_STRUCT -> PcBuildCryptoInfo; L4 in EncryptDataUnits | crypto path PASS (PaladinVolTest); live mount -> 2.8 |
| 2.7 | DONE: reference XTS (independent ciphers) = VeraCrypt Tests.c CRCs = C (portable and Crypto.lib paths); V10/V11 | byte-exact: PASS |
| 2.8 | tooling DONE: pqvtool + Test-PaladinCrypt.ps1 (10 offline + 10 live cases), CI bundle | live: all PASS in a VM before any live machine (owed) |
| 2.9 | Signing: re-pin VerifyModuleSignature to the Paladin cert; EV cert + Partner Center for driver; Paladin-Sign for user-mode binaries | Release apps start; signed install on clean Win11 VM |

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
