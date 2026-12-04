# Paladin Crypt -- upstream pins and fork rules

| Upstream | Ref | Use |
|---|---|---|
| veracrypt/VeraCrypt | f38c809 (2026-11-18, master; latest release 1.26.31) | fork base |
| open-quantum-safe/liboqs | 0.16.0 (5a1a854) | TEST HARNESS ONLY (not production: FV-PQC-0002) |

Repo: https://github.com/hazenoff/Paladin-Crypt (public, empty on 2026-12-04).
Branches: `upstream/master` = untouched VeraCrypt mirror; `main` = Paladin Crypt. Rebase per VeraCrypt minor release.

Versioning
- Version: MAJOR.MINOR.PATCH (semver), never reused. 0.x until the format spec is frozen and audited.
- Revision: r<NNNN>, monotonic build counter across all versions (every build that leaves the container).
- Release name: one codename per MINOR, fortifications in alphabetical order (chosen 2026-12-04):
  0.1 Abatis, 0.2 Bastion, 0.3 Citadel, 0.4 Donjon, 0.5 Embrasure, 0.6 Fosse, 0.7 Glacis, 0.8 Hoarding,
  0.9 Merlon, 1.0 Rampart. Shown as "Paladin Crypt 0.2.0 r0001 Bastion".
- Revision r<NNNN> counts Windows builds (CI artifacts or local); r0001 = first CI build of 0.2.0.

Platform: Windows only. Build = MSVC 2022 + WDK: GitHub Actions windows-2022 (.github/workflows/paladin-ci.yml) or a local build host.
Rebrand rules (phase 1, step 1)
- Change every runtime identifier so Paladin Crypt installs side by side with VeraCrypt: device names
  (\Device\VeraCrypt*, \\.\VeraCrypt), driver/service name, registry keys, mutexes, window classes,
  installer GUIDs, binary names, default extension.
- Keep every copyright, licence and attribution notice (Apache 2.0 section 4 / TrueCrypt 3.0). Add NOTICE lines.
- Scope measured 2026-12-04: ~2,500 "veracrypt" references in Windows dirs (Common 852, Setup 435,
  Release 501, Mount 203, SetupDLL 181, Driver 86, ...). Scripted rename + per-category review, not blind replace.
- Driver + EFI signing: EV cert + Microsoft Partner Center account (FV-VC-0004/0005). Not owned yet.
