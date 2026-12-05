# Paladin Crypt VM test (phase 2.8)

`Test-PaladinCrypt.ps1` proves the PQV1 mount path in a **disposable Windows 10/11 x64 VM** before any live
machine. Every case must PASS (exit code 0) before a live run.

## Bundle (CI artifact `paladin-crypt-vmtest-x64`)

| File | Build |
|---|---|
| `PaladinCrypt-x64.exe`, `PaladinCrypt Format-x64.exe` | Debug\|x64 (see below) |
| `paladincrypt-x64.sys` | Release\|x64 driver, **unsigned** (sign it in the VM, step 3) |
| `pqvtool.exe` | Release\|x64 test tool (paladin/pqvtool) |
| `Test-PaladinCrypt.ps1` | this test (sign with Paladin-Sign: AllSigned) |

Release builds of the apps check that they are signed by the upstream VeraCrypt certificate
(`Common/Dlgcode.c` `VerifyModuleSignature`, `NDEBUG` builds only) and abort otherwise. Until 2.9 re-pins that
check to the Paladin certificate, the VM bundle uses the Debug apps, which skip the check and are otherwise the
same source. The `-TESTSIGNING` build configuration is no alternative: it refuses Windows 10 and later.

## VM preparation (once)

1. Windows 10/11 x64 VM, snapshot taken, at least 2 GB free RAM (a legacy mount also runs Argon2id at the
   default PIM: 416 MiB).
2. Secure Boot **off** in the VM firmware, then in an elevated prompt `bcdedit /set testsigning on` and reboot
   ("Test Mode" watermark appears). Source: Microsoft, *The TESTSIGNING boot configuration option*.
3. Test-sign the driver (any certificate is accepted in test mode; the driver must carry a signature):
   - test certificate: `makecert -r -pe -ss PrivateCertStore -n CN=PaladinCrypt(Test) -eku 1.3.6.1.5.5.7.3.3 pctest.cer`
     (Microsoft, *Creating Test Certificates*), or use the Paladin code-signing certificate;
   - `signtool sign /v /fd sha256 /s PrivateCertStore /n PaladinCrypt(Test) /t http://timestamp.digicert.com paladincrypt-x64.sys`
     (Microsoft, *Test-Signing a Driver File*; `/fd sha256` added).
4. Copy the bundle to e.g. `C:\pc-vmtest`. Keep `paladincrypt-x64.sys` next to `PaladinCrypt-x64.exe`: the app
   loads it as a portable driver.

## Run

```powershell
# offline cases only (no driver, no admin) -- also run by CI
.\Test-PaladinCrypt.ps1 -BinDir C:\pc-vmtest -OfflineOnly
# everything (elevated PowerShell 5.1, in the VM)
.\Test-PaladinCrypt.ps1 -BinDir C:\pc-vmtest -ConfirmVM
```

Options: `-DriveLetter T` (free letter), `-Quick` (3 cascade combinations through the driver instead of 24),
`-KeepWork` (keep containers), `-WorkDir`. The log and a CSV of results stay in the work folder.

## What PASS proves

| Case | Proof |
|---|---|
| L02, L06, L08 | data written through the driver decrypts offline with the core to the exact pattern, and core-written data reads back exactly through the driver: the kernel cascade (all 8 XTS cascades x none/Threefish/XChaCha) equals the core byte for byte, outer and hidden |
| L03, L07 | a real file system works on the volume; a file hash survives remount and a mount through the backup header after the primary header is damaged |
| L04, L05, L09 | wrong password, wrong PIM and a key-file-only (mode K) container are refused cleanly |
| L10 | an ordinary VeraCrypt-format volume still works (no regression) |
| O01-O10 | the judge itself: pqvtool create/open/refusals/tamper detection on Windows file I/O |

pqvtool's own correctness is proven on every push by `paladin/tests/test_pqvtool.py` against the independent
Python reference (separate cipher implementations).

Known limits (not tested here, refused by design for now): PQV1 key files in the Mount UI, hidden-volume
protection with PQV1, L4 with RAM encryption, system encryption.
