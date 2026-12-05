# Paladin Crypt Container Format -- spec v1 DRAFT 0.7 (2026-12-05)

Product: Paladin Crypt (repo github.com/hazenoff/Paladin-Crypt). Windows only. "PQV1" stays as the on-disk magic.
(The VeraCrypt name and look-alikes are barred: FV-VC-0002.)
Base: fork of veracrypt/VeraCrypt @ f38c809 (2026-11-18). Status: DRAFT, not frozen. Frozen at phase-0 gate.

## 0. Goals / non-goals
Goals
- Windows 10/11 and Server x64 only (99% of Paladin clients). Linux/macOS code stays in the tree untouched
  (eases upstream rebases) but is never shipped; the Linux console build is used only as a test oracle.
- Non-system volumes (file containers, partitions, whole devices) with post-quantum hybrid unlock.
- Hidden volumes with the same deniability as VeraCrypt: every on-disk byte not in the data area is
  indistinguishable from random when the password is unknown.
- Defense in depth: no single primitive or single math family protects the data.
- Algorithm agility: every primitive has an ID in the header, so HQC can change when FIPS 207 is final (FV-PQC-0007).

Non-goals (v1)
- System / boot encryption (DCS EFI loader has a fixed 512-byte header: FV-VC-0001). Separate decision (phase 4).
- Per-sector data authentication. The data area is XTS like VeraCrypt: confidential, not tamper-evident.
  Only the header is authenticated. Stated in UI and docs.
- Opening PQV volumes in stock VeraCrypt. PQV still opens legacy VeraCrypt volumes (read path kept).

## 1. Threat model (short)
- Adversary has the container, unlimited classical compute, a future cryptographically relevant quantum
  computer, and possibly unpublished cryptanalysis of ONE family (lattice, codes, curves, or one block cipher).
- Out of scope: malware on the unlocked host, cold-boot/DMA on a mounted volume, rubber-hose beyond
  hidden-volume deniability, side channels of the host CPU.

## 2. Primitives (IDs are header values)
| Role | Primitive | ID | Production source | Notes |
|---|---|---|---|---|
| Password KDF | Argon2id | 0x01 | VeraCrypt Crypto/Argon2 (present: FV-VC-0003) | memory/time params in header; PIM maps to cost |
| Hash / XOF | SHA3-512, SHAKE256 | 0x10/0x11 | XKCP or tiny_sha3 (choose at phase 0) | |
| KDF expand | HKDF-SHA3-512 | 0x12 | own, over SHA3-512 HMAC | |
| Header MAC | KMAC256 | 0x13 | XKCP | 64-byte tag |
| Classical KEM | X25519 | 0x20 | to choose (ref10 / monocypher) | |
| PQ KEM 1 (lattice) | ML-KEM-1024 | 0x21 | mlkem-native (formally verified) | sizes FV-PQC-0004 |
| PQ KEM 2 (codes) | HQC-5 (spec 20250822) | 0x22 | official pqc-hqc repo | FIPS 207 not final; CVE note FV-PQC-0006 |
| Signature 1 | ML-DSA-87 | 0x30 | mldsa-native / pq-crystals | optional |
| Signature 2 | SLH-DSA-SHAKE-256s | 0x31 | sphincs reference | optional, 29,792-byte sig |
| Data cascade L1 | AES-256-XTS | 0x40 | VeraCrypt (AES-NI) | |
| Data cascade L2 | Twofish-256-XTS | 0x41 | VeraCrypt | |
| Data cascade L3 | Serpent-256-XTS | 0x42 | VeraCrypt | |
| Data cascade L4 | Threefish-1024 (tweak = unit, block) | 0x43 | own C from Skein 1.3 spec, checked vs Skein reference | optional layer; 128-byte block (section 4b) |
| Alt L4 | XChaCha20 (unit nonce) | 0x44 | own C (header code) | optional; weaker than 0x43 (section 4b) |

liboqs is used ONLY in the test harness (oracle + KATs): its README says not for production (FV-PQC-0002).

## 3. On-disk layout (identical offsets to VeraCrypt, FV-VC-0001)
```
0        64 KiB  normal header region   (or keypair-mode region, section 5.3)
64 KiB   64 KiB  hidden header region   (random fill when there is no hidden volume)
128 KiB  ...     outer data area = [128 KiB, size - 128 KiB); hidden data area at its END
size-128K 64 KiB backup normal header  (same body, its own salt)
size-64K  64 KiB backup hidden header  (or random)
```
Hidden data area: offset = size - 128 KiB - hidden_size, sector-aligned, under half the outer data area.
A header found at 64 KiB must carry the HIDDEN flag and one at 0 must not (else refuse).
TESTED: a stock VeraCrypt container has all four regions statistically random (FV-VC-0008); Paladin Crypt
regions pass the same test with and without a hidden volume (paladin/tests/test_ref.py Container).

## 3a. Creating a container -- normative since 0.2.6
1. Headers: normal at 0 and its backup at size - 128 KiB (same MS, own salt); hidden header at 64 KiB and its
   backup at size - 64 KiB when there is a hidden volume, else both regions are RNG output.
2. Data: the outer data area is filled with zeros encrypted by the outer data cascade (default, like a VeraCrypt
   full format) or RNG output; the hidden data area (end of the outer data area) with zeros under the hidden
   cascade. "Quick" skips the outer area -- only for media already full of random data, otherwise free space
   is visible and the hidden volume is no longer deniable.
3. A hidden volume needs a password (mode K is not deniable, section 5.3).
Header rules added with this step: flag L4 (8) is set exactly when cascade L4 is non-zero (writer derives it,
reader refuses a mismatch); cascade positions follow section 4a (unknown id at a position -> refuse).
C: pc_create_container / pc_open_container (I/O by callbacks: files, devices, memory). The Format wizard UI
and the in-volume filesystem (FAT written directly as VeraCrypt does; NTFS/exFAT after mount) come later.

## 4. Header region (65,536 bytes), password modes P and P+K
```
region = salt[64] || C[65,408] || T[64]
K_pw   = Argon2id(password || keyfile_hash, salt, t, m, p=1, 64 bytes)
         t, m from PIM exactly as VeraCrypt get_argon2_params (PIM 0 -> 12 -> t=6, m=416 MiB; FV-VC-0010).
         Cost is NOT stored anywhere: the user's PIM is needed before anything can be decrypted.
keys   = HKDF-SHA3-512(ikm=K_pw, salt=salt, info="PQV1 hdr", 168)
         = k_aes[32] | ctr0[16] | k_xc[32] | n_xc[24] | k_mac[64]
C      = XChaCha20(k_xc, n_xc, counter 0) ( AES-256-CTR(k_aes, ctr0) ( body ) )
T      = KMAC256(key=k_mac, data=salt || C, L=512 bits, S="PQV1 hdr")      verify T BEFORE decrypting
```
The header cipher is fixed (two families: AES and ChaCha) so no trial decryption is needed; the data
cascade is chosen per volume inside the body. A fresh salt on every rewrite gives fresh keys and nonces.
keyfile_hash: 64 bytes from the keyfile pool (pool algorithm = VeraCrypt's, OWED to specify byte-exact).

Body (65,408 bytes, big-endian like VeraCrypt):
```
off  size  field
0    4     magic "PQV1"
4    2     format version = 1            (higher -> refuse)
6    2     minimum program version = 1   (higher than ours -> refuse)
8    4     flags: 1 HIDDEN, 2 KEYSLOTS (P+K), 4 SIGNED, 8 L4, 16 KEYPAIR_ONLY
12   4     sector size
16   8     volume size
24   8     data area offset
32   8     data area length
40   4     cascade layer ids L1..L4 (0 = unused; unknown id -> refuse)
44   20    reserved, must be zero (non-zero -> refuse)
64   64    MS (mode P) | zero (mode P+K: MS lives only in keyslots)
128  2     keyslot count N (0..3)
130  2     reserved
132  N*16,150 keyslots
...  34,451 signature block if SIGNED
...  random to the end
```
Data keys depend on MS only, so password change / header rewrite never touches data:
`K_i = HKDF-SHA3-512(ikm=MS, salt="", info="PQV1 data" || i || id_i, L)`, L = 64 (XTS ciphers),
144 (Threefish-1024 key 128 + tweak base 16), 32 (XChaCha20). Default cascade: AES, Twofish, Serpent (XTS), L4 off.

## 4a. XTS data layers (0x40 AES-256, 0x41 Twofish-256, 0x42 Serpent-256) -- normative since 0.2.6
Byte-identical to VeraCrypt's data-area encryption (Common/Xts.c, IEEE 1619 XTS) for each cipher:
```
unit u = absolute byte offset in the volume / 512;  data key of the layer (64 bytes) = K1[32] || K2[32]
T_0 = E_K2(LE64(u) || 0^8);  block j (0..31): C_j = E_K1(P_j XOR T_j) XOR T_j;  T_{j+1} = T_j * alpha in GF(2^128)
```
L1..Lk must be one of VeraCrypt's XTS cascades, outer -> inner: AES; Serpent; Twofish; AES-Twofish;
AES-Twofish-Serpent; Serpent-AES; Serpent-Twofish-AES; Twofish-Serpent (the rest of L1..L3 zero), so every
volume mounts through an existing VeraCrypt EA (7b). L4 holds 0x43/0x44/0. Anything else is refused.
The default cascade (L1 AES, L2 Twofish, L3 Serpent) encrypts like VeraCrypt "AES-Twofish-Serpent" with its own keys.
Tested: the reference (AES = OpenSSL, Twofish = Ferguson's reference code, Serpent = Gladman-derived pure Python)
and the C core (VeraCrypt Crypto/ ciphers) both reproduce VeraCrypt's self-test known answers
(Common/Tests.c TestSectorBufEncryption CRCs for AES, Serpent, Twofish and the cascades, FV-VC-0025);
vectors V10 (default cascade) and V11 (default + Threefish L4) from V1's MS.

## 4b. L4 data layers (0x43, 0x44) -- normative since 0.2.5
Data unit = 512 bytes, numbered like VeraCrypt XTS data units: u = absolute byte offset in the volume / 512.
Cascade order: L1..L4 is listed outer -> inner, like a VeraCrypt cascade name. On write the innermost layer is
applied first: plaintext -> L4 -> L3 -> L2 -> L1 -> disk; read is the reverse. Same as VeraCrypt, where
"AES-Twofish-Serpent" is the array {SERPENT, TWOFISH, AES}, encrypted first-to-last (Serpent first) and named
last-to-first (Common/Crypto.c EncryptBuffer / EAGetName, FV-VC-0024).
```
0x43 Threefish-1024   key = K[128] || TB[16] (from the 144-byte data key)
     unit u = 4 blocks of 128 bytes; block j (0..3): C_j = Threefish-1024(K, tweak = TB XOR (LE64(u) || LE64(j)), P_j)
     Threefish-1024 = Skein 1.3 (1 Oct 2010) sections 3.3.1-3.3.2, C240 = 0x1BD11BDAA9FC1A22, 80 rounds,
     words little-endian. Each block position has its own tweak (tweakable-block-cipher mode, deterministic per
     position like XTS).
0x44 XChaCha20        key[32]; unit u XOR XChaCha20(key, nonce = LE64(u) || 0^16, counter 0)
     Deterministic per unit: a rewritten unit reuses its keystream, so two snapshots of a unit give the XOR of
     the two L3 outputs. Acceptable only as an extra layer under the XTS cascade; 0x43 is the recommended L4.
```
Unit numbers must not wrap past 2^64 - 1 (refused). Vectors: V6 (0x43, incl. two Threefish-1024 KATs),
V7 (0x44); both over units 0xFFFFFFFF..0x100000000 (64-bit carry).

## 5. Keyslots and unlock modes
### 5.1 Keyslot (16,150 bytes)
```
1      type = 1 (hybrid KEM)
32     ct_x  = X25519 ephemeral public key
1,568  ct_m  = ML-KEM-1024 ciphertext
14,421 ct_h  = HQC-5 ciphertext
32     fpr   = SHA3-256(pk_x || pk_m || pk_h)  (recipient fingerprint)
64     wrapped secret
32     check = SHA3-256("PQV1 chk" || secret)
ss = SHA3-512("PQV1-KEM" || ss_x || ss_m || ss_h || pk_x || ct_x || pk_m || ct_m || pk_h || ct_h)
```
The combiner binds every ciphertext and public key (mitigates the HQC binding weakness, FV-PQC-0006);
recovering ss needs X25519 AND ML-KEM-1024 AND HQC-5 broken.

### 5.2 Mode P+K (password AND private key; deniable; hidden allowed)
Keyslots live inside the encrypted body (never in clear). wrapped = MS XOR SHAKE256("PQV1 wrapPK" || ss || K_pw, 64).
Any one listed recipient plus the password opens the volume. Password alone, key alone: refused.

### 5.3 Mode K (private key only; NOT deniable; hidden refused)
```
region = salt[64] || N[2] || N * keyslot || C || T[64]
HK     = random 64 bytes; wrapped = HK XOR SHAKE256("PQV1 wrapK" || ss, 64)
keys   = HKDF-SHA3-512(HK, salt, "PQV1 hdr", 168);  body length = 65,408 - 2 - N*16,150
T      = KMAC256(k_mac, salt || N || keyslots || C, 512, "PQV1 hdr")
```
Body carries MS at offset 64 and the KEYPAIR_ONLY flag (must match). The UI warns: this mode shows it is
a Paladin Crypt keypair volume.

### 5.4 Key files (PQK1) -- normative since 0.2.5
Recipient keys (modes P+K and K) and header-signer keys live in PQK1 files. Key files are NOT deniable (magic in
clear); the volume they open still is (P+K). Integers big-endian.
```
off   size  field
0     4     magic "PQK1"
4     2     version = 1 (higher -> refuse)
6     2     type: 1 recipient private, 2 recipient public, 3 signer private, 4 signer public
8     4     Argon2id t   (private: 1..255; public: 0)
12    4     Argon2id m KiB (private: 8,192..4,194,304; public: 0)
16    16    reserved, zero
32    P     public key: recipient pk_x||pk_m||pk_h (P = 8,837) | signer pk_mldsa||pk_slh (P = 2,656)
32+P  32    fpr = SHA3-256(public key)  (= keyslot fpr / signature-block signer fpr)
--- public file ends: 64 + P bytes (8,901 / 2,720) ---
64+P  64    salt
128+P S     secret key, encrypted (S = 10,533 recipient sk_x||sk_m||sk_h | 5,024 signer sk_mldsa||sk_slh)
...   64    T
K    = Argon2id(password, salt, t, m, p=1, 64)          password required (no unprotected private key files)
keys = HKDF-SHA3-512(K, salt, "PQK1 key", 168) = k_aes | ctr0 | k_xc | n_xc | k_mac   (as the header, section 4)
ct   = XChaCha20(k_xc, n_xc)(AES-256-CTR(k_aes, ctr0)(secret))
T    = KMAC256(k_mac, file[0 .. 128+P+S), 512, "PQK1 key")       verify T BEFORE decrypting
```
Private file sizes: recipient 19,562, signer 7,872. Reader refuses: wrong magic/size/type, reserved non-zero,
fpr mismatch, cost out of bounds, public file with non-zero cost, bad tag. Vectors: V8 (recipient private,
deterministic salt), V9 (recipient public).

## 6. Signature block (optional, SIGNED flag)
At the end of the keyslot table: signer fpr = SHA3-256(pk_mldsa || pk_slh) [32] || ML-DSA-87 sig [4,627] ||
SLH-DSA-SHAKE-256s sig [29,792], both over "PQV1 sig" || body[0 .. start of block). The opener must be
given the trusted signer public keys; both signatures must verify.

Implementations: ML-DSA-87 = mldsa-native v2.1.0 (pure, empty context, hedged); SLH-DSA-SHAKE-256s =
slhdsa-c (pure, empty context, 32-byte random addrnd). C core and reference interoperate both ways.

## 7. Size budget (TESTED, paladin/tests/test_ref.py)
| Case | Bytes | Result |
|---|---|---|
| P, P+K with 3 keyslots | 132 + 48,450 = 48,582 / 65,408 | fits |
| 4 keyslots | -- | refused |
| SIGNED + 1 keyslot | 132 + 16,150 + 34,451 = 50,733 | fits |
| SIGNED + 2 keyslots | 66,883 | refused ("does not fit") |

## 7a. Where the crypto runs (measured)
KEM decapsulation and Argon2id run in user mode only. HQC-5 needs ~127 KB of stack (FV-PQC-0010), far beyond a
kernel stack. The mount app opens the header and hands the driver derived data keys (docs/PHASE2-HANDOFF.md).

## 7b. Mounting a PQV1 volume (Windows) -- since 0.2.7
1. The Mount app (user mode) reads the header regions and runs pc_open_container (Argon2id, KEMs, signatures).
   Mode P from the mount dialog password + PIM; P+K/K need the key-file UI (owed, 2.5c).
2. On success it fills MOUNT_STRUCT.PcKeys (cascade, the data keys pc_data_keys(MS), data offset/length, sector
   size, hidden) and clears the password; on any failure the VeraCrypt path runs unchanged (legacy volumes).
3. The driver (TC_IOCTL_MOUNT_VOLUME) builds the CRYPTO_INFO with PcBuildCryptoInfo: the VeraCrypt EA whose
   cipher array is the reverse of L1..Ln, primary keys K1 in array order then secondary keys K2 (VeraCrypt
   layout), XTS; L4 key in CRYPTO_INFO. EncryptDataUnits/DecryptDataUnits apply L4 innermost. The keys are
   burned from the IOCTL buffer after the mount attempt.
4. Refused for now: hidden-volume protection with PQV1, system-encryption scope, L4 with VeraCrypt RAM
   encryption on (the L4 key would sit outside it). Data range must lie inside the host.
Tested: PaladinVolTest -- PcBuildCryptoInfo + VeraCrypt EncryptDataUnits (Common/Crypto.c + Xts.c, as the
driver compiles them) equals the Paladin cascade for all 8 cascades x {no L4, Threefish, XChaCha}, V10/V11
byte-exact. The kernel mount itself is verified by the Windows VM test script (2.8).

## 8. Compatibility and versioning
- PQV reads legacy VeraCrypt headers (magic "VERA") through the existing code path; writes only PQV1.
- "Upgrade volume" = rewrite header only (new salt, new MS wrap); data re-encryption needed only when the
  cascade changes (offered as a separate, resumable operation).
- Unknown algorithm ID or higher format version -> refuse with a clear message, never guess.

## 9. Phase-0 test gate (must PASS before this spec is frozen)
1. NIST KATs: ML-KEM-1024, ML-DSA-87, HQC-5 PASS (done 2026-12-04, FV-PQC-0005); SLH-DSA KAT OWED.
2. VeraCrypt baseline: Linux console build + `--test` all algorithm self-tests PASS (done 2026-12-04).
3. Header randomness: stock VeraCrypt container regions random (done); Paladin Crypt regions same test (DONE, reference).
4. Reference implementation paladin/ref/pcref.py + golden vectors paladin/vectors (DONE 2026-12-04, 30 tests); C core must match.
5. Negative tests (DONE in reference): wrong password/cost/key, tamper anywhere, truncation, unknown id, future version, reserved bits, bad magic, hidden-flag position.
6. Hidden-volume test: outer + hidden create, both open, outer write with protection does not touch hidden.

## 10. Open questions (owed)
- X25519 source library choice; SHA3/KMAC library choice.
- Which VeraCrypt files remain TrueCrypt-3.0-only (licence read).
- HQC CVE-2025-48946 status after the 20250822 update (vendor advisory).
- Keyfile pool: adopt VeraCrypt's algorithm byte-exact (spec + vector).
- ~~Threefish-1024 and XChaCha20 data layers~~ DONE 0.2.5 (section 4b, V6/V7). L4 stays off by default.
