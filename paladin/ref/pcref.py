"""Paladin Crypt container format v1 -- REFERENCE implementation (Python, test oracle only).

Normative companion of paladin/docs/SPEC-FORMAT-v1.md (draft 0.3). The C core must reproduce the golden
vectors this module writes. Not for production use: performance, side channels and memory hygiene are
not goals here.

Header region (65,536 bytes) = salt[64] || C || T[64]
  Mode P / P+K : C = E(body[65,408])
  Mode K       : salt[64] || u16 N || N * keyslot[16,150] || C || T   (keyslots in clear, not deniable)
E   = XChaCha20(k_xc, n_xc, AES-256-CTR(k_aes, ctr0, body))        (two cipher families)
T   = KMAC256(k_mac, salt || [clear keyslot table] || C, 64, custom "PQV1 hdr")
All integers big-endian (as VeraCrypt headers).
"""
import hashlib, hmac, os, struct

from argon2.low_level import hash_secret_raw, Type
from Crypto.Cipher import ChaCha20
from Crypto.Hash import KMAC256
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import oqs_ctypes as oqs

REGION = 65536
SALT = 64
TAG = 64
BODY = REGION - SALT - TAG            # 65,408
MAGIC = b"PQV1"
FORMAT_VERSION = 1
MIN_PROGRAM_VERSION = 1
KEYSLOT = 1 + 32 + 1568 + 14421 + 32 + 64 + 32   # 16,150
MAX_KEYSLOTS = 3
SIGBLOCK = 32 + 4627 + 29792                   # 34,451
FIXED = 132                                    # body bytes before the keyslot table

F_HIDDEN, F_KEYSLOTS, F_SIGNED, F_L4, F_KEYPAIR_ONLY = 1, 2, 4, 8, 16

# cascade layer ids -> data key length
LAYERS = {0x40: ("AES-256-XTS", 64), 0x41: ("Twofish-256-XTS", 64), 0x42: ("Serpent-256-XTS", 64),
          0x43: ("Threefish-1024", 144), 0x44: ("XChaCha20", 32)}
DEFAULT_CASCADE = (0x40, 0x41, 0x42, 0x00)


class PcError(Exception):
    pass


# ---------------------------------------------------------------- primitives
def sha3_512(*parts):
    h = hashlib.sha3_512()
    for p in parts:
        h.update(p)
    return h.digest()


def sha3_256(*parts):
    h = hashlib.sha3_256()
    for p in parts:
        h.update(p)
    return h.digest()


def shake256(n, *parts):
    h = hashlib.shake_256()
    for p in parts:
        h.update(p)
    return h.digest(n)


def hkdf(ikm, salt, info, n):
    return HKDF(algorithm=hashes.SHA3_512(), length=n, salt=salt, info=info).derive(ikm)


def kmac256(key, data, custom):
    return KMAC256.new(key=key, mac_len=64, custom=custom).update(data).digest()


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def argon2_params(pim):
    """Same mapping as VeraCrypt Common/Pkcs5.c get_argon2_params (FV-VC-0010). Returns (t_cost, m_cost_kib)."""
    if pim < 0:
        pim = 0
    if pim == 0:
        pim = 12
    m = min(64 + (pim - 1) * 32, 1024) * 1024
    t = 3 + (pim - 1) // 3 if pim <= 31 else 13 + (pim - 31)
    return t, m


def k_pw(password, keyfile_hash, salt, t_cost, m_cost):
    """Argon2id, parallelism 1 (as VeraCrypt), 64-byte output."""
    secret = password + (keyfile_hash or b"")
    if not secret:
        raise PcError("empty password and no keyfiles")
    return hash_secret_raw(secret, salt, time_cost=t_cost, memory_cost=m_cost, parallelism=1,
                           hash_len=64, type=Type.ID)


def header_keys(ikm, salt):
    return header_keys_label(ikm, salt, b"PQV1 hdr")


def header_keys_label(ikm, salt, label):
    k = hkdf(ikm, salt, label, 168)
    return {"k_aes": k[0:32], "ctr0": k[32:48], "k_xc": k[48:80], "n_xc": k[80:104], "k_mac": k[104:168]}


def header_crypt(keys, data):
    """Encrypt and decrypt are the same operation (two stream ciphers)."""
    aes = Cipher(algorithms.AES(keys["k_aes"]), modes.CTR(keys["ctr0"])).encryptor().update(data)
    return ChaCha20.new(key=keys["k_xc"], nonce=keys["n_xc"]).encrypt(aes)


def data_keys(ms, cascade):
    """Data keys depend on MS only, so a header rewrite (new salt, new password) never touches data."""
    out = []
    for i, lid in enumerate(cascade):
        if lid == 0:
            continue
        if lid not in LAYERS:
            raise PcError("unknown cascade layer id 0x%02x" % lid)
        out.append((lid, hkdf(ms, b"", b"PQV1 data" + bytes([i, lid]), LAYERS[lid][1])))
    return out


# ---------------------------------------------------------------- XTS data layers (ids 0x40-0x42), spec 4a
# IEEE 1619 XTS over 512-byte data units, exactly as VeraCrypt Common/Xts.c: tweak = E_K2(LE64(unit) || 0^8),
# multiplied by alpha per 16-byte block. Data key of an XTS layer (64 bytes) = K1[32] || K2[32].
# Block ciphers come from libraries independent of VeraCrypt (ciphers.py).
def _gf_double(t):
    v = int.from_bytes(t, "little") << 1
    if v >> 128:
        v = (v & ((1 << 128) - 1)) ^ 0x87
    return v.to_bytes(16, "little")


def xts_crypt(lid, key, unit, data, encrypt=True):
    import ciphers
    if len(data) % DATA_UNIT or len(key) != 64:
        raise PcError("XTS: whole 512-byte units and a 64-byte key")
    c1, c2 = ciphers.BY_ID[lid](key[:32]), ciphers.BY_ID[lid](key[32:])
    out = bytearray()
    for n in range(len(data) // DATA_UNIT):
        t = c2.encrypt(struct.pack("<Q", (unit + n) & ((1 << 64) - 1)) + bytes(8))
        ts = []
        for _ in range(DATA_UNIT // 16):
            ts.append(t)
            t = _gf_double(t)
        tt = b"".join(ts)
        chunk = data[n * DATA_UNIT:(n + 1) * DATA_UNIT]
        x = (c1.encrypt if encrypt else c1.decrypt)(xor(chunk, tt))
        out += xor(x, tt)
    return bytes(out)


def cascade_crypt(cascade, keys, unit, data, encrypt=True):
    """Whole data cascade. cascade = (L1, L2, L3, L4) ids (0 = unused), keys = data_keys(ms, cascade).
    Write: innermost first (L4, L3, L2, L1); read: the reverse (spec 4b)."""
    check_cascade(cascade)
    layers = list(keys)                         # [(lid, key)] in L1..L4 order, unused layers already dropped
    order = reversed(layers) if encrypt else layers
    for lid, k in order:
        if lid in (0x40, 0x41, 0x42):
            data = xts_crypt(lid, k, unit, data, encrypt)
        else:
            data = l4_crypt(lid, k, unit, data, encrypt)
    return data


# ---------------------------------------------------------------- L4 data layers (ids 0x43, 0x44)
# Threefish-1024 per Skein 1.3 (Ferguson et al., 1 Oct 2010) sections 3.3.1-3.3.2 with C240; verified against
# pyskein (Skein reference code) in tests. Data unit = 512 bytes, numbered like VeraCrypt XTS data units
# (absolute byte offset in the volume / 512). On write the cascade is applied innermost-first: L4, L3, L2, L1
# (as VeraCrypt: "AES-Twofish-Serpent" encrypts with Serpent first), so L4 sees plaintext and L1 writes to disk.
DATA_UNIT = 512
_M64 = (1 << 64) - 1
_C240 = 0x1BD11BDAA9FC1A22
_TF_R = ((24, 13, 8, 47, 8, 17, 22, 37), (38, 19, 10, 55, 49, 18, 23, 52), (33, 4, 51, 13, 34, 41, 59, 17),
         (5, 20, 48, 41, 47, 28, 16, 25), (41, 9, 37, 31, 12, 47, 44, 30), (16, 34, 56, 51, 4, 53, 42, 41),
         (31, 44, 47, 46, 19, 42, 44, 25), (9, 48, 35, 52, 23, 31, 37, 20))
_TF_PI = (0, 9, 2, 13, 6, 11, 4, 15, 10, 7, 12, 3, 14, 5, 8, 1)


def _tf_subkeys(key, tweak):
    k = list(struct.unpack("<16Q", key))
    p = _C240
    for w in k:
        p ^= w
    k.append(p)
    t = list(struct.unpack("<2Q", tweak))
    t.append(t[0] ^ t[1])
    ks = []
    for s in range(21):
        sk = [k[(s + i) % 17] for i in range(16)]
        sk[13] = (sk[13] + t[s % 3]) & _M64
        sk[14] = (sk[14] + t[(s + 1) % 3]) & _M64
        sk[15] = (sk[15] + s) & _M64
        ks.append(sk)
    return ks


def threefish1024_encrypt(key, tweak, block):
    """Threefish-1024: key 128 bytes, tweak 16 bytes, block 128 bytes (little-endian words)."""
    ks = _tf_subkeys(key, tweak)
    v = list(struct.unpack("<16Q", block))
    for d in range(80):
        if d % 4 == 0:
            v = [(a + b) & _M64 for a, b in zip(v, ks[d // 4])]
        f = [0] * 16
        for j in range(8):
            x0, x1 = v[2 * j], v[2 * j + 1]
            r = _TF_R[d % 8][j]
            y0 = (x0 + x1) & _M64
            f[2 * j] = y0
            f[2 * j + 1] = (((x1 << r) | (x1 >> (64 - r))) & _M64) ^ y0
        v = [f[_TF_PI[i]] for i in range(16)]
    v = [(a + b) & _M64 for a, b in zip(v, ks[20])]
    return struct.pack("<16Q", *v)


def threefish1024_decrypt(key, tweak, block):
    ks = _tf_subkeys(key, tweak)
    v = [(a - b) & _M64 for a, b in zip(struct.unpack("<16Q", block), ks[20])]
    for d in range(79, -1, -1):
        f = [0] * 16
        for i in range(16):
            f[_TF_PI[i]] = v[i]
        for j in range(8):
            y0, y1 = f[2 * j], f[2 * j + 1]
            r = _TF_R[d % 8][j]
            x1 = y1 ^ y0
            x1 = ((x1 >> r) | (x1 << (64 - r))) & _M64
            f[2 * j], f[2 * j + 1] = (y0 - x1) & _M64, x1
        v = f
        if d % 4 == 0:
            v = [(a - b) & _M64 for a, b in zip(v, ks[d // 4])]
    return struct.pack("<16Q", *v)


def _tf_tweak(base, unit, j):
    return xor(base, struct.pack("<QQ", unit, j))


def l4_crypt(lid, key, unit, data, encrypt=True):
    """L4 layer over whole 512-byte data units starting at data unit number `unit`.
    0x43 Threefish-1024: key = K[128] || TB[16]; block j (0..3) of unit u uses tweak TB XOR (LE64(u) || LE64(j)).
    0x44 XChaCha20: key[32]; unit u is XORed with the keystream for nonce LE64(u) || 0^16, counter 0.
         Deterministic per unit (rewriting a unit reuses its keystream): it is an extra layer UNDER the XTS
         cascade, never a stand-alone cipher; Threefish is the recommended L4."""
    if len(data) % DATA_UNIT:
        raise PcError("L4 data must be whole 512-byte units")
    if unit < 0 or unit + len(data) // DATA_UNIT > (1 << 64):
        raise PcError("data unit number out of range")
    out = bytearray()
    for n in range(len(data) // DATA_UNIT):
        u = unit + n
        chunk = data[n * DATA_UNIT:(n + 1) * DATA_UNIT]
        if lid == 0x43:
            if len(key) != 144:
                raise PcError("Threefish-1024 layer key must be 144 bytes")
            f = threefish1024_encrypt if encrypt else threefish1024_decrypt
            for j in range(4):
                out += f(key[:128], _tf_tweak(key[128:], u, j), chunk[128 * j:128 * (j + 1)])
        elif lid == 0x44:
            if len(key) != 32:
                raise PcError("XChaCha20 layer key must be 32 bytes")
            out += ChaCha20.new(key=key, nonce=struct.pack("<Q", u) + bytes(16)).encrypt(chunk)
        else:
            raise PcError("not an L4 layer id: 0x%02x" % lid)
    return bytes(out)


# ---------------------------------------------------------------- recipient keys
def recipient_keygen():
    x = X25519PrivateKey.generate()
    x_sk = x.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    x_pk = x.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    m_pk, m_sk = oqs.kem_keypair("ml_kem_1024")
    h_pk, h_sk = oqs.kem_keypair("hqc_5")
    return {"pk": (x_pk, m_pk, h_pk), "sk": (x_sk, m_sk, h_sk)}


def fingerprint(pk):
    return sha3_256(*pk)


def combine(ss_x, ss_m, ss_h, pk, ct_x, ct_m, ct_h):
    x_pk, m_pk, h_pk = pk
    return sha3_512(b"PQV1-KEM", ss_x, ss_m, ss_h, x_pk, ct_x, m_pk, ct_m, h_pk, ct_h)


def kem_seal(pk):
    """Returns (ss, ct_x, ct_m, ct_h)."""
    e = X25519PrivateKey.generate()
    ct_x = e.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ss_x = e.exchange(X25519PublicKey.from_public_bytes(pk[0]))
    ct_m, ss_m = oqs.kem_encaps("ml_kem_1024", pk[1])
    ct_h, ss_h = oqs.kem_encaps("hqc_5", pk[2])
    return combine(ss_x, ss_m, ss_h, pk, ct_x, ct_m, ct_h), ct_x, ct_m, ct_h


def kem_open(key, ct_x, ct_m, ct_h):
    x_sk, m_sk, h_sk = key["sk"]
    ss_x = X25519PrivateKey.from_private_bytes(x_sk).exchange(X25519PublicKey.from_public_bytes(ct_x))
    ss_m = oqs.kem_decaps("ml_kem_1024", ct_m, m_sk)
    ss_h = oqs.kem_decaps("hqc_5", ct_h, h_sk)
    return combine(ss_x, ss_m, ss_h, key["pk"], ct_x, ct_m, ct_h)


def keyslot_pack(ct_x, ct_m, ct_h, fpr, wrapped, check):
    s = b"\x01" + ct_x + ct_m + ct_h + fpr + wrapped + check
    assert len(s) == KEYSLOT
    return s


def keyslot_unpack(s):
    if len(s) != KEYSLOT or s[0] != 1:
        raise PcError("bad keyslot")
    o = 1
    ct_x = s[o:o + 32]; o += 32
    ct_m = s[o:o + 1568]; o += 1568
    ct_h = s[o:o + 14421]; o += 14421
    fpr = s[o:o + 32]; o += 32
    wrapped = s[o:o + 64]; o += 64
    check = s[o:o + 32]
    return ct_x, ct_m, ct_h, fpr, wrapped, check


def make_slot(pk, secret, wrap_label, extra):
    ss, ct_x, ct_m, ct_h = kem_seal(pk)
    wrapped = xor(secret, shake256(64, wrap_label, ss, extra))
    return keyslot_pack(ct_x, ct_m, ct_h, fingerprint(pk), wrapped, sha3_256(b"PQV1 chk", secret))


def try_slots(slots, key, wrap_label, extra):
    fpr = fingerprint(key["pk"])
    for s in slots:
        ct_x, ct_m, ct_h, sfpr, wrapped, check = keyslot_unpack(s)
        if not hmac.compare_digest(sfpr, fpr):
            continue
        secret = xor(wrapped, shake256(64, wrap_label, kem_open(key, ct_x, ct_m, ct_h), extra))
        if hmac.compare_digest(sha3_256(b"PQV1 chk", secret), check):
            return secret
    raise PcError("no keyslot opens with this key")


# ---------------------------------------------------------------- key files (PQK1, spec section 5.4)
KF_MAGIC = b"PQK1"
KF_VERSION = 1
KF_RECIPIENT_PRIV, KF_RECIPIENT_PUB, KF_SIGNER_PRIV, KF_SIGNER_PUB = 1, 2, 3, 4
KF_PUBLEN = {1: 8837, 2: 8837, 3: 2656, 4: 2656}
KF_SECLEN = {1: 10533, 3: 5024}
KF_T_MAX, KF_M_MIN, KF_M_MAX = 255, 8192, 4 << 20      # Argon2id bounds for key files (KiB)


def _kf_split(kind, key):
    """-> (public bytes, secret bytes or None). Recipient key: {'pk': (x,m,h), 'sk': (x,m,h)};
    signer key: ((pk_mldsa, sk_mldsa), (pk_slh, sk_slh)) as signer pairs; public-only: the pk tuple."""
    if kind == KF_RECIPIENT_PRIV:
        return b"".join(key["pk"]), b"".join(key["sk"])
    if kind == KF_RECIPIENT_PUB:
        return b"".join(key), None
    if kind == KF_SIGNER_PRIV:
        return key[0][0] + key[1][0], key[0][1] + key[1][1]
    if kind == KF_SIGNER_PUB:
        return key[0] + key[1], None
    raise PcError("unknown key file type %d" % kind)


def _kf_join(kind, pub, sec):
    if kind in (KF_RECIPIENT_PRIV, KF_RECIPIENT_PUB):
        pk = (pub[:32], pub[32:1600], pub[1600:])
        return {"pk": pk, "sk": (sec[:32], sec[32:3200], sec[3200:])} if sec is not None else pk
    pk = (pub[:2592], pub[2592:])
    return ((pk[0], sec[:4896]), (pk[1], sec[4896:])) if sec is not None else pk


def keyfile_write(kind, key, password=b"", argon=(3, 65536), rnd=os.urandom):
    """PQK1 key file. Private files are always password-protected (Argon2id cost stored in the file)."""
    pub, sec = _kf_split(kind, key)
    if len(pub) != KF_PUBLEN[kind] or (sec is not None and len(sec) != KF_SECLEN[kind]):
        raise PcError("key size")
    t, m = argon if sec is not None else (0, 0)
    if sec is not None and (not password or not 1 <= t <= KF_T_MAX or not KF_M_MIN <= m <= KF_M_MAX):
        raise PcError("private key files need a password and Argon2id cost in bounds")
    head = struct.pack(">4sHHII16x", KF_MAGIC, KF_VERSION, kind, t, m) + pub + sha3_256(pub)
    if sec is None:
        return head
    salt = rnd(SALT)
    keys = header_keys_label(k_pw(password, None, salt, t, m), salt, b"PQK1 key")
    c = header_crypt(keys, sec)
    data = head + salt + c
    return data + kmac256(keys["k_mac"], data, b"PQK1 key")


def keyfile_read(data, password=b""):
    """-> (kind, key). Raises PcError on any problem; the tag is checked before the secret is decrypted."""
    if len(data) < 32 or data[:4] != KF_MAGIC:
        raise PcError("not a Paladin Crypt key file")
    _, ver, kind, t, m = struct.unpack(">4sHHII", data[:16])
    if ver > KF_VERSION:
        raise PcError("key file version too new")
    if kind not in KF_PUBLEN or any(data[16:32]):
        raise PcError("bad key file header")
    p = KF_PUBLEN[kind]
    priv = kind in KF_SECLEN
    want = 64 + p + (SALT + KF_SECLEN[kind] + TAG if priv else 0)
    if len(data) != want:
        raise PcError("key file size")
    pub = data[32:32 + p]
    if not hmac.compare_digest(sha3_256(pub), data[32 + p:64 + p]):
        raise PcError("key file fingerprint mismatch")
    if not priv:
        if t or m:
            raise PcError("bad key file header")
        return kind, _kf_join(kind, pub, None)
    if not 1 <= t <= KF_T_MAX or not KF_M_MIN <= m <= KF_M_MAX:
        raise PcError("key file Argon2id cost out of bounds")
    if not password:
        raise PcError("password required")
    salt = data[64 + p:128 + p]
    keys = header_keys_label(k_pw(password, None, salt, t, m), salt, b"PQK1 key")
    if not hmac.compare_digest(kmac256(keys["k_mac"], data[:-TAG], b"PQK1 key"), data[-TAG:]):
        raise PcError("wrong password or damaged key file")
    return kind, _kf_join(kind, pub, header_crypt(keys, data[128 + p:-TAG]))


# ---------------------------------------------------------------- body
# Allowed XTS layer lists L1.. (outer -> inner), exactly VeraCrypt's XTS EAs without Camellia/Kuznyechik
# (Common/Crypto.c EncryptionAlgorithms; a VeraCrypt array is the reverse: innermost first). The driver mounts a
# PQV1 volume through the matching VeraCrypt EA (spec 7b), so no other combination exists.
XTS_CASCADES = ((0x40,), (0x42,), (0x41,), (0x40, 0x41), (0x40, 0x41, 0x42), (0x42, 0x40), (0x42, 0x41, 0x40), (0x41, 0x42))


def check_cascade(cascade):
    """L1..Lk: one of XTS_CASCADES, the remaining of L1..L3 zero; L4: 0x43/0x44/0 (spec 4a)."""
    cascade = tuple(cascade)
    if len(cascade) != 4:
        raise PcError("cascade must have 4 slots")
    for lid in cascade:
        if lid and lid not in LAYERS:
            raise PcError("unknown cascade layer id 0x%02x" % lid)
    xts = cascade[:3]
    k = max(i + 1 for i, x in enumerate(xts) if x) if any(xts) else 0
    if not k:
        raise PcError("the data cascade needs at least one XTS layer")
    if any(x == 0 for x in xts[:k]) or xts[:k] not in XTS_CASCADES or cascade[3] not in (0, 0x43, 0x44):
        raise PcError("unknown cascade layer id at this position (not a supported cascade)")


def body_pack(meta, ms_field, slots, signer, rnd=os.urandom, size=BODY):
    check_cascade(meta["cascade"])
    flags = (meta["flags"] & ~F_L4) | (F_L4 if meta["cascade"][3] else 0)     # L4 flag always matches the cascade
    b = bytearray(rnd(size))
    struct.pack_into(">4sHHII", b, 0, MAGIC, FORMAT_VERSION, MIN_PROGRAM_VERSION, flags, meta["sector_size"])
    struct.pack_into(">QQQ", b, 16, meta["volume_size"], meta["data_offset"], meta["data_length"])
    b[40:48] = bytes(meta["cascade"]) + b"\x00" * (8 - len(meta["cascade"]))
    b[48:64] = b"\x00" * 16                       # reserved alg ids / future use, must be zero in v1
    b[64:128] = ms_field
    struct.pack_into(">HH", b, 128, len(slots), 0)
    o = FIXED
    for s in slots:
        b[o:o + KEYSLOT] = s
        o += KEYSLOT
    if flags & F_SIGNED:
        if o + SIGBLOCK > size:
            raise PcError("signature block does not fit")
        msg = b"PQV1 sig" + bytes(b[:o])
        (d_pk, d_sk), (s_pk, s_sk) = signer
        b[o:o + 32] = sha3_256(d_pk, s_pk)
        b[o + 32:o + 32 + 4627] = oqs.sig_sign("ml_dsa_87", msg, d_sk)
        b[o + 32 + 4627:o + SIGBLOCK] = oqs.sig_sign("slh_dsa_pure_shake_256s", msg, s_sk)
    if o > size:
        raise PcError("keyslots do not fit")
    return bytes(b)


def body_unpack(b, signer_pk=None):
    magic, ver, minprog, flags, sector = struct.unpack_from(">4sHHII", b, 0)
    if magic != MAGIC:
        raise PcError("bad magic")
    if ver != FORMAT_VERSION or minprog > MIN_PROGRAM_VERSION:
        raise PcError("unsupported format version %d (needs program %d)" % (ver, minprog))
    vsize, doff, dlen = struct.unpack_from(">QQQ", b, 16)
    cascade = tuple(x for x in b[40:44])
    if any(b[44:64]):
        raise PcError("reserved fields not zero")
    check_cascade(cascade)
    if bool(flags & F_L4) != bool(cascade[3]):
        raise PcError("L4 flag does not match the cascade")
    n, _ = struct.unpack_from(">HH", b, 128)
    if n > MAX_KEYSLOTS:
        raise PcError("too many keyslots")
    slots = [b[FIXED + i * KEYSLOT:FIXED + (i + 1) * KEYSLOT] for i in range(n)]
    o = FIXED + n * KEYSLOT
    if flags & F_SIGNED:
        if signer_pk is None:
            raise PcError("volume is signed: signer public key required")
        d_pk, s_pk = signer_pk
        msg = b"PQV1 sig" + bytes(b[:o])
        if b[o:o + 32] != sha3_256(d_pk, s_pk):
            raise PcError("signed by a different key")
        if not (oqs.sig_verify("ml_dsa_87", msg, b[o + 32:o + 32 + 4627], d_pk) and
                oqs.sig_verify("slh_dsa_pure_shake_256s", msg, b[o + 32 + 4627:o + SIGBLOCK], s_pk)):
            raise PcError("header signature invalid")
    return {"flags": flags, "sector_size": sector, "volume_size": vsize, "data_offset": doff,
            "data_length": dlen, "cascade": cascade, "ms_field": bytes(b[64:128]), "slots": slots}


# ---------------------------------------------------------------- header region
def seal_region(meta, password=b"", keyfile_hash=None, argon=(3, 65536), recipients=(), signer=None,
                ms=None, rnd=os.urandom):
    """Returns (region_bytes, ms). Mode chosen from inputs:
       password only -> P ; password + recipients -> P+K ; recipients only -> K."""
    ms = ms or rnd(64)
    salt = rnd(SALT)
    meta = dict(meta)
    flags = meta.get("flags", 0)
    if signer:
        flags |= F_SIGNED
    if len(recipients) > MAX_KEYSLOTS:
        raise PcError("at most %d recipients" % MAX_KEYSLOTS)
    if password or keyfile_hash:
        kp = k_pw(password, keyfile_hash, salt, *argon)
        if recipients:
            flags |= F_KEYSLOTS
            slots = [make_slot(pk, ms, b"PQV1 wrapPK", kp) for pk in recipients]
            ms_field = b"\x00" * 64
        else:
            slots, ms_field = [], ms
        meta["flags"] = flags
        body = body_pack(meta, ms_field, slots, signer, rnd)
        keys = header_keys(kp, salt)
        c = header_crypt(keys, body)
        return salt + c + kmac256(keys["k_mac"], salt + c, b"PQV1 hdr"), ms
    if not recipients:
        raise PcError("need a password, keyfiles or a recipient")
    if flags & F_HIDDEN:
        raise PcError("hidden volumes need a password (keypair-only mode is not deniable)")
    flags |= F_KEYPAIR_ONLY
    meta["flags"] = flags
    hk = rnd(64)
    slots = [make_slot(pk, hk, b"PQV1 wrapK", b"") for pk in recipients]
    table = struct.pack(">H", len(slots)) + b"".join(slots)
    body = body_pack(meta, ms, [], signer, rnd, size=BODY - len(table))
    keys = header_keys(hk, salt)
    c = header_crypt(keys, body)
    return salt + table + c + kmac256(keys["k_mac"], salt + table + c, b"PQV1 hdr"), ms


def open_region(region, password=b"", keyfile_hash=None, argon=(3, 65536), key=None, signer_pk=None):
    """Returns (meta, ms). Raises PcError on any failure (wrong secret, tamper, unsupported)."""
    if len(region) != REGION:
        raise PcError("region must be %d bytes" % REGION)
    salt, tag = region[:SALT], region[-TAG:]
    if password or keyfile_hash:
        kp = k_pw(password, keyfile_hash, salt, *argon)
        keys = header_keys(kp, salt)
        c = region[SALT:-TAG]
        if not hmac.compare_digest(kmac256(keys["k_mac"], salt + c, b"PQV1 hdr"), tag):
            raise PcError("wrong password/keyfiles or damaged header")
        meta = body_unpack(header_crypt(keys, c), signer_pk)
        if meta["flags"] & F_KEYSLOTS:
            if key is None:
                raise PcError("this volume also needs a private key")
            ms = try_slots(meta["slots"], key, b"PQV1 wrapPK", kp)
        else:
            ms = meta["ms_field"]
        return meta, ms
    if key is None:
        raise PcError("need a password, keyfiles or a private key")
    n = struct.unpack_from(">H", region, SALT)[0]
    if n == 0 or n > MAX_KEYSLOTS:
        raise PcError("not a keypair volume")
    t_end = SALT + 2 + n * KEYSLOT
    slots = [region[SALT + 2 + i * KEYSLOT:SALT + 2 + (i + 1) * KEYSLOT] for i in range(n)]
    hk = try_slots(slots, key, b"PQV1 wrapK", b"")
    keys = header_keys(hk, salt)
    c = region[t_end:-TAG]
    if not hmac.compare_digest(kmac256(keys["k_mac"], region[:t_end] + c, b"PQV1 hdr"), tag):
        raise PcError("damaged header")
    meta = body_unpack(header_crypt(keys, c), signer_pk)
    if not meta["flags"] & F_KEYPAIR_ONLY:
        raise PcError("flag mismatch")
    return meta, meta["ms_field"]


# ---------------------------------------------------------------- container layout (as VeraCrypt)
def container_layout(size, hidden_size=0, sector=512):
    """Outer data area = [128 KiB, size - 128 KiB). Hidden data sits at the end of the outer data area."""
    if size < 4 * REGION + 64 * sector or size % sector:
        raise PcError("bad container size")
    outer = {"volume_size": size, "data_offset": 2 * REGION, "data_length": size - 4 * REGION, "sector_size": sector}
    hidden = None
    if hidden_size:
        if hidden_size % sector or hidden_size >= outer["data_length"] // 2:
            raise PcError("hidden volume must be sector-aligned and under half the outer data area")
        hidden = {"volume_size": hidden_size, "data_offset": size - 2 * REGION - hidden_size,
                  "data_length": hidden_size, "sector_size": sector}
    return outer, hidden


def build_container(size, outer_secret, hidden_secret=None, hidden_size=0, cascade=DEFAULT_CASCADE, rnd=os.urandom):
    """Returns (bytes, {"outer": ms, "hidden": ms}). Data area is random fill (the C core encrypts data)."""
    o_meta, h_meta = container_layout(size, hidden_size)
    o_meta.update(cascade=cascade, flags=0)
    buf = bytearray(rnd(size))
    region, o_ms = seal_region(o_meta, rnd=rnd, **outer_secret)
    buf[0:REGION] = region
    backup, _ = seal_region(o_meta, ms=o_ms, rnd=rnd, **outer_secret)       # own salt
    buf[size - 2 * REGION:size - REGION] = backup
    out = {"outer": o_ms}
    if hidden_secret:
        h_meta.update(cascade=cascade, flags=F_HIDDEN)
        region, h_ms = seal_region(h_meta, rnd=rnd, **hidden_secret)
        buf[REGION:2 * REGION] = region
        backup, _ = seal_region(h_meta, ms=h_ms, rnd=rnd, **hidden_secret)
        buf[size - REGION:size] = backup
        out["hidden"] = h_ms
    return bytes(buf), out


def open_container(buf, secret, use_backup=False):
    """Tries the normal region, then the hidden region. Returns (which, meta, ms)."""
    n = len(buf)
    spots = ((n - 2 * REGION, "outer"), (n - REGION, "hidden")) if use_backup else ((0, "outer"), (REGION, "hidden"))
    errs = []
    for off, which in spots:
        try:
            meta, ms = open_region(buf[off:off + REGION], **secret)
            if (which == "hidden") != bool(meta["flags"] & F_HIDDEN):
                raise PcError("hidden flag does not match header position")
            return which, meta, ms
        except PcError as e:
            errs.append(str(e))
    # a region that authenticated but failed later says more than a MAC mismatch on the other region
    specific = [e for e in errs if not e.startswith("wrong password")]
    raise PcError("cannot open: %s" % (specific or errs)[0])
