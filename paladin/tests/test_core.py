#!/usr/bin/env python3
"""Paladin Crypt C core tests: primitives vs independent Python libraries, golden vectors, two-way interop
with the reference implementation, negative paths.

  PC_LIBOQS=.../liboqs.so PC_CORE=paladin/core/build/libpccore.so python3 -I paladin/tests/test_core.py
Set PC_SLOW=1 to include the PIM-0 (416 MiB Argon2id) vector.
"""
import ctypes as C, hashlib, json, os, sys, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ref"))
sys.path.insert(0, HERE)
import pcref as P  # noqa: E402
import test_ref as TR  # noqa: E402
from argon2.low_level import hash_secret_raw, Type  # noqa: E402
from Crypto.Cipher import ChaCha20  # noqa: E402
from Crypto.Hash import KMAC256  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402
from cryptography.hazmat.primitives.kdf.hkdf import HKDF  # noqa: E402

L = C.CDLL(os.environ.get("PC_CORE", os.path.join(HERE, "..", "core", "build", "libpccore.so")))
VEC = os.path.join(HERE, "..", "vectors")
FAST = TR.FAST
u8p = C.c_char_p


class Meta(C.Structure):
    _fields_ = [("flags", C.c_uint32), ("sector_size", C.c_uint32), ("volume_size", C.c_uint64),
                ("data_offset", C.c_uint64), ("data_length", C.c_uint64), ("cascade", C.c_uint8 * 4)]


class Pub(C.Structure):
    _fields_ = [("x", C.c_uint8 * 32), ("m", C.c_uint8 * 1568), ("h", C.c_uint8 * 7237)]


class Priv(C.Structure):
    _fields_ = [("pk", Pub), ("x", C.c_uint8 * 32), ("m", C.c_uint8 * 3168), ("h", C.c_uint8 * 7333)]


class SigPub(C.Structure):
    _fields_ = [("d", C.c_uint8 * 2592), ("s", C.c_uint8 * 64)]


class SigKey(C.Structure):
    _fields_ = [("pk", SigPub), ("d", C.c_uint8 * 4896), ("s", C.c_uint8 * 128)]


def sigkey_from(sg):
    (d_pk, d_sk), (s_pk, s_sk) = sg
    k = SigKey()
    C.memmove(k.pk.d, d_pk, 2592); C.memmove(k.pk.s, s_pk, 64); C.memmove(k.d, d_sk, 4896); C.memmove(k.s, s_sk, 128)
    return k


def sigpub_from(sg):
    p = SigPub()
    C.memmove(p.d, sg[0][0], 2592); C.memmove(p.s, sg[1][0], 64)
    return p


def buf(n):
    return C.create_string_buffer(n)


def to_meta(d):
    m = Meta(d["flags"], d["sector_size"], d["volume_size"], d["data_offset"], d["data_length"])
    for i, v in enumerate(d["cascade"][:4]):
        m.cascade[i] = v
    return m


def pub_from(pk):
    p = Pub()
    C.memmove(p.x, pk[0], 32); C.memmove(p.m, pk[1], 1568); C.memmove(p.h, pk[2], 7237)
    return p


def priv_from(key):
    k = Priv()
    k.pk = pub_from(key["pk"])
    C.memmove(k.x, key["sk"][0], 32); C.memmove(k.m, key["sk"][1], 3168); C.memmove(k.h, key["sk"][2], 7333)
    return k


def key_from_priv(k):
    return {"pk": (bytes(k.pk.x), bytes(k.pk.m), bytes(k.pk.h)), "sk": (bytes(k.x), bytes(k.m), bytes(k.h))}


def c_seal(meta, password=b"", kf=None, argon=FAST, recipients=(), ms=None, signer=None):
    region, ms_out = buf(P.REGION), buf(64)
    arr = (Pub * max(1, len(recipients)))(*[pub_from(r) for r in recipients]) if recipients else None
    sk = C.byref(signer) if signer is not None else None
    r = L.pc_seal_region_ex(region, C.byref(to_meta(meta)), password, C.c_size_t(len(password)), kf,
                            C.c_uint32(argon[0]), C.c_uint32(argon[1]), arr, len(recipients), sk, ms, ms_out)
    return r, region.raw, ms_out.raw


def c_open(region, password=b"", kf=None, argon=FAST, key=None, signer=None):
    m, ms = Meta(), buf(64)
    k = C.byref(priv_from(key)) if key else None
    sp = C.byref(signer) if signer is not None else None
    r = L.pc_open_region_ex(region, password, C.c_size_t(len(password)), kf, C.c_uint32(argon[0]), C.c_uint32(argon[1]),
                            k, sp, C.byref(m), ms)
    return r, m, ms.raw


class Primitives(unittest.TestCase):
    def test_sha3_shake(self):
        for n in list(range(0, 300)) + [1000, 4096, 65408]:
            d = os.urandom(n)
            o = buf(64); L.pc_t_sha3_256(o, d, C.c_size_t(n)); self.assertEqual(o.raw[:32], hashlib.sha3_256(d).digest(), n)
            L.pc_t_sha3_512(o, d, C.c_size_t(n)); self.assertEqual(o.raw, hashlib.sha3_512(d).digest(), n)
            for ol in (1, 64, 136, 137, 500):
                o2 = buf(ol); L.pc_t_shake256(o2, C.c_size_t(ol), d, C.c_size_t(n))
                self.assertEqual(o2.raw, hashlib.shake_256(d).digest(ol), (n, ol))

    def test_kmac256(self):
        for kl in (32, 64, 135, 136, 137, 300):
            for sl in (0, 8, 140):
                for xl in (0, 1, 135, 136, 200, 65472):
                    for ol in (32, 64, 100):
                        k, s, x = os.urandom(kl), os.urandom(sl), os.urandom(xl)
                        o = buf(ol)
                        L.pc_t_kmac256(o, C.c_size_t(ol), k, C.c_size_t(kl), s, C.c_size_t(sl), x, C.c_size_t(xl))
                        self.assertEqual(o.raw, KMAC256.new(key=k, mac_len=ol, custom=s).update(x).digest(), (kl, sl, xl, ol))

    def test_hkdf(self):
        for ikml, sl, il, ol in ((64, 64, 8, 168), (64, 0, 11, 64), (64, 0, 11, 144), (32, 17, 0, 1), (100, 200, 50, 300)):
            ikm, salt, info = os.urandom(ikml), os.urandom(sl), os.urandom(il)
            o = buf(ol)
            self.assertEqual(L.pc_hkdf_sha3_512(o, C.c_size_t(ol), ikm, C.c_size_t(ikml), salt, C.c_size_t(sl), info, C.c_size_t(il)), 0)
            ref = HKDF(algorithm=hashes.SHA3_512(), length=ol, salt=salt, info=info).derive(ikm)
            self.assertEqual(o.raw, ref, (ikml, sl, il, ol))

    def test_xchacha20(self):
        for n in (0, 1, 63, 64, 65, 1000, 65408):
            k, nonce, d = os.urandom(32), os.urandom(24), os.urandom(n)
            b = C.create_string_buffer(d, n)
            L.pc_xchacha20_xor(b, C.c_size_t(n), k, nonce)
            self.assertEqual(b.raw[:n], ChaCha20.new(key=k, nonce=nonce).encrypt(d), n)

    def test_aes256_ctr(self):
        for ctr0 in (os.urandom(16), b"\xff" * 16, b"\x00" * 8 + b"\xff" * 8):
            k, d = os.urandom(32), os.urandom(5000)
            b = C.create_string_buffer(d, len(d))
            L.pc_aes256_ctr_xor(b, C.c_size_t(len(d)), k, ctr0)
            ref = Cipher(algorithms.AES(k), modes.CTR(ctr0)).encryptor().update(d)
            self.assertEqual(b.raw[:len(d)], ref)

    def test_argon2id(self):
        for pw, salt, t, m in ((b"pw", os.urandom(64), 3, 65536), (os.urandom(100), os.urandom(64), 1, 8192)):
            o = buf(64)
            self.assertEqual(L.pc_argon2id(o, pw, C.c_size_t(len(pw)), salt, C.c_size_t(64), C.c_uint32(t), C.c_uint32(m)), 0)
            self.assertEqual(o.raw, hash_secret_raw(pw, salt, time_cost=t, memory_cost=m, parallelism=1, hash_len=64, type=Type.ID))

    def test_argon2_param_mapping(self):
        t, m = C.c_uint32(), C.c_uint32()
        for pim in range(-5, 45):
            L.pc_argon2_params(pim, C.byref(t), C.byref(m))
            self.assertEqual((t.value, m.value), P.argon2_params(pim), pim)

    def test_data_keys(self):
        ms = os.urandom(64)
        for cas in ((0x40, 0x41, 0x42, 0), (0x40, 0x41, 0x42, 0x43), (0x44, 0, 0x40, 0)):
            o = buf(512)
            n = L.pc_data_keys(ms, bytes(cas), o, C.c_size_t(512))
            self.assertEqual(o.raw[:n], b"".join(k for _, k in P.data_keys(ms, cas)))
        self.assertLess(L.pc_data_keys(ms, bytes((0x99, 0, 0, 0)), buf(512), C.c_size_t(512)), 0)


class L4(unittest.TestCase):
    def c_l4(self, fn, lid, key, unit, data):
        b = C.create_string_buffer(data, len(data))
        r = fn(C.c_uint8(lid), key, C.c_size_t(len(key)), C.c_uint64(unit), b, C.c_size_t(len(data)))
        return r, b.raw[:len(data)]

    def test_threefish_block_vs_reference_and_skein(self):
        try:
            import skein
        except ImportError:
            if os.environ.get("CI"):
                raise                                   # the oracle is mandatory in CI
            skein = None
        for k, t, b in TR.TF_KAT_IN + [(os.urandom(128), os.urandom(16), os.urandom(128)) for _ in range(16)]:
            o, back = C.create_string_buffer(128), C.create_string_buffer(128)
            L.pc_threefish1024_encrypt(k, t, b, o)
            self.assertEqual(o.raw[:128], P.threefish1024_encrypt(k, t, b))
            if skein:
                self.assertEqual(o.raw[:128], skein.threefish(k, t).encrypt_block(b))
            L.pc_threefish1024_decrypt(k, t, o.raw[:128], back)
            self.assertEqual(back.raw[:128], b)

    def test_layers_vs_reference(self):
        for lid, kl in ((0x43, 144), (0x44, 32)):
            for unit, n in ((0, 1), (12345, 3), (0xFFFFFFFF, 2), ((1 << 64) - 2, 2)):
                k, d = os.urandom(kl), os.urandom(512 * n)
                r, e = self.c_l4(L.pc_l4_encrypt, lid, k, unit, d)
                self.assertEqual((r, e), (0, P.l4_crypt(lid, k, unit, d)), (lid, unit))
                r, back = self.c_l4(L.pc_l4_decrypt, lid, k, unit, e)
                self.assertEqual((r, back), (0, d))

    def test_layers_bad_input(self):
        k = bytes(144)
        self.assertEqual(self.c_l4(L.pc_l4_encrypt, 0x43, k, 0, bytes(100))[0], -1)
        self.assertEqual(self.c_l4(L.pc_l4_encrypt, 0x43, k[:143], 0, bytes(512))[0], -1)
        self.assertEqual(self.c_l4(L.pc_l4_encrypt, 0x44, k[:31], 0, bytes(512))[0], -1)
        self.assertEqual(self.c_l4(L.pc_l4_encrypt, 0x44, k[:32], (1 << 64) - 1, bytes(1024))[0], -1)
        self.assertEqual(self.c_l4(L.pc_l4_encrypt, 0x40, k[:64], 0, bytes(512))[0], -5)
        self.assertEqual(self.c_l4(L.pc_l4_encrypt, 0x44, k[:32], (1 << 64) - 1, bytes(512))[0], 0)

    def test_c_vector_constants_match_vectors_json(self):
        v = {x["id"]: x for x in json.load(open(os.path.join(VEC, "vectors.json")))["vectors"]}
        src = open(os.path.join(HERE, "c", "test_vectors.c")).read()
        for h in [v["V6"]["ct_sha3_256"], v["V7"]["ct_sha3_256"], v["V8"]["sha3_256"], v["V9"]["sha3_256"],
                  v["V10"]["ct_sha3_256"], v["V11"]["ct_sha3_256"]] + \
                [k["ct"] for k in v["V6"]["threefish_kat"]]:
            self.assertIn('"%s"' % h, src)


def c_kf_write(kind, obj, pw=b"", argon=FAST):
    """obj: ctypes key struct; returns (rc, bytes)."""
    n = L.pc_keyfile_size(kind)
    out = buf(max(n, 1))
    r = L.pc_keyfile_write(out, C.c_size_t(n), kind, C.byref(obj), C.c_size_t(C.sizeof(obj)), pw, C.c_size_t(len(pw)),
                           C.c_uint32(argon[0]), C.c_uint32(argon[1]))
    return r, out.raw[:n]


def c_kf_read(data, pw, cls):
    kind, obj = C.c_int(0), cls()
    r = L.pc_keyfile_read(data, C.c_size_t(len(data)), pw, C.c_size_t(len(pw)), C.byref(kind), C.byref(obj), C.c_size_t(C.sizeof(obj)))
    return r, kind.value, obj


class KeyFiles(unittest.TestCase):
    PW = b"kf pw"

    def test_sizes(self):
        self.assertEqual([L.pc_keyfile_size(k) for k in (1, 2, 3, 4, 5)], [19562, 8901, 7872, 2720, -1])

    def test_c_writes_reference_reads(self):
        k, sg = TR.key(1), TR.signer()
        for kind, obj, want in ((1, priv_from(k), k), (2, pub_from(k["pk"]), k["pk"]),
                                (3, sigkey_from(sg), sg), (4, sigpub_from(sg), TR.signer_pk(sg))):
            r, f = c_kf_write(kind, obj, self.PW)
            self.assertEqual(r, len(f))
            self.assertEqual(P.keyfile_read(f, self.PW), (kind, want))

    def test_reference_writes_c_reads(self):
        k, sg = TR.key(1), TR.signer()
        for kind, obj, cls, ref in ((1, k, Priv, priv_from(k)), (2, k["pk"], Pub, pub_from(k["pk"])),
                                    (3, sg, SigKey, sigkey_from(sg)), (4, TR.signer_pk(sg), SigPub, sigpub_from(sg))):
            f = P.keyfile_write(kind, obj, self.PW, FAST)
            r, kk, got = c_kf_read(f, self.PW, cls)
            self.assertEqual((r, kk, bytes(got)), (0, kind, bytes(ref)))
            self.assertEqual(c_kf_read(f, self.PW, Meta)[:2], (-1, kind))        # wrong struct size: refused, kind told

    def test_negative(self):
        f = P.keyfile_write(3, TR.signer(), self.PW, FAST)
        self.assertEqual(c_kf_read(f, b"wrong", SigKey)[0], -2)
        self.assertEqual(c_kf_read(f, b"", SigKey)[0], -1)
        for pos in (0, 5, 7, 9, 13, 20, 40, 2700, 2730, 2800, 5000, len(f) - 1):
            g = bytearray(f); g[pos] ^= 1
            self.assertIn(c_kf_read(bytes(g), self.PW, SigKey)[0], (-2, -3, -4), pos)
        self.assertEqual(c_kf_read(f[:-1], self.PW, SigKey)[0], -3)
        self.assertEqual(c_kf_read(f + b"\0", self.PW, SigKey)[0], -3)
        self.assertEqual(c_kf_write(1, priv_from(TR.key(1)), b"")[0], -1)              # no unprotected private key
        self.assertEqual(c_kf_write(1, priv_from(TR.key(1)), self.PW, (3, 4096))[0], -1)  # cost bounds

    def test_v8_v9_byte_exact(self):
        v = {x["id"]: x for x in json.load(open(os.path.join(VEC, "vectors.json")))["vectors"]}
        k = TR.load_key(VEC, "recipient1.json")
        L.pc_t_rng_det(b"PC-V8", C.c_size_t(5))
        try:
            r, f8 = c_kf_write(1, priv_from(k), b"Paladin Crypt V8")
        finally:
            L.pc_t_rng_urandom()
        self.assertEqual(f8, open(os.path.join(VEC, v["V8"]["file"]), "rb").read())
        self.assertEqual(c_kf_write(2, pub_from(k["pk"]))[1], open(os.path.join(VEC, v["V9"]["file"]), "rb").read())


def c_data(casc, ms, unit, data, enc=True):
    ctx = C.c_void_p()
    r = L.pc_data_ctx_new(C.byref(ctx), bytes(casc), ms)
    if r:
        return r, None
    try:
        b = C.create_string_buffer(data, len(data))
        fn = L.pc_data_encrypt if enc else L.pc_data_decrypt
        r = fn(ctx, C.c_uint64(unit), b, C.c_size_t(len(data)))
        return r, b.raw[:len(data)]
    finally:
        L.pc_data_ctx_free(ctx)


class DataCascade(unittest.TestCase):
    def test_veracrypt_sector_known_answers_in_c(self):
        import zlib
        for name, (ids, crcs) in TR.VC_SECTOR_CRC.items():
            for case, want in enumerate(crcs):
                b = C.create_string_buffer(TR.VC_PLAIN * 4, 2048)
                for i, lid in enumerate(ids):
                    r = L.pc_xts_crypt(C.c_uint8(lid), TR.VC_KEY1[32 * i:32 * i + 32], TR.VC_KEY2[32 * i:32 * i + 32],
                                       C.c_uint64(0xFFFFFFFFFF - case), b, C.c_size_t(2048), 1)
                    self.assertEqual(r, 0)
                self.assertEqual(zlib.crc32(b.raw[:2048]), want, (name, case))

    def test_cascades_vs_reference(self):
        for casc in ((0x40, 0x41, 0x42, 0), (0x40, 0x41, 0x42, 0x43), (0x42, 0, 0, 0x44), (0x41, 0x42, 0, 0), (0x42, 0x40, 0, 0)):
            ms, d = os.urandom(64), os.urandom(1536)
            for unit in (0, 256, (1 << 64) - 3):
                r, e = c_data(casc, ms, unit, d)
                self.assertEqual((r, e), (0, P.cascade_crypt(casc, P.data_keys(ms, casc), unit, d)), (casc, unit))
                self.assertEqual(c_data(casc, ms, unit, e, enc=False), (0, d))

    def test_bad_cascades_and_input(self):
        ms = bytes(64)
        for bad, err in (((0x43, 0, 0, 0), -5), ((0, 0, 0, 0x43), -3), ((0x40, 0, 0, 0x40), -5), ((0x45, 0, 0, 0), -5), ((0, 0, 0, 0), -3),
                         ((0x40, 0x40, 0, 0), -5), ((0, 0x41, 0, 0), -5), ((0x41, 0x40, 0, 0), -5), ((0x40, 0, 0x41, 0), -5)):
            self.assertEqual(c_data(bad, ms, 0, bytes(512))[0], err, bad)
        self.assertEqual(c_data((0x40, 0, 0, 0), ms, 0, bytes(100))[0], -1)
        self.assertEqual(c_data((0x40, 0, 0, 0), ms, (1 << 64) - 1, bytes(1024))[0], -1)


WRITE_FN = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_uint64, C.POINTER(C.c_uint8), C.c_size_t)
READ_FN = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_uint64, C.POINTER(C.c_uint8), C.c_size_t)
PROG_FN = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_uint64, C.c_uint64)


class Secret(C.Structure):
    _fields_ = [("password", C.c_char_p), ("pwlen", C.c_size_t), ("keyfile_hash", C.c_char_p),
                ("t_cost", C.c_uint32), ("m_cost_kib", C.c_uint32),
                ("recipients", C.c_void_p), ("nrecipients", C.c_int), ("signer", C.c_void_p)]


def secret(pw=b"", recipients=(), argon=FAST):
    arr = (Pub * len(recipients))(*[pub_from(r) for r in recipients]) if recipients else None
    s = Secret(pw or None, len(pw), None, argon[0], argon[1], C.cast(arr, C.c_void_p) if arr else None, len(recipients), None)
    s._keep = arr
    return s


def c_create(size, outer, hidden=None, hidden_size=0, cascade=(0x40, 0x41, 0x42, 0), fill=0, fail_at=None, cancel_at=None):
    img = bytearray(size)
    calls = {"n": 0}

    def w(_io, off, buf, n):
        calls["n"] += 1
        if fail_at is not None and calls["n"] == fail_at:
            return 1
        img[off:off + n] = C.string_at(buf, n)
        return 0

    def prog(_c, done, total):
        return 1 if cancel_at is not None and done >= cancel_at else 0
    wf, pf = WRITE_FN(w), PROG_FN(prog)
    oms, hms = buf(64), buf(64)
    r = L.pc_create_container(wf, None, C.c_uint64(size), C.c_uint32(512), bytes(cascade), C.byref(outer),
                              C.byref(hidden) if hidden else None, C.c_uint64(hidden_size), fill, pf, None, oms, hms)
    return r, bytes(img), oms.raw, hms.raw


def c_open_container(img, sec, key=None, use_backup=0):
    def rd(_io, off, b, n):
        C.memmove(b, bytes(img[off:off + n]), n)
        return 0
    rf = READ_FN(rd)
    which, m, ms = C.c_int(-1), Meta(), buf(64)
    k = C.byref(priv_from(key)) if key else None
    r = L.pc_open_container(rf, None, C.c_uint64(len(img)), C.byref(sec), k, None, use_backup, C.byref(which), C.byref(m), ms)
    return r, which.value, m, ms.raw


class Containers(unittest.TestCase):
    SIZE = 2 << 20
    HID = 512 * 1024

    def check_area(self, img, ms, casc, off, length):
        d = img[off:off + length]
        plain = P.cascade_crypt(casc, P.data_keys(ms, casc), off // 512, d, encrypt=False)
        self.assertEqual(plain, bytes(length))

    def test_outer_and_hidden_full_format(self):
        casc = (0x40, 0x41, 0x42, 0x43)
        r, img, oms, hms = c_create(self.SIZE, secret(b"outer"), secret(b"hidden"), self.HID, casc)
        self.assertEqual(r, 0)
        o, h = P.container_layout(self.SIZE, self.HID)
        # outer data (before the hidden area) under outer keys, hidden area under hidden keys
        self.check_area(img, oms, casc, o["data_offset"], h["data_offset"] - o["data_offset"])
        self.check_area(img, hms, casc, h["data_offset"], self.HID)
        # C and the reference both open both volumes, from the headers and from the backups
        for pw, which, ms in ((b"outer", 0, oms), (b"hidden", 1, hms)):
            for bk in (0, 1):
                rr, wh, m, got = c_open_container(img, secret(pw), use_backup=bk)
                self.assertEqual((rr, wh, got), (0, which, ms), (pw, bk))
                self.assertEqual(tuple(m.cascade), casc)
                self.assertTrue(m.flags & 8)                                  # L4 flag follows the cascade
                rw, rm, rms = P.open_container(img, {"password": pw, "argon": FAST}, use_backup=bool(bk))
                self.assertEqual((rw, rms), (("outer", "hidden")[which], ms))
        self.assertEqual(c_open_container(img, secret(b"nope"))[0], -2)

    def test_no_hidden_regions_random_and_modes(self):
        k = TR.key(1)
        for sec, opener in ((secret(b"pw"), {}), (secret(b"pw", [k["pk"]]), {"key": k}), (secret(b"", [k["pk"]]), {"key": k})):
            r, img, oms, _ = c_create(self.SIZE, sec)
            self.assertEqual(r, 0)
            for off in (P.REGION, self.SIZE - P.REGION):
                self.assertLess(TR.chi2(img[off:off + P.REGION]), 400)          # random, like a hidden header
            rr, wh, m, got = c_open_container(img, sec, key=opener.get("key"))
            self.assertEqual((rr, wh, got), (0, 0, oms))
            self.check_area(img, oms, (0x40, 0x41, 0x42, 0), 2 * P.REGION, 4096)

    def test_refusals_cancel_and_io_errors(self):
        k = TR.key(1)
        self.assertEqual(c_create(self.SIZE, secret(b"o"), secret(b"", [k["pk"]]), self.HID)[0], -13)   # hidden needs pw
        self.assertEqual(c_create(self.SIZE, secret(b"o"), secret(b"h"), self.SIZE // 2)[0], -1)         # hidden too big
        self.assertEqual(c_create(1000, secret(b"o"))[0], -1)
        self.assertEqual(c_create(self.SIZE, secret(b"o"), cascade=(0x43, 0, 0, 0))[0], -5)
        self.assertEqual(c_create(self.SIZE, secret(b"o"), fill=7)[0], -1)
        self.assertEqual(c_create(self.SIZE, secret(b"o"), fail_at=3)[0], -17)
        self.assertEqual(c_create(self.SIZE, secret(b"o"), cancel_at=1)[0], -18)

    def test_quick_fill_writes_only_headers_and_hidden(self):
        r, img, oms, hms = c_create(self.SIZE, secret(b"o"), secret(b"h"), self.HID, fill=2)
        self.assertEqual(r, 0)
        o, h = P.container_layout(self.SIZE, self.HID)
        self.assertEqual(img[o["data_offset"]:h["data_offset"]], bytes(h["data_offset"] - o["data_offset"]))
        self.check_area(img, hms, (0x40, 0x41, 0x42, 0), h["data_offset"], self.HID)

    def test_reference_container_opens_in_c(self):
        img, ms = P.build_container(self.SIZE, {"password": b"o", "argon": FAST}, {"password": b"h", "argon": FAST}, self.HID)
        self.assertEqual(c_open_container(img, secret(b"h"))[1:4:2], (1, ms["hidden"]))
        self.assertEqual(c_open_container(img, secret(b"o"))[1:4:2], (0, ms["outer"]))

    def test_header_cascade_rules(self):
        for casc, err in (((0x43, 0, 0, 0), -5), ((0, 0, 0, 0x43), -3), ((0x40, 0x40, 0x40, 0x40), -5)):
            region = buf(P.REGION)
            m = to_meta(dict(TR.META, cascade=casc))
            r = L.pc_seal_region_ex(region, C.byref(m), b"pw", C.c_size_t(2), None, C.c_uint32(FAST[0]), C.c_uint32(FAST[1]),
                                    None, 0, None, None, buf(64))
            self.assertEqual(r, err, casc)
        # a header whose L4 flag disagrees with its cascade is refused by both implementations
        r0, _ = P.seal_region(TR.META, password=b"pw", argon=FAST)
        bad = TR.reseal_body(r0, b"pw", lambda b: b.__setitem__(slice(8, 12), (8).to_bytes(4, "big")))
        with self.assertRaises(P.PcError):
            P.open_region(bad, password=b"pw", argon=FAST)
        self.assertEqual(c_open(bad, b"pw")[0], -3)


class Golden(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = {x["id"]: x for x in json.load(open(os.path.join(VEC, "vectors.json")))["vectors"]}
        cls.k1 = TR.load_key(VEC, "recipient1.json")

    def region(self, vid):
        return open(os.path.join(VEC, self.v[vid]["file"]), "rb").read()

    def test_v1_open(self):
        r, m, ms = c_open(self.region("V1"), b"Paladin Crypt V1")
        self.assertEqual((r, ms.hex()), (0, self.v["V1"]["ms"]))
        self.assertEqual(bytes(m.cascade), bytes(P.DEFAULT_CASCADE))

    def test_v1_seal_byte_exact(self):
        L.pc_t_rng_det(b"PC-V1", C.c_size_t(5))
        r, region, ms = c_seal(TR.META, b"Paladin Crypt V1")
        L.pc_t_rng_urandom()
        self.assertEqual(r, 0)
        self.assertEqual(hashlib.sha3_256(region).hexdigest(), self.v["V1"]["region_sha3_256"])

    def test_v1_data_keys(self):
        o = buf(512)
        n = L.pc_data_keys(bytes.fromhex(self.v["V1"]["ms"]), bytes((0x40, 0x41, 0x42, 0x43)), o, C.c_size_t(512))
        self.assertEqual(o.raw[:n].hex(), "".join(k for _, k in self.v["V1"]["data_keys"]))

    @unittest.skipUnless(os.environ.get("PC_SLOW"), "PC_SLOW=1 for the 416 MiB Argon2id vector")
    def test_v2_pim0(self):
        t, m = P.argon2_params(0)
        r, _, ms = c_open(self.region("V2"), b"Paladin Crypt V2", argon=(t, m))
        self.assertEqual((r, ms.hex()), (0, self.v["V2"]["ms"]))
        L.pc_t_rng_det(b"PC-V2", C.c_size_t(5))
        r, region, _ = c_seal(TR.META, b"Paladin Crypt V2", argon=(t, m))
        L.pc_t_rng_urandom()
        self.assertEqual(hashlib.sha3_256(region).hexdigest(), self.v["V2"]["region_sha3_256"])

    def test_v3_modePK(self):
        r, m, ms = c_open(self.region("V3"), b"Paladin Crypt V3", key=self.k1)
        self.assertEqual((r, ms.hex()), (0, self.v["V3"]["ms"]))
        self.assertTrue(m.flags & P.F_KEYSLOTS)

    def test_v4_modeK(self):
        r, m, ms = c_open(self.region("V4"), key=self.k1)
        self.assertEqual((r, ms.hex()), (0, self.v["V4"]["ms"]))
        self.assertTrue(m.flags & P.F_KEYPAIR_ONLY)

    def test_v5_combiner(self):
        z = lambda n, c: bytes([c]) * n  # noqa: E731
        pk = pub_from((z(32, 1), z(1568, 2), z(7237, 3)))
        o = buf(64)
        L.pc_combine(o, z(32, 0x11), z(32, 0x22), z(32, 0x33), C.byref(pk), z(32, 4), z(1568, 5), z(14421, 6))
        self.assertEqual(o.raw.hex(), self.v["V5"]["ss"])


class Interop(unittest.TestCase):
    def setUp(self):
        L.pc_t_rng_urandom()

    def test_c_keygen_used_by_python(self):
        k = Priv()
        self.assertEqual(L.pc_keygen(C.byref(k)), 0)
        key = key_from_priv(k)
        r, ms = P.seal_region(TR.META, recipients=[key["pk"]])
        rc, _, got = c_open(r, key=key)
        self.assertEqual((rc, got), (0, ms))
        self.assertEqual(P.open_region(r, key=key)[1], ms)

    def test_c_seal_python_open_all_modes(self):
        k1, k2 = TR.key(1), TR.key(2)
        cases = [dict(password=b"pw"), dict(password=b"pw", kf=b"\x07" * 64), dict(password=b"pw", recipients=[k1["pk"], k2["pk"]]),
                 dict(recipients=[k1["pk"]])]
        for case in cases:
            rc, region, ms = c_seal(TR.META, **case)
            self.assertEqual(rc, 0, case)
            kw = {"argon": FAST}
            if "password" in case: kw["password"] = case["password"]
            if "kf" in case: kw["keyfile_hash"] = case["kf"]
            if "recipients" in case: kw["key"] = k1
            meta, got = P.open_region(region, **kw)
            self.assertEqual(got, ms, case)
            self.assertLess(TR.chi2(region), 330) if "password" in case else None

    def test_python_seal_c_open_all_modes(self):
        k1 = TR.key(1)
        for case in (dict(password=b"pw"), dict(password=b"pw", keyfile_hash=b"\x09" * 64),
                     dict(password=b"pw", recipients=[TR.key(3)["pk"], k1["pk"]]), dict(recipients=[TR.key(2)["pk"], k1["pk"]])):
            region, ms = P.seal_region(TR.META, argon=FAST, **case)
            rc, _, got = c_open(region, case.get("password", b""), case.get("keyfile_hash"), key=k1 if "recipients" in case else None)
            self.assertEqual((rc, got), (0, ms), case)

    def test_hidden_meta_and_container(self):
        buf_, ms = P.build_container(8 << 20, {"password": b"o", "argon": FAST}, {"password": b"h", "argon": FAST}, 1 << 20)
        rc, m, got = c_open(buf_[P.REGION:2 * P.REGION], b"h")
        self.assertEqual((rc, got), (0, ms["hidden"]))
        self.assertTrue(m.flags & P.F_HIDDEN)
        self.assertEqual(m.data_offset, (8 << 20) - 2 * P.REGION - (1 << 20))


class Signed(unittest.TestCase):
    def setUp(self):
        L.pc_t_rng_urandom()

    def test_python_signed_c_verifies(self):
        sg = TR.signer()
        for case in (dict(password=b"pw"), dict(password=b"pw", recipients=[TR.key(1)["pk"]]), dict(recipients=[TR.key(1)["pk"]])):
            r, ms = P.seal_region(TR.META, argon=FAST, signer=sg, **case)
            rc, m, got = c_open(r, case.get("password", b""), key=TR.key(1) if "recipients" in case else None, signer=sigpub_from(sg))
            self.assertEqual((rc, got), (0, ms), case)
            self.assertTrue(m.flags & P.F_SIGNED)

    def test_c_signed_python_verifies(self):
        sg = TR.signer()
        for case in (dict(password=b"pw"), dict(password=b"pw", recipients=[TR.key(2)["pk"]]), dict(recipients=[TR.key(2)["pk"]])):
            rc, r, ms = c_seal(TR.META, signer=sigkey_from(sg), **case)
            self.assertEqual(rc, 0, case)
            kw = {"argon": FAST, "signer_pk": TR.signer_pk(sg)}
            if "password" in case: kw["password"] = case["password"]
            if "recipients" in case: kw["key"] = TR.key(2)
            self.assertEqual(P.open_region(r, **kw)[1], ms, case)
            rc, _, got = c_open(r, case.get("password", b""), key=TR.key(2) if "recipients" in case else None, signer=sigpub_from(sg))
            self.assertEqual((rc, got), (0, ms))

    def test_c_keygen_signer(self):
        k = SigKey()
        self.assertEqual(L.pc_sig_keygen(C.byref(k)), 0)
        rc, r, ms = c_seal(TR.META, b"pw", signer=k)
        self.assertEqual(rc, 0)
        sg = ((bytes(k.pk.d), bytes(k.d)), (bytes(k.pk.s), bytes(k.s)))
        self.assertEqual(P.open_region(r, password=b"pw", argon=FAST, signer_pk=TR.signer_pk(sg))[1], ms)

    def test_wrong_signer_and_bad_sig(self):
        sg = TR.signer()
        r, _ = P.seal_region(TR.META, password=b"pw", argon=FAST, signer=sg)
        other = (P.oqs.sig_keypair("ml_dsa_87"), P.oqs.sig_keypair("slh_dsa_pure_shake_256s"))
        self.assertEqual(c_open(r, b"pw", signer=sigpub_from(other))[0], -15)
        for off in (P.FIXED + 32 + 100, P.FIXED + 32 + 4627 + 500):     # inside ML-DSA, inside SLH-DSA
            r2 = TR.reseal_body(r, b"pw", lambda b, o=off: b.__setitem__(o, b[o] ^ 1))
            self.assertEqual(c_open(r2, b"pw", signer=sigpub_from(sg))[0], -16, off)
        r3 = TR.reseal_body(r, b"pw", lambda b: b.__setitem__(90, b[90] ^ 1))   # signed field (MS) changed
        self.assertEqual(c_open(r3, b"pw", signer=sigpub_from(sg))[0], -16)

    def test_fit(self):
        k = sigkey_from(TR.signer())
        self.assertEqual(c_seal(TR.META, b"pw", recipients=[TR.key(1)["pk"], TR.key(2)["pk"]], signer=k)[0], -12)


class Negative(unittest.TestCase):
    def setUp(self):
        L.pc_t_rng_urandom()

    def test_wrong_password_and_tamper(self):
        rc, region, _ = c_seal(TR.META, b"pw")
        self.assertEqual(c_open(region, b"pX")[0], -2)
        for off in (0, 64, 30000, P.REGION - 65, P.REGION - 1):
            bad = bytearray(region); bad[off] ^= 1
            self.assertEqual(c_open(bytes(bad), b"pw")[0], -2, off)

    def test_need_key_and_wrong_key(self):
        _, region, _ = c_seal(TR.META, b"pw", recipients=[TR.key(1)["pk"]])
        self.assertEqual(c_open(region, b"pw")[0], -6)
        self.assertEqual(c_open(region, b"pw", key=TR.key(2))[0], -7)
        self.assertEqual(c_open(region, key=TR.key(1))[0], -3)      # password-mode region read as keypair table

    def test_modeK_wrong_key_and_tamper(self):
        _, region, _ = c_seal(TR.META, recipients=[TR.key(1)["pk"]])
        self.assertEqual(c_open(region, key=TR.key(2))[0], -7)
        bad = bytearray(region); bad[P.REGION - 1] ^= 1
        self.assertEqual(c_open(bytes(bad), key=TR.key(1))[0], -2)
        bad = bytearray(region); bad[66 + 5] ^= 1                     # ciphertext in keyslot -> slot fails
        self.assertEqual(c_open(bytes(bad), key=TR.key(1))[0], -7)

    def test_body_checks(self):
        rp, _ = P.seal_region(TR.META, password=b"pw", argon=FAST)
        for mut, code in ((lambda b: b.__setitem__(43, 0x7f), -5), (lambda b: b.__setitem__(4, 9), -4),
                          (lambda b: b.__setitem__(50, 1), -3), (lambda b: b.__setitem__(0, 0), -3)):
            self.assertEqual(c_open(TR.reseal_body(rp, b"pw", mut), b"pw")[0], code)

    def test_signed_header_needs_signer(self):
        r, _ = P.seal_region(TR.META, password=b"pw", argon=FAST, signer=TR.signer())
        self.assertEqual(c_open(r, b"pw")[0], -14)

    def test_limits(self):
        ks = [TR.key(i)["pk"] for i in (1, 2, 3, 4)]
        self.assertEqual(c_seal(TR.META, b"pw", recipients=ks)[0], -1)
        self.assertEqual(c_seal(dict(TR.META, flags=P.F_HIDDEN), recipients=ks[:1])[0], -13)
        self.assertEqual(c_seal(TR.META)[0], -1)
        L.pc_t_rng_none()
        self.assertNotEqual(c_seal(TR.META, b"pw")[0], 0)
        L.pc_t_rng_urandom()


if __name__ == "__main__":
    L.pc_t_rng_urandom()
    unittest.main(verbosity=1)
