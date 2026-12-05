#!/usr/bin/env python3
"""Paladin Crypt reference-implementation test suite + golden-vector writer.

  PC_LIBOQS=/path/liboqs.so python3 -I paladin/tests/test_ref.py            # run all tests
  PC_LIBOQS=... python3 -I paladin/tests/test_ref.py --write-vectors DIR    # (re)write golden vectors
  PC_LIBOQS=... python3 -I paladin/tests/test_ref.py --check-vectors DIR    # vectors still open/verify
  PC_LIBOQS=... python3 -I paladin/tests/test_ref.py --write-l4-vectors DIR # add/replace V6-V11 only
"""
import hashlib, json, os, struct, sys, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ref"))
import pcref as P  # noqa: E402

FAST = (3, 65536)          # test-only Argon2id cost (64 MiB); real volumes use argon2_params(pim)


def det_rng(seed):
    """Deterministic byte stream for golden vectors (SHAKE256 counter mode)."""
    state = {"n": 0}

    def rnd(k):
        state["n"] += 1
        return hashlib.shake_256(seed + struct.pack(">Q", state["n"])).digest(k)
    return rnd


def chi2(b):
    c = [0] * 256
    for v in b:
        c[v] += 1
    e = len(b) / 256.0
    return sum((x - e) ** 2 / e for x in c)


META = {"volume_size": 8 << 20, "data_offset": 131072, "data_length": (8 << 20) - 262144,
        "sector_size": 512, "cascade": P.DEFAULT_CASCADE, "flags": 0}

# L4 vector inputs (V6 Threefish-1024 layer, V7 XChaCha20 layer): two units across the 2^32 boundary
L4_UNIT = 0xFFFFFFFF
L4_PLAIN = bytes((i * 7 + 3) & 0xFF for i in range(1024))
L4_KEYS = {0x43: bytes(range(144)), 0x44: bytes(range(32))}
# raw Threefish-1024 KATs: (key, tweak, plaintext)
TF_KAT_IN = [(bytes(128), bytes(16), bytes(128)),
             (bytes(range(0x10, 0x90)), bytes(range(16)), bytes(range(0xFF, 0x7F, -1)))]
# Skein 1.3 (1 Oct 2010) Appendix C: first 16 result bytes for message 0xFF (C.2 Skein-512-512, C.3 Skein-1024-1024)
SKEIN13_APPX_C = {512: "71b7bce6fe6452227b9ced6014249e5b", 1024: "e62c05802ea0152407cdd8787fda9e35"}

# VeraCrypt Common/Tests.c TestSectorBufEncryption (f38c809): key1, key2 (0..255 with IEEE 1619 vector 14 key2 over
# the first 32 bytes), plaintext = vector 14 plaintext in each of 4 units, first unit 0xFFFFFFFFFF - case,
# CRC32 of the 4 encrypted units per EA. EAs listed in VeraCrypt array order (encrypted first-to-last).
VC_KEY1 = bytes.fromhex("2718281828459045235360287471352662497757247093699959574966967627"
                        "3141592653589793238462643383279502884197169399375105820974944592"
                        "000000ffffffffff00000000000102030405060708090a0b0c0d0e0f10111213")
VC_KEY2 = bytes.fromhex("3141592653589793238462643383279502884197169399375105820974944592") + bytes(range(32, 96))
VC_PLAIN = bytes(range(256)) * 2
VC_SECTOR_CRC = {
    "AES": ((0x40,), (0x888f2990, 0xea28ea34, 0xe058f5a2, 0x10473dc9)),
    "Serpent": ((0x42,), (0x7edfecb3, 0x357baaaa, 0xc7b9fca5, 0xb5263e0c)),
    "Twofish": ((0x41,), (0x91525124, 0x2895cc47, 0x6bee346d, 0xb1c45759)),
    "AES-Twofish": ((0x41, 0x40), (0x6cea7fa2, 0x69052c4c, 0x88db8de5, 0xf16fd8c5)),
    "AES-Twofish-Serpent": ((0x42, 0x41, 0x40), (0xa2d7d82a, 0xdbf76412, 0xdf0ea03e, 0xdadedff7)),
    "Serpent-AES": ((0x40, 0x42), (0x6dd133b3, 0x0e5717d2, 0x39f83cd9, 0x8a79fa2c)),
    "Serpent-Twofish-AES": ((0x40, 0x41, 0x42), (0xe536daf8, 0x3ae89e7f, 0x2cc1301a, 0xcac7bdc7)),
    "Twofish-Serpent": ((0x42, 0x41), (0x2686c859, 0x8a201780, 0x8dd13796, 0xe95196cb)),
}

_KEYS = {}


def key(i):
    if i not in _KEYS:
        _KEYS[i] = P.recipient_keygen()
    return _KEYS[i]


def signer():
    if "signer" not in _KEYS:
        _KEYS["signer"] = (P.oqs.sig_keypair("ml_dsa_87"), P.oqs.sig_keypair("slh_dsa_pure_shake_256s"))
    return _KEYS["signer"]


def signer_pk(s):
    return (s[0][0], s[1][0])


def reseal_body(region, password, body_mut):
    """Decrypt a mode-P region, mutate the body, re-encrypt with the same keys (valid MAC)."""
    salt = region[:P.SALT]
    keys = P.header_keys(P.k_pw(password, None, salt, *FAST), salt)
    body = bytearray(P.header_crypt(keys, region[P.SALT:-P.TAG]))
    body_mut(body)
    c = P.header_crypt(keys, bytes(body))
    return salt + c + P.kmac256(keys["k_mac"], salt + c, b"PQV1 hdr")


class ModeP(unittest.TestCase):
    def setUp(self):
        self.region, self.ms = P.seal_region(META, password=b"correct horse", argon=FAST)

    def test_roundtrip(self):
        meta, ms = P.open_region(self.region, password=b"correct horse", argon=FAST)
        self.assertEqual(ms, self.ms)
        self.assertEqual(meta["volume_size"], META["volume_size"])
        self.assertEqual(meta["cascade"], P.DEFAULT_CASCADE)
        self.assertEqual(len(self.region), P.REGION)

    def test_wrong_password(self):
        with self.assertRaises(P.PcError):
            P.open_region(self.region, password=b"correct horsf", argon=FAST)

    def test_wrong_argon_cost(self):
        with self.assertRaises(P.PcError):
            P.open_region(self.region, password=b"correct horse", argon=(4, 65536))

    def test_keyfile_is_second_factor(self):
        r, _ = P.seal_region(META, password=b"pw", keyfile_hash=b"\x11" * 64, argon=FAST)
        P.open_region(r, password=b"pw", keyfile_hash=b"\x11" * 64, argon=FAST)
        with self.assertRaises(P.PcError):
            P.open_region(r, password=b"pw", argon=FAST)

    def test_tamper_every_part(self):
        for off in (0, 63, 64, 1000, P.REGION - P.TAG - 1, P.REGION - P.TAG, P.REGION - 1):
            bad = bytearray(self.region)
            bad[off] ^= 1
            with self.assertRaises(P.PcError, msg="offset %d" % off):
                P.open_region(bytes(bad), password=b"correct horse", argon=FAST)

    def test_truncated(self):
        with self.assertRaises(P.PcError):
            P.open_region(self.region[:-1], password=b"correct horse", argon=FAST)

    def test_region_looks_random(self):
        self.assertLess(chi2(self.region), 330)

    def test_unknown_cascade_id_refused(self):
        r = reseal_body(self.region, b"correct horse", lambda b: b.__setitem__(43, 0x7f))
        with self.assertRaisesRegex(P.PcError, "unknown cascade"):
            P.open_region(r, password=b"correct horse", argon=FAST)

    def test_future_version_refused(self):
        r = reseal_body(self.region, b"correct horse", lambda b: struct.pack_into(">H", b, 4, 2))
        with self.assertRaisesRegex(P.PcError, "unsupported format"):
            P.open_region(r, password=b"correct horse", argon=FAST)

    def test_reserved_nonzero_refused(self):
        r = reseal_body(self.region, b"correct horse", lambda b: b.__setitem__(50, 1))
        with self.assertRaisesRegex(P.PcError, "reserved"):
            P.open_region(r, password=b"correct horse", argon=FAST)

    def test_bad_magic_refused(self):
        r = reseal_body(self.region, b"correct horse", lambda b: b.__setitem__(0, ord("X")))
        with self.assertRaisesRegex(P.PcError, "magic"):
            P.open_region(r, password=b"correct horse", argon=FAST)

    def test_password_change_keeps_data_keys(self):
        r2, ms2 = P.seal_region(META, password=b"new password", argon=FAST, ms=self.ms)
        self.assertEqual(ms2, self.ms)
        self.assertNotEqual(r2[:64], self.region[:64])
        self.assertEqual(P.data_keys(self.ms, P.DEFAULT_CASCADE), P.data_keys(ms2, P.DEFAULT_CASCADE))


class DataKeys(unittest.TestCase):
    def test_layers_independent_and_sized(self):
        ks = P.data_keys(b"\x42" * 64, (0x40, 0x41, 0x42, 0x43))
        self.assertEqual([len(k) for _, k in ks], [64, 64, 64, 144])
        self.assertEqual(len({k[:32] for _, k in ks}), 4)

    def test_position_matters(self):
        a = dict(P.data_keys(b"\x42" * 64, (0x40, 0x41, 0x42, 0)))
        b = dict(P.data_keys(b"\x42" * 64, (0x41, 0x40, 0x42, 0)))
        self.assertNotEqual(a[0x40], b[0x40])

    def test_unknown_layer(self):
        with self.assertRaises(P.PcError):
            P.data_keys(b"\x00" * 64, (0x99,))


class Argon2Mapping(unittest.TestCase):
    def test_matches_veracrypt_examples(self):        # Common/Pkcs5.c get_argon2_params doc examples
        self.assertEqual(P.argon2_params(0), (6, 425984))
        self.assertEqual(P.argon2_params(12), (6, 425984))
        self.assertEqual(P.argon2_params(31), (13, 1048576))
        self.assertEqual(P.argon2_params(32), (14, 1048576))
        self.assertEqual(P.argon2_params(1), (3, 65536))
        self.assertEqual(P.argon2_params(-5), (6, 425984))


class ModePK(unittest.TestCase):
    def test_needs_both_factors(self):
        r, ms = P.seal_region(META, password=b"pw", argon=FAST, recipients=[key(1)["pk"]])
        meta, got = P.open_region(r, password=b"pw", argon=FAST, key=key(1))
        self.assertEqual(got, ms)
        self.assertTrue(meta["flags"] & P.F_KEYSLOTS)
        self.assertEqual(meta["ms_field"], b"\x00" * 64)
        with self.assertRaisesRegex(P.PcError, "private key"):
            P.open_region(r, password=b"pw", argon=FAST)
        with self.assertRaises(P.PcError):
            P.open_region(r, password=b"pw", argon=FAST, key=key(2))
        with self.assertRaises(P.PcError):
            P.open_region(r, password=b"wrong", argon=FAST, key=key(1))
        with self.assertRaises(P.PcError):
            P.open_region(r, key=key(1))
        self.assertLess(chi2(r), 330)                 # still deniable

    def test_three_recipients_each_open(self):
        r, ms = P.seal_region(META, password=b"pw", argon=FAST, recipients=[key(i)["pk"] for i in (1, 2, 3)])
        for i in (1, 2, 3):
            self.assertEqual(P.open_region(r, password=b"pw", argon=FAST, key=key(i))[1], ms)

    def test_four_recipients_refused(self):
        with self.assertRaises(P.PcError):
            P.seal_region(META, password=b"pw", argon=FAST, recipients=[key(i)["pk"] for i in (1, 2, 3, 4)])


class ModeK(unittest.TestCase):
    def test_each_recipient_opens(self):
        r, ms = P.seal_region(META, recipients=[key(1)["pk"], key(2)["pk"]])
        for i in (1, 2):
            meta, got = P.open_region(r, key=key(i))
            self.assertEqual(got, ms)
            self.assertTrue(meta["flags"] & P.F_KEYPAIR_ONLY)
        with self.assertRaises(P.PcError):
            P.open_region(r, key=key(3))
        with self.assertRaises(P.PcError):
            P.open_region(r, password=b"anything", argon=FAST)

    def test_tamper_keyslot_and_body(self):
        r, _ = P.seal_region(META, recipients=[key(1)["pk"]])
        for off in (64, 65, 66 + 100, 66 + P.KEYSLOT + 10, P.REGION - 1):
            bad = bytearray(r)
            bad[off] ^= 1
            with self.assertRaises(P.PcError, msg="offset %d" % off):
                P.open_region(bytes(bad), key=key(1))

    def test_hidden_refused_without_password(self):
        m = dict(META, flags=P.F_HIDDEN)
        with self.assertRaisesRegex(P.PcError, "hidden"):
            P.seal_region(m, recipients=[key(1)["pk"]])


class Signed(unittest.TestCase):
    def test_signed_password_volume(self):
        s = signer()
        r, ms = P.seal_region(META, password=b"pw", argon=FAST, signer=s)
        meta, got = P.open_region(r, password=b"pw", argon=FAST, signer_pk=signer_pk(s))
        self.assertEqual(got, ms)
        self.assertTrue(meta["flags"] & P.F_SIGNED)
        with self.assertRaisesRegex(P.PcError, "signer public key"):
            P.open_region(r, password=b"pw", argon=FAST)
        other = (P.oqs.sig_keypair("ml_dsa_87"), P.oqs.sig_keypair("slh_dsa_pure_shake_256s"))
        with self.assertRaisesRegex(P.PcError, "different key"):
            P.open_region(r, password=b"pw", argon=FAST, signer_pk=signer_pk(other))

    def test_signature_checked_not_just_fingerprint(self):
        s = signer()
        r, _ = P.seal_region(META, password=b"pw", argon=FAST, signer=s)
        off = P.FIXED + 32 + 100                      # inside the ML-DSA signature
        r2 = reseal_body(r, b"pw", lambda b: b.__setitem__(off, b[off] ^ 1))
        with self.assertRaisesRegex(P.PcError, "signature invalid"):
            P.open_region(r2, password=b"pw", argon=FAST, signer_pk=signer_pk(s))

    def test_signed_keypair_volume_one_recipient(self):
        s = signer()
        r, ms = P.seal_region(META, recipients=[key(1)["pk"]], signer=s)
        self.assertEqual(P.open_region(r, key=key(1), signer_pk=signer_pk(s))[1], ms)

    def test_budget_signed_plus_two_slots_refused(self):
        with self.assertRaisesRegex(P.PcError, "does not fit"):
            P.seal_region(META, password=b"pw", argon=FAST, recipients=[key(1)["pk"], key(2)["pk"]], signer=signer())


class Container(unittest.TestCase):
    SIZE = 8 << 20

    def test_outer_and_hidden(self):
        outer = {"password": b"outer pw", "argon": FAST}
        hidden = {"password": b"hidden pw", "argon": FAST}
        buf, ms = P.build_container(self.SIZE, outer, hidden, hidden_size=1 << 20)
        w, meta, got = P.open_container(buf, outer)
        self.assertEqual((w, got), ("outer", ms["outer"]))
        w, hmeta, got = P.open_container(buf, hidden)
        self.assertEqual((w, got), ("hidden", ms["hidden"]))
        self.assertTrue(hmeta["flags"] & P.F_HIDDEN)
        # hidden data lies inside the outer data area and does not touch any header region
        self.assertGreaterEqual(hmeta["data_offset"], meta["data_offset"])
        self.assertLessEqual(hmeta["data_offset"] + hmeta["data_length"], meta["data_offset"] + meta["data_length"])
        # backups open on their own
        self.assertEqual(P.open_container(buf, outer, use_backup=True)[2], ms["outer"])
        self.assertEqual(P.open_container(buf, hidden, use_backup=True)[2], ms["hidden"])
        # backup headers use their own salt
        self.assertNotEqual(buf[:64], buf[self.SIZE - 2 * P.REGION:self.SIZE - 2 * P.REGION + 64])
        with self.assertRaises(P.PcError):
            P.open_container(buf, {"password": b"neither", "argon": FAST})

    def test_no_hidden_regions_indistinguishable(self):
        with_h, _ = P.build_container(self.SIZE, {"password": b"a", "argon": FAST}, {"password": b"b", "argon": FAST}, 1 << 20)
        without, _ = P.build_container(self.SIZE, {"password": b"a", "argon": FAST})
        for buf in (with_h, without):
            for s in (0, P.REGION, self.SIZE - 2 * P.REGION, self.SIZE - P.REGION):
                self.assertLess(chi2(buf[s:s + P.REGION]), 330)

    def test_hidden_flag_position_enforced(self):
        buf, _ = P.build_container(self.SIZE, {"password": b"a", "argon": FAST}, {"password": b"b", "argon": FAST}, 1 << 20)
        swapped = buf[P.REGION:2 * P.REGION] + buf[0:P.REGION] + buf[2 * P.REGION:]
        with self.assertRaisesRegex(P.PcError, "hidden flag"):
            P.open_container(swapped, {"password": b"b", "argon": FAST})

    def test_bad_sizes(self):
        with self.assertRaises(P.PcError):
            P.container_layout(1000)
        with self.assertRaises(P.PcError):
            P.container_layout(self.SIZE, hidden_size=self.SIZE // 2)


class L4Layers(unittest.TestCase):
    def test_threefish_matches_skein_reference(self):
        try:
            import skein
        except ImportError:
            if os.environ.get("CI"):
                raise                                   # the oracle is mandatory in CI
            self.skipTest("pyskein not installed (CI installs it)")
        # the oracle itself must be Skein 1.3 (C240): check it against the specification's Appendix C
        for bits, h in SKEIN13_APPX_C.items():
            self.assertEqual(getattr(skein, "skein%d" % bits)(b"\xff").hexdigest()[:32], h)
        for k, t, b in TF_KAT_IN + [(os.urandom(128), os.urandom(16), os.urandom(128)) for _ in range(8)]:
            c = P.threefish1024_encrypt(k, t, b)
            self.assertEqual(c, skein.threefish(k, t).encrypt_block(b))
            self.assertEqual(P.threefish1024_decrypt(k, t, c), b)

    def test_layers_roundtrip_position_and_key(self):
        for lid, kl in ((0x43, 144), (0x44, 32)):
            k, d = os.urandom(kl), os.urandom(2048)
            e = P.l4_crypt(lid, k, 7, d)
            self.assertNotEqual(e, d)
            self.assertEqual(P.l4_crypt(lid, k, 7, e, encrypt=False), d)
            self.assertEqual(P.l4_crypt(lid, k, 8, d[512:]), e[512:])              # unit-local
            self.assertNotEqual(P.l4_crypt(lid, k, 8, d[:512]), e[:512])           # position matters
            self.assertNotEqual(P.l4_crypt(lid, bytes(kl), 7, d), e)              # key matters
        e = P.l4_crypt(0x43, bytes(144), 0, bytes(512))
        self.assertEqual(len({e[i:i + 128] for i in range(0, 512, 128)}), 4)      # block index in the tweak

    def test_layer_bad_input(self):
        for args in ((0x43, bytes(144), 0, bytes(100)), (0x43, bytes(143), 0, bytes(512)),
                     (0x44, bytes(31), 0, bytes(512)), (0x40, bytes(64), 0, bytes(512)),
                     (0x44, bytes(32), (1 << 64) - 1, bytes(1024)), (0x44, bytes(32), -1, bytes(512))):
            with self.assertRaises(P.PcError):
                P.l4_crypt(*args)
        self.assertEqual(len(P.l4_crypt(0x44, bytes(32), (1 << 64) - 1, bytes(512))), 512)   # last unit is fine


class DataCascade(unittest.TestCase):
    def test_veracrypt_sector_known_answers(self):
        """Reference XTS (independent AES/Twofish/Serpent) reproduces VeraCrypt's own self-test CRCs."""
        import zlib
        for name, (ids, crcs) in VC_SECTOR_CRC.items():
            for case, want in enumerate(crcs):
                buf = VC_PLAIN * 4
                for i, lid in enumerate(ids):
                    buf = P.xts_crypt(lid, VC_KEY1[32 * i:32 * i + 32] + VC_KEY2[32 * i:32 * i + 32], 0xFFFFFFFFFF - case, buf)
                self.assertEqual(zlib.crc32(buf), want, (name, case))

    def test_ieee1619_vector14_aes(self):
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        k = VC_KEY1[:32] + VC_KEY2[:32]
        tweak = (0xFFFFFFFFFF).to_bytes(16, "little")
        ref = Cipher(algorithms.AES(k), modes.XTS(tweak)).encryptor().update(VC_PLAIN)
        self.assertEqual(P.xts_crypt(0x40, k, 0xFFFFFFFFFF, VC_PLAIN), ref)
        self.assertEqual(ref[:8].hex(), "64497e5a831e4a93")         # Tests.c vector 14 ciphertext starts so

    def test_cascade_roundtrip_order_and_keys(self):
        ms = os.urandom(64)
        d = os.urandom(2048)
        for casc in ((0x40, 0x41, 0x42, 0), (0x40, 0x41, 0x42, 0x43), (0x42, 0, 0, 0x44), (0x41, 0, 0, 0)):
            keys = P.data_keys(ms, casc)
            e = P.cascade_crypt(casc, keys, 300, d)
            self.assertEqual(P.cascade_crypt(casc, keys, 300, e, encrypt=False), d)
            # innermost first: encrypting with the layers one by one in L4..L1 order gives the same
            x = d
            for lid, k in reversed(keys):
                x = P.xts_crypt(lid, k, 300, x) if lid < 0x43 else P.l4_crypt(lid, k, 300, x)
            self.assertEqual(x, e)
        for bad in ((0x43, 0, 0, 0), (0, 0, 0, 0x43), (0x40, 0x41, 0x42, 0x40), (0x45, 0, 0, 0), (0x40, 0x40, 0, 0),
                    (0, 0x41, 0, 0), (0x41, 0x40, 0, 0)):
            with self.assertRaises(P.PcError):
                P.cascade_crypt(bad, [], 0, bytes(512))


class KeyFiles(unittest.TestCase):
    PW = b"key file pw"

    def test_roundtrip_all_types(self):
        k, sg = key(1), signer()
        cases = [(P.KF_RECIPIENT_PRIV, k), (P.KF_RECIPIENT_PUB, k["pk"]), (P.KF_SIGNER_PRIV, sg), (P.KF_SIGNER_PUB, signer_pk(sg))]
        sizes = {1: 19562, 2: 8901, 3: 7872, 4: 2720}
        for kind, obj in cases:
            f = P.keyfile_write(kind, obj, self.PW, FAST)
            self.assertEqual(len(f), sizes[kind])
            self.assertEqual(P.keyfile_read(f, self.PW), (kind, obj))

    def test_private_file_is_protected(self):
        k = key(1)
        f = P.keyfile_write(P.KF_RECIPIENT_PRIV, k, self.PW, FAST)
        self.assertNotIn(k["sk"][1][:64], f)                       # secret not in clear
        for pw in (b"", b"wrong"):
            with self.assertRaises(P.PcError):
                P.keyfile_read(f, pw)
        with self.assertRaises(P.PcError):
            P.keyfile_write(P.KF_RECIPIENT_PRIV, k, b"", FAST)     # no unprotected private key files

    def test_tamper_anywhere(self):
        f = P.keyfile_write(P.KF_SIGNER_PRIV, signer(), self.PW, FAST)
        for pos in (0, 5, 7, 9, 13, 20, 40, 2700, 2730, 2800, 5000, len(f) - 1):
            g = bytearray(f); g[pos] ^= 1
            with self.assertRaises(P.PcError, msg=pos):
                P.keyfile_read(bytes(g), self.PW)
        for bad in (f[:-1], f + b"\0"):
            with self.assertRaises(P.PcError):
                P.keyfile_read(bad, self.PW)

    def test_header_fields_enforced(self):
        f = bytearray(P.keyfile_write(P.KF_RECIPIENT_PUB, key(1)["pk"]))
        for off, val in ((4, b"\x00\x02"), (6, b"\x00\x09"), (8, b"\x00\x00\x00\x01"), (20, b"\x01")):
            g = bytearray(f); g[off:off + len(val)] = val
            with self.assertRaises(P.PcError, msg=off):
                P.keyfile_read(bytes(g))
        for cost in ((0, 65536), (256, 65536), (3, 8191), (3, (4 << 20) + 1)):
            with self.assertRaises(P.PcError):
                P.keyfile_write(P.KF_RECIPIENT_PRIV, key(1), self.PW, cost)

    def test_keys_from_files_work(self):
        _, k = P.keyfile_read(P.keyfile_write(P.KF_RECIPIENT_PRIV, key(1), self.PW, FAST), self.PW)
        _, pk = P.keyfile_read(P.keyfile_write(P.KF_RECIPIENT_PUB, key(1)["pk"]))
        r, ms = P.seal_region(META, password=b"pw", argon=FAST, recipients=[pk])
        self.assertEqual(P.open_region(r, password=b"pw", argon=FAST, key=k)[1], ms)


def l4_vectors():
    out = []
    for vid, lid in (("V6", 0x43), ("V7", 0x44)):
        c = P.l4_crypt(lid, L4_KEYS[lid], L4_UNIT, L4_PLAIN)
        v = {"id": vid, "mode": "L4", "deterministic": True, "layer": lid, "unit": L4_UNIT,
             "key": "bytes(range(%d))" % len(L4_KEYS[lid]), "plaintext": "bytes((i*7+3)&0xff for i in range(1024))",
             "ct_first64": c[:64].hex(), "ct_sha3_256": hashlib.sha3_256(c).hexdigest()}
        if lid == 0x43:
            v["threefish_kat"] = [{"key": k.hex(), "tweak": t.hex(), "pt": b.hex(),
                                   "ct": P.threefish1024_encrypt(k, t, b).hex()} for k, t, b in TF_KAT_IN]
        out.append(v)
    return out


def keyfile_vectors(d):
    """V8 recipient private key file (deterministic salt), V9 recipient public key file; key = recipient1.json."""
    k = load_key(d, "recipient1.json")
    f8 = P.keyfile_write(P.KF_RECIPIENT_PRIV, k, b"Paladin Crypt V8", FAST, rnd=det_rng(b"PC-V8"))
    f9 = P.keyfile_write(P.KF_RECIPIENT_PUB, k["pk"])
    open(os.path.join(d, "v8-recipient1.pqk"), "wb").write(f8)
    open(os.path.join(d, "v9-recipient1-public.pqk"), "wb").write(f9)
    return [{"id": "V8", "mode": "keyfile", "deterministic": True, "seed": "PC-V8", "file": "v8-recipient1.pqk",
             "password": "Paladin Crypt V8", "recipient": "recipient1.json", "sha3_256": hashlib.sha3_256(f8).hexdigest()},
            {"id": "V9", "mode": "keyfile", "deterministic": True, "file": "v9-recipient1-public.pqk",
             "recipient": "recipient1.json", "sha3_256": hashlib.sha3_256(f9).hexdigest()}]


DATA_PLAIN = bytes((i * 13 + 5) & 0xFF for i in range(2048))
DATA_UNIT0 = 256                                   # first data unit of a normal volume (offset 128 KiB / 512)


def data_vectors(d):
    """V10 default cascade, V11 default + Threefish L4; MS = V1's MS; 4 units from unit 256."""
    v1 = [x for x in json.load(open(os.path.join(d, "vectors.json")))["vectors"] if x["id"] == "V1"][0]
    ms = bytes.fromhex(v1["ms"])
    out = []
    for vid, casc in (("V10", (0x40, 0x41, 0x42, 0)), ("V11", (0x40, 0x41, 0x42, 0x43))):
        c = P.cascade_crypt(casc, P.data_keys(ms, casc), DATA_UNIT0, DATA_PLAIN)
        out.append({"id": vid, "mode": "data", "deterministic": True, "ms_from": "V1", "cascade": list(casc),
                    "unit": DATA_UNIT0, "plaintext": "bytes((i*13+5)&0xff for i in range(2048))",
                    "ct_first64": c[:64].hex(), "ct_sha3_256": hashlib.sha3_256(c).hexdigest()})
    return out


def write_l4_vectors(d):
    """Add/replace only V6-V11 in an existing vectors.json (V3/V4 are random artifacts: never regenerated)."""
    p = os.path.join(d, "vectors.json")
    v = json.load(open(p))
    keep = [x for x in v["vectors"] if x["id"] not in ("V6", "V7", "V8", "V9", "V10", "V11")]
    v["vectors"] = keep
    json.dump(v, open(p, "w"), indent=1)
    v["vectors"] = keep + l4_vectors() + keyfile_vectors(d) + data_vectors(d)
    json.dump(v, open(p, "w"), indent=1)
    print("wrote V6-V11 to", p)


# ---------------------------------------------------------------- golden vectors
def write_vectors(d):
    os.makedirs(d, exist_ok=True)
    out = {"format": "paladin-crypt-vectors/1", "spec": "SPEC-FORMAT-v1 draft 0.3", "argon_test": FAST, "vectors": []}
    # V1: mode P, fully deterministic
    rnd = det_rng(b"PC-V1")
    r, ms = P.seal_region(META, password=b"Paladin Crypt V1", argon=FAST, rnd=rnd)
    open(os.path.join(d, "v1-modeP.bin"), "wb").write(r)
    salt = r[:64]
    kp = P.k_pw(b"Paladin Crypt V1", None, salt, *FAST)
    hk = P.header_keys(kp, salt)
    body = P.header_crypt(hk, r[64:-64])
    out["vectors"].append({"id": "V1", "mode": "P", "deterministic": True, "seed": "PC-V1", "file": "v1-modeP.bin",
                           "password": "Paladin Crypt V1", "salt": salt.hex(), "k_pw": kp.hex(),
                           "header_keys": {k: v.hex() for k, v in hk.items()},
                           "body_sha3_256": hashlib.sha3_256(body).hexdigest(), "ms": ms.hex(),
                           "data_keys": [[lid, k.hex()] for lid, k in P.data_keys(ms, (0x40, 0x41, 0x42, 0x43))],
                           "region_sha3_256": hashlib.sha3_256(r).hexdigest()})
    # V2: mode P at the real default cost (PIM 0 -> Argon2id t=6, m=416 MiB)
    rnd = det_rng(b"PC-V2")
    t, m = P.argon2_params(0)
    r, ms = P.seal_region(META, password=b"Paladin Crypt V2", argon=(t, m), rnd=rnd)
    open(os.path.join(d, "v2-modeP-pim0.bin"), "wb").write(r)
    out["vectors"].append({"id": "V2", "mode": "P", "deterministic": True, "seed": "PC-V2", "file": "v2-modeP-pim0.bin",
                           "password": "Paladin Crypt V2", "pim": 0, "argon": [t, m], "ms": ms.hex(),
                           "k_pw": P.k_pw(b"Paladin Crypt V2", None, r[:64], t, m).hex(),
                           "region_sha3_256": hashlib.sha3_256(r).hexdigest()})
    # V3: mode P+K, V4: mode K -- KEM randomness is not seedable, so these are fixed artifacts
    k1 = P.recipient_keygen()
    json.dump({"pk": [x.hex() for x in k1["pk"]], "sk": [x.hex() for x in k1["sk"]]},
              open(os.path.join(d, "recipient1.json"), "w"))
    r, ms = P.seal_region(META, password=b"Paladin Crypt V3", argon=FAST, recipients=[k1["pk"]])
    open(os.path.join(d, "v3-modePK.bin"), "wb").write(r)
    out["vectors"].append({"id": "V3", "mode": "P+K", "deterministic": False, "file": "v3-modePK.bin",
                           "password": "Paladin Crypt V3", "recipient": "recipient1.json", "ms": ms.hex()})
    r, ms = P.seal_region(META, recipients=[k1["pk"]])
    open(os.path.join(d, "v4-modeK.bin"), "wb").write(r)
    out["vectors"].append({"id": "V4", "mode": "K", "deterministic": False, "file": "v4-modeK.bin",
                           "recipient": "recipient1.json", "ms": ms.hex()})
    # V5: combiner known-answer (pure function)
    z = lambda n, c: bytes([c]) * n  # noqa: E731
    pk = (z(32, 1), z(1568, 2), z(7237, 3))
    out["vectors"].append({"id": "V5", "mode": "combiner", "deterministic": True,
                           "inputs": "ss_x=0x11*32 ss_m=0x22*32 ss_h=0x33*32 pk_x=0x01*32 ct_x=0x04*32 pk_m=0x02*1568 ct_m=0x05*1568 pk_h=0x03*7237 ct_h=0x06*14421",
                           "ss": P.combine(z(32, 0x11), z(32, 0x22), z(32, 0x33), pk, z(32, 4), z(1568, 5), z(14421, 6)).hex()})
    out["vectors"] += l4_vectors() + keyfile_vectors(d)
    json.dump(out, open(os.path.join(d, "vectors.json"), "w"), indent=1)
    out["vectors"] += data_vectors(d)
    json.dump(out, open(os.path.join(d, "vectors.json"), "w"), indent=1)
    print("wrote", len(out["vectors"]), "vectors to", d)


def load_key(d, name):
    j = json.load(open(os.path.join(d, name)))
    return {"pk": tuple(bytes.fromhex(x) for x in j["pk"]), "sk": tuple(bytes.fromhex(x) for x in j["sk"])}


def check_vectors(d):
    v = json.load(open(os.path.join(d, "vectors.json")))
    fails = 0
    for x in v["vectors"]:
        try:
            if x["mode"] == "combiner":
                z = lambda n, c: bytes([c]) * n  # noqa: E731
                got = P.combine(z(32, 0x11), z(32, 0x22), z(32, 0x33), (z(32, 1), z(1568, 2), z(7237, 3)),
                                z(32, 4), z(1568, 5), z(14421, 6)).hex()
                ok = got == x["ss"]
            elif x["mode"] == "data":
                ms = bytes.fromhex([y for y in v["vectors"] if y["id"] == x["ms_from"]][0]["ms"])
                casc = tuple(x["cascade"])
                c = P.cascade_crypt(casc, P.data_keys(ms, casc), x["unit"], DATA_PLAIN)
                ok = (hashlib.sha3_256(c).hexdigest() == x["ct_sha3_256"] and c[:64].hex() == x["ct_first64"]
                      and P.cascade_crypt(casc, P.data_keys(ms, casc), x["unit"], c, encrypt=False) == DATA_PLAIN)
            elif x["mode"] == "keyfile":
                f = open(os.path.join(d, x["file"]), "rb").read()
                k = load_key(d, x["recipient"])
                kind, got = P.keyfile_read(f, x.get("password", "").encode())
                ok = hashlib.sha3_256(f).hexdigest() == x["sha3_256"] and got == (k if kind == P.KF_RECIPIENT_PRIV else k["pk"])
                if "seed" in x:
                    ok = ok and P.keyfile_write(kind, k, x["password"].encode(), FAST, rnd=det_rng(x["seed"].encode())) == f
            elif x["mode"] == "L4":
                c = P.l4_crypt(x["layer"], L4_KEYS[x["layer"]], x["unit"], L4_PLAIN)
                ok = (hashlib.sha3_256(c).hexdigest() == x["ct_sha3_256"] and c[:64].hex() == x["ct_first64"]
                      and P.l4_crypt(x["layer"], L4_KEYS[x["layer"]], x["unit"], c, encrypt=False) == L4_PLAIN)
                for kat in x.get("threefish_kat", []):
                    k, t, b = (bytes.fromhex(kat[n]) for n in ("key", "tweak", "pt"))
                    ok = ok and P.threefish1024_encrypt(k, t, b).hex() == kat["ct"]
            else:
                r = open(os.path.join(d, x["file"]), "rb").read()
                argon = tuple(x.get("argon", v["argon_test"]))
                kw = {"argon": argon}
                if "password" in x:
                    kw["password"] = x["password"].encode()
                if "recipient" in x:
                    kw["key"] = load_key(d, x["recipient"])
                _, ms = P.open_region(r, **kw)
                ok = ms.hex() == x["ms"]
                if x.get("deterministic"):
                    r2, _ = P.seal_region(META, password=x["password"].encode(), argon=argon, rnd=det_rng(x["seed"].encode()))
                    ok = ok and r2 == r
            print("%-3s %-8s %s" % (x["id"], x["mode"], "PASS" if ok else "FAIL"))
            fails += not ok
        except Exception as e:  # noqa: BLE001
            print("%-3s %-8s FAIL %s" % (x["id"], x["mode"], e))
            fails += 1
    return fails


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--write-vectors":
        write_vectors(sys.argv[2])
    elif len(sys.argv) == 3 and sys.argv[1] == "--write-l4-vectors":
        write_l4_vectors(sys.argv[2])
    elif len(sys.argv) == 3 and sys.argv[1] == "--check-vectors":
        sys.exit(1 if check_vectors(sys.argv[2]) else 0)
    else:
        unittest.main(verbosity=1)
