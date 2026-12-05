#!/usr/bin/env python3
"""Paladin Crypt 2.8: pqvtool (the VM test tool) against the independent Python reference (paladin/ref).

pqvtool's containers are opened and decrypted by pcref (independent ciphers), and pcref-built containers are
checked by pqvtool, so the tool the VM test trusts to judge the kernel driver is itself proven here.

  PQVTOOL=paladin/core/build/pqvtool python3 -I paladin/tests/test_pqvtool.py
"""
import os, shutil, struct, subprocess, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ref"))
import pcref as P  # noqa: E402

TOOL = os.environ.get("PQVTOOL", os.path.join(HERE, "..", "core", "build", "pqvtool"))
PIM = "1"                                    # Argon2id 64 MiB, t=3 (pc_argon2_params)
ARGON = P.argon2_params(1)
M64 = (1 << 64) - 1
ALL_XTS = ["40", "42", "41", "40,41", "40,41,42", "42,40", "42,41,40", "41,42"]   # VeraCrypt's 8 XTS EAs


def pattern(seed, off, n):
    """Independent copy of pqvtool's pattern: 512-byte block b = splitmix64 stream seeded seed ^ b*C."""
    out = bytearray()
    for b in range(off // 512, (off + n) // 512):
        s = (seed ^ (b * 0xD1B54A32D192ED03)) & M64
        for _ in range(64):
            s = (s + 0x9E3779B97F4A7C15) & M64
            z = s
            z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & M64
            z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & M64
            out += struct.pack("<Q", z ^ (z >> 31))
    return bytes(out)


def run(*args, ok=(0,)):
    r = subprocess.run([TOOL] + [str(a) for a in args], capture_output=True, text=True)
    if r.returncode not in ok:
        raise AssertionError("pqvtool %s -> %d\n%s%s" % (" ".join(map(str, args)), r.returncode, r.stdout, r.stderr))
    return r


def rd(path):
    with open(path, "rb") as f:
        return f.read()


def wr(path, data):
    with open(path, "wb") as f:
        f.write(data)


def kv(out):
    return dict(x.split("=", 1) for x in out.split())


def ref_decrypt(buf, secret, off, n, use_backup=False):
    which, meta, ms = P.open_container(buf, secret, use_backup)
    keys = P.data_keys(ms, meta["cascade"])
    host = meta["data_offset"] + off
    return which, meta, P.cascade_crypt(meta["cascade"], keys, host // 512, buf[host:host + n], encrypt=False)


class PqvTool(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="pqvt-")

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def p(self, name):
        return os.path.join(self.d, name)

    def test_pattern_matches_reference(self):
        run("pattern-file", self.p("pat"), "--seed", "0x1234", "--offset", "8192", "--length", "8192")
        self.assertEqual(rd(self.p("pat")), pattern(0x1234, 8192, 8192))

    def test_every_cascade_and_l4_tool_to_reference(self):
        """kernel-write direction stand-in: pqvtool encrypts, the independent reference decrypts."""
        for cs in ALL_XTS:
            for l4 in ("none", "threefish", "xchacha"):
                f = self.p("c-%s-%s" % (cs.replace(",", ""), l4))
                run("create", f, "--size", "1M", "--password", "pw", "--pim", PIM, "--cascade", cs, "--l4", l4, "--fill", "quick")
                run("write-pattern", f, "--password", "pw", "--pim", PIM, "--seed", 99, "--offset", "4096", "--length", "8192")
                buf = rd(f)
                which, meta, plain = ref_decrypt(buf, {"password": b"pw", "argon": ARGON}, 4096, 8192)
                want = [int(x, 16) for x in cs.split(",")] + [0] * (3 - len(cs.split(",")))
                want.append({"none": 0, "threefish": 0x43, "xchacha": 0x44}[l4])
                self.assertEqual(list(meta["cascade"]), want, (cs, l4))
                self.assertEqual(plain, pattern(99, 4096, 8192), (cs, l4))
                os.remove(f)

    def test_reference_to_tool(self):
        """kernel-read direction stand-in: the reference encrypts, pqvtool must decrypt to the pattern."""
        for cascade in ((0x42, 0x41, 0x40, 0x43), (0x40, 0, 0, 0x44), (0x41, 0x42, 0, 0)):
            size = 1 << 20
            buf, ms = P.build_container(size, {"password": b"ref", "argon": ARGON}, cascade=cascade)
            buf = bytearray(buf)
            o, _ = P.container_layout(size)
            keys = P.data_keys(ms["outer"], cascade)
            off, n = 12288, 8192
            host = o["data_offset"] + off
            buf[host:host + n] = P.cascade_crypt(cascade, keys, host // 512, pattern(5, off, n), encrypt=True)
            f = self.p("ref.pqv")
            wr(f, buf)
            r = run("verify-pattern", f, "--password", "ref", "--pim", PIM, "--seed", 5, "--offset", off, "--length", n)
            self.assertEqual(kv(r.stdout)["result"], "match", cascade)
            r = run("verify-pattern", f, "--password", "ref", "--pim", PIM, "--seed", 6, "--offset", off, "--length", n, ok=(3,))
            self.assertEqual(kv(r.stdout)["result"], "mismatch")

    def test_fill_encrypted_is_encrypted_zeros(self):
        f = self.p("enc.pqv")
        run("create", f, "--size", "1M", "--password", "pw", "--pim", PIM, "--cascade", "40,41", "--l4", "threefish")
        _, _, plain = ref_decrypt(rd(f), {"password": b"pw", "argon": ARGON}, 0, 16384)
        self.assertEqual(plain, bytes(16384))

    def test_hidden_outer_backup_and_tamper(self):
        f = self.p("h.pqv")
        r = run("create", f, "--size", "4M", "--password", "outer", "--pim", PIM, "--hidden-size", "1M",
                "--hidden-password", "hid", "--hidden-pim", PIM, "--cascade", "42,40")
        self.assertEqual(kv(r.stdout)["hidden_size"], str(1 << 20))
        o = kv(run("info", f, "--password", "outer", "--pim", PIM).stdout)
        h = kv(run("info", f, "--password", "hid", "--pim", PIM).stdout)
        self.assertEqual((o["which"], h["which"]), ("outer", "hidden"))
        self.assertEqual(int(h["data_offset"]), (4 << 20) - 2 * P.REGION - (1 << 20))
        self.assertEqual(int(o["data_offset"]), 2 * P.REGION)
        # hidden data written through pqvtool lands where the reference reads it
        run("write-pattern", f, "--password", "hid", "--pim", PIM, "--seed", 3, "--length", "8192")
        which, _, plain = ref_decrypt(rd(f), {"password": b"hid", "argon": ARGON}, 0, 8192)
        self.assertEqual((which, plain), ("hidden", pattern(3, 0, 8192)))
        # wrong password, then a damaged primary header: refused, backup still opens
        run("info", f, "--password", "nope", "--pim", PIM, ok=(2,))
        run("info", f, "--password", "outer", "--pim", "2", ok=(2,))           # wrong PIM = different Argon2 cost
        run("tamper", f, "--offset", "1000")
        run("info", f, "--password", "outer", "--pim", PIM, ok=(2,))
        self.assertEqual(kv(run("info", f, "--password", "outer", "--pim", PIM, "--backup").stdout)["which"], "outer")
        self.assertEqual(kv(run("info", f, "--password", "hid", "--pim", PIM).stdout)["which"], "hidden")
        # a flipped data byte is caught by verify-pattern
        run("tamper", f, "--offset", str(int(h["data_offset"]) + 700))
        r = run("verify-pattern", f, "--password", "hid", "--pim", PIM, "--seed", 3, "--length", "8192", ok=(3,))
        self.assertEqual(kv(r.stdout)["offset"], "688")             # XTS: only the 16-byte block at 688..703 changes

    def test_mode_k_and_pk(self):
        run("keygen", "--out-private", self.p("k.pqk"), "--out-public", self.p("k.pub"), "--key-password", "kp", "--key-pim", PIM)
        self.assertEqual(os.path.getsize(self.p("k.pqk")), 19562)
        self.assertEqual(os.path.getsize(self.p("k.pub")), 8901)
        priv = P.keyfile_read(rd(self.p("k.pqk")), b"kp")
        kp = ["--key", self.p("k.pqk"), "--key-password", "kp"]
        pw = ["--password", "pw", "--pim", PIM]
        # mode K: key alone (flag KEYPAIR_ONLY 16); mode P+K: password AND key (flag KEYSLOTS 2), either alone fails
        for name, extra, flag, secret in (("k.pqv", [], 16, {"key": priv[1]}),
                                          ("pk.pqv", pw, 2, {"key": priv[1], "password": b"pw", "argon": ARGON})):
            f = self.p(name)
            run("create", f, "--size", "1M", "--recipient", self.p("k.pub"), "--fill", "quick", *extra)
            info = kv(run("info", f, *(kp + extra)).stdout)
            self.assertEqual(int(info["flags"], 16), flag, name)
            run("info", f, "--key", self.p("k.pqk"), "--key-password", "wrong", *extra, ok=(2,))
            if extra:
                run("info", f, *pw, ok=(2,))
                run("info", f, *kp, ok=(2,))
            run("write-pattern", f, *(kp + extra), "--seed", 4, "--length", "4096")
            _, _, plain = ref_decrypt(rd(f), secret, 0, 4096)
            self.assertEqual(plain, pattern(4, 0, 4096), name)

    def test_dev_write_verify_on_file(self):
        f = self.p("dev.img")
        wr(f, bytes(1 << 20))
        run("dev-write", f, "--seed", 11, "--offset", "65536", "--length", "131072")
        self.assertEqual(rd(f)[65536:65536 + 131072], pattern(11, 65536, 131072))
        run("dev-verify", f, "--seed", 11, "--offset", "65536", "--length", "131072")
        run("tamper", f, "--offset", str(65536 + 5000))
        self.assertEqual(kv(run("dev-verify", f, "--seed", 11, "--offset", "65536", "--length", "131072", ok=(3,)).stdout)["offset"], str(65536 + 5000))

    def test_refusals(self):
        f = self.p("r.pqv")
        run("create", f, "--size", "1M", "--password", "pw", "--pim", PIM, "--fill", "quick")
        run("create", f, "--size", "1M", "--password", "pw", "--pim", PIM, ok=(4,))                # exists, no --force
        run("create", self.p("x"), "--size", "1M", "--password", "pw", "--cascade", "43", ok=(1,))  # L4 alone
        run("create", self.p("x"), "--size", "1M", "--password", "pw", "--cascade", "40,40", ok=(1,))
        run("create", self.p("x"), "--size", "1M", "--password", "pw", "--l4", "rot13", ok=(1,))
        run("create", self.p("x"), "--size", "1M", "--hidden-size", "64K", "--password", "pw", ok=(1,))
        run("write-pattern", f, "--password", "pw", "--pim", PIM, "--seed", 1, "--offset", "100", ok=(1,))
        run("verify-pattern", f, "--password", "pw", "--pim", PIM, "--seed", 1, "--length", "2M", ok=(1,))
        run("info", f, ok=(1,))
        run("info", self.p("missing.pqv"), "--password", "pw", ok=(4,))
        run("info", f, "--key", self.p("missing.pqk"), "--key-password", "x", ok=(4,))
        run("keygen", "--out-private", self.p("r.pqk"), "--out-public", self.p("r.pub"), "--key-password", "kp", "--key-pim", PIM)
        run("info", f, "--key", self.p("r.pub"), "--key-password", "kp", ok=(2,))           # public file as a private key
        run("keygen", "--out-private", self.p("r.pqk"), "--out-public", self.p("r2.pub"), "--key-password", "kp", ok=(4,))
        env = dict(os.environ, PCPW="pw")
        r = subprocess.run([TOOL, "info", f, "--password-env", "PCPW", "--pim", PIM], capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
