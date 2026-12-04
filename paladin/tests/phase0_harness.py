#!/usr/bin/env python3
"""PQV phase-0 harness (Linux container). Proves the crypto base before any code is written on it.

Usage: python3 -I phase0_harness.py --liboqs <liboqs-0.16.0 src> --veracrypt <VeraCrypt src> [--work DIR]

Checks
  T1  liboqs minimal build (ML-KEM-1024, HQC-5, ML-DSA-87, SLH-DSA-SHAKE-256s)
  T2  NIST KAT hashes: ML-KEM-1024, HQC-5, ML-DSA-87 (sha256 of kat_* output vs tests/KATs/*/kats.json)
  T3  round-trip self-tests incl. SLH-DSA (KAT for SLH-DSA is OWED, reported as such)
  T4  parameter sizes match spec section 5-7 (FV-PQC-0004) and the header budget fits
  T5  VeraCrypt console build + `--test` (all algorithm self-tests)
  T6  stock VeraCrypt container: four header regions statistically random (chi-square < 330, df 255)
Exit 0 only if every check that ran passed. Nothing is reported PASS that did not run.
"""
import argparse, hashlib, json, os, re, subprocess, sys

ALG_BUILD = "KEM_ml_kem_1024;KEM_hqc_5;SIG_ml_dsa_87;SIG_slh_dsa_pure_shake_256s"
EXPECT = {  # FV-PQC-0004
    "KEM_ml_kem_1024": {"public_key": 1568, "ciphertext": 1568, "shared_secret": 32},
    "KEM_hqc_5": {"public_key": 7237, "ciphertext": 14421, "shared_secret": 32},
    "SIG_ml_dsa_87": {"public_key": 2592, "signature": 4627},
    "SIG_slh_dsa_pure_shake_256s": {"public_key": 64, "signature": 29792},
}
BODY = 65472                      # 64 KiB header area minus 64-byte salt (FV-VC-0001)
FIXED = 210
KEYSLOT = 1 + 32 + 1568 + 14421 + 32 + 64 + 32
SIGBLOCK = 4627 + 29792 + 32

results = []

def rec(tid, ok, msg):
    results.append((tid, ok, msg))
    print("%-4s %-5s %s" % (tid, {True: "PASS", False: "FAIL", None: "OWED"}[ok], msg))

def run(cmd, cwd=None, timeout=1800):
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr

def chi2(b):
    c = [0] * 256
    for v in b:
        c[v] += 1
    e = len(b) / 256.0
    return sum((k - e) ** 2 / e for k in c)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--liboqs", required=True)
    ap.add_argument("--veracrypt", required=True)
    ap.add_argument("--work", default="/tmp/pqv-phase0")
    a = ap.parse_args()
    os.makedirs(a.work, exist_ok=True)
    bld = os.path.join(a.work, "oqs-build")

    # T1
    rc, _, err = run(["cmake", "-S", a.liboqs, "-B", bld, "-G", "Ninja", "-DCMAKE_BUILD_TYPE=Release",
                      "-DOQS_MINIMAL_BUILD=" + ALG_BUILD])
    if rc == 0:
        rc, _, err = run(["ninja", "-C", bld])
    rec("T1", rc == 0, "liboqs minimal build" + ("" if rc == 0 else ": " + err.decode()[-300:]))
    if rc == 0:
        tdir = os.path.join(bld, "tests")
        # T2
        for kind, alg in (("kem", "ML-KEM-1024"), ("kem", "HQC-5"), ("sig", "ML-DSA-87")):
            db = json.load(open(os.path.join(a.liboqs, "tests", "KATs", kind, "kats.json")))
            exp = db[alg]
            exp = exp.get("single", exp) if isinstance(exp, dict) else exp
            _, out, _ = run([os.path.join(tdir, "kat_" + kind), alg], cwd=tdir)
            rec("T2", hashlib.sha256(out).hexdigest() == exp, "KAT " + alg)
        # T3
        for exe, alg, needle in (("test_kem", "ML-KEM-1024", b"shared secrets are equal"),
                                 ("test_kem", "HQC-5", b"shared secrets are equal"),
                                 ("test_sig", "ML-DSA-87", b"verification passes as expected"),
                                 ("test_sig", "SLH_DSA_PURE_SHAKE_256S", b"verification passes as expected")):
            _, out, _ = run([os.path.join(tdir, exe), alg], cwd=tdir)
            rec("T3", needle in out, "round trip " + alg)
        rec("T3", None, "KAT SLH-DSA-SHAKE-256s not run (no entry in kats.json)")
        # T4
        hdr = ""
        incdir = os.path.join(bld, "include", "oqs")
        for root, _, files in os.walk(incdir):
            for f in files:
                if f.endswith(".h"):
                    hdr += open(os.path.join(root, f), errors="replace").read()
        ok = True
        for alg, kv in EXPECT.items():
            for k, v in kv.items():
                m = re.search(r"#define OQS_%s_length_%s (\d+)" % (alg, k), hdr)
                if not m or int(m.group(1)) != v:
                    ok = False
                    print("     size mismatch %s %s: %s != %d" % (alg, k, m and m.group(1), v))
        rec("T4", ok, "parameter sizes match spec")
        rec("T4", FIXED + 3 * KEYSLOT <= BODY, "budget 3 keyslots unsigned: %d / %d" % (FIXED + 3 * KEYSLOT, BODY))
        rec("T4", FIXED + KEYSLOT + SIGBLOCK <= BODY, "budget 1 keyslot + signatures: %d / %d" % (FIXED + KEYSLOT + SIGBLOCK, BODY))

    # T5
    vsrc = os.path.join(a.veracrypt, "src")
    vbin = os.path.join(vsrc, "Main", "veracrypt")
    if not os.path.exists(vbin):
        rc, _, err = run(["make", "NOGUI=1", "-j%d" % (os.cpu_count() or 2)], cwd=vsrc, timeout=3600)
        if rc != 0:
            rec("T5", False, "VeraCrypt build: " + err.decode()[-300:])
    if os.path.exists(vbin):
        _, out, err = run([vbin, "--text", "--test"], timeout=1800)
        rec("T5", b"Self-tests of all algorithms passed" in out + err, "VeraCrypt --test")
        # T6
        cont = os.path.join(a.work, "t6.hc")
        if os.path.exists(cont):
            os.remove(cont)
        run([vbin, "--text", "--create", cont, "--size=10M", "--password=Phase0-Harness-Pass!",
             "--encryption=AES-Twofish-Serpent", "--hash=SHA-512", "--filesystem=none", "--pim=0",
             "--keyfiles=", "--volume-type=normal", "--random-source=/dev/urandom", "--non-interactive"],
            timeout=600)
        if os.path.exists(cont):
            b = open(cont, "rb").read()
            n = len(b)
            for name, (s, e) in (("header 0-512", (0, 512)), ("reserved 512-64K", (512, 65536)),
                                 ("hidden hdr 64K-128K", (65536, 131072)), ("backup 128K tail", (n - 131072, n))):
                c = chi2(b[s:e])
                rec("T6", c < 330, "%s chi2=%.0f" % (name, c))
        else:
            rec("T6", False, "container not created")

    fails = [r for r in results if r[1] is False]
    owed = [r for r in results if r[1] is None]
    print("SUMMARY: %d pass, %d fail, %d owed" % (len([r for r in results if r[1]]), len(fails), len(owed)))
    return 1 if fails else 0

if __name__ == "__main__":
    sys.exit(main())
