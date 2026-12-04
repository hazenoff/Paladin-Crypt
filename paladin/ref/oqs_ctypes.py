"""Minimal ctypes binding to liboqs for the Paladin Crypt REFERENCE implementation (test oracle only).
liboqs is not for production (FV-PQC-0002). Set PC_LIBOQS to the liboqs.so path."""
import ctypes, os

_lib = ctypes.CDLL(os.environ.get("PC_LIBOQS", "liboqs.so"))

# (pk, sk, ct, ss) sizes, FV-PQC-0004
KEMS = {"ml_kem_1024": (1568, 3168, 1568, 32), "hqc_5": (7237, 7333, 14421, 32)}
# (pk, sk, sig)
SIGS = {"ml_dsa_87": (2592, 4896, 4627), "slh_dsa_pure_shake_256s": (64, 128, 29792)}


def _fn(name):
    f = getattr(_lib, name)
    f.restype = ctypes.c_int
    return f


def kem_keypair(alg):
    pkl, skl, _, _ = KEMS[alg]
    pk, sk = ctypes.create_string_buffer(pkl), ctypes.create_string_buffer(skl)
    if _fn("OQS_KEM_%s_keypair" % alg)(pk, sk) != 0:
        raise RuntimeError("keypair " + alg)
    return pk.raw, sk.raw


def kem_encaps(alg, pk):
    _, _, ctl, ssl = KEMS[alg]
    ct, ss = ctypes.create_string_buffer(ctl), ctypes.create_string_buffer(ssl)
    if _fn("OQS_KEM_%s_encaps" % alg)(ct, ss, pk) != 0:
        raise RuntimeError("encaps " + alg)
    return ct.raw, ss.raw


def kem_decaps(alg, ct, sk):
    _, _, _, ssl = KEMS[alg]
    ss = ctypes.create_string_buffer(ssl)
    if _fn("OQS_KEM_%s_decaps" % alg)(ss, ct, sk) != 0:
        raise RuntimeError("decaps " + alg)
    return ss.raw


def sig_keypair(alg):
    pkl, skl, _ = SIGS[alg]
    pk, sk = ctypes.create_string_buffer(pkl), ctypes.create_string_buffer(skl)
    if _fn("OQS_SIG_%s_keypair" % alg)(pk, sk) != 0:
        raise RuntimeError("sig keypair " + alg)
    return pk.raw, sk.raw


def sig_sign(alg, msg, sk):
    _, _, sl = SIGS[alg]
    sig = ctypes.create_string_buffer(sl)
    n = ctypes.c_size_t(0)
    if _fn("OQS_SIG_%s_sign" % alg)(sig, ctypes.byref(n), msg, ctypes.c_size_t(len(msg)), sk) != 0:
        raise RuntimeError("sign " + alg)
    if n.value != sl:
        raise RuntimeError("unexpected signature length %d" % n.value)
    return sig.raw


def sig_verify(alg, msg, sig, pk):
    return _fn("OQS_SIG_%s_verify" % alg)(msg, ctypes.c_size_t(len(msg)), sig, ctypes.c_size_t(len(sig)), pk) == 0
