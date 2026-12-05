"""Paladin Crypt reference -- 128-bit block ciphers for the data cascade, from libraries independent of VeraCrypt.

  AES-256      : pyca/cryptography (OpenSSL)
  Twofish-256  : Niels Ferguson's Twofish reference C code (PyPI 'twofish' 0.3.0, module _twofish; its Python
                 wrapper imports 'imp', removed in Python 3.12, so the C library is bound here directly)
  Serpent-256  : pure-Python Serpent (PyPI 'pyserpent' 1.2.0, derived from Brian Gladman's implementation)

Each cipher is anchored to VeraCrypt's own known answers in paladin/tests/test_ref.py (Tests.c ECB vectors and
the TestSectorBufEncryption CRCs), so the byte conventions are VeraCrypt's. Test oracle only, not for production.
"""
import ctypes, importlib.util

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


class AES256:
    def __init__(self, key):
        c = Cipher(algorithms.AES(key), modes.ECB())
        self._e, self._d = c.encryptor(), c.decryptor()

    def encrypt(self, b):
        return self._e.update(b)

    def decrypt(self, b):
        return self._d.update(b)


class _TfKey(ctypes.Structure):
    _fields_ = [("s", (ctypes.c_uint32 * 4) * 256), ("K", ctypes.c_uint32 * 40)]


_tf = None


def _twofish_lib():
    global _tf
    if _tf is None:
        spec = importlib.util.find_spec("_twofish")
        if spec is None:
            raise ImportError("PyPI package 'twofish' (Ferguson reference code) is required")
        lib = ctypes.CDLL(spec.origin)
        lib.exp_Twofish_initialise()             # runs the library's own self-test
        _tf = lib
    return _tf


class Twofish256:
    def __init__(self, key):
        self._lib = _twofish_lib()
        self._k = _TfKey()
        self._lib.exp_Twofish_prepare_key(key, len(key), ctypes.byref(self._k))

    def _run(self, fn, b):
        out = bytearray()
        o = ctypes.create_string_buffer(16)
        for i in range(0, len(b), 16):
            fn(ctypes.byref(self._k), bytes(b[i:i + 16]), o)
            out += o.raw[:16]
        return bytes(out)

    def encrypt(self, b):
        return self._run(self._lib.exp_Twofish_encrypt, b)

    def decrypt(self, b):
        return self._run(self._lib.exp_Twofish_decrypt, b)


class Serpent256:
    def __init__(self, key):
        from pyserpent.serpent import Serpent
        self._s = Serpent(key)

    def encrypt(self, b):
        return self._s.encrypt(bytes(b))

    def decrypt(self, b):
        return self._s.decrypt(bytes(b))


BY_ID = {0x40: AES256, 0x41: Twofish256, 0x42: Serpent256}
