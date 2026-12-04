# Paladin Crypt additions

Everything Paladin-specific lives under `paladin/` so the upstream VeraCrypt tree stays easy to rebase.

| Path | What |
|---|---|
| docs/SPEC-FORMAT-v1.md | container format spec (draft) |
| docs/FORK.md | upstream pins, versioning, rebrand rules |
| ref/ | Python reference implementation (test oracle only, never shipped) |
| vectors/ | golden vectors the C core must reproduce |
| tests/ | reference test suite, phase-0 harness, C core tests |

Run the reference tests (Linux, liboqs 0.16.0 shared lib):
```
pip install pycryptodome argon2-cffi cryptography
PC_LIBOQS=/path/to/liboqs.so python3 -I paladin/tests/test_ref.py
PC_LIBOQS=/path/to/liboqs.so python3 -I paladin/tests/test_ref.py --check-vectors paladin/vectors
```
