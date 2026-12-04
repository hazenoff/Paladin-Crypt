#!/usr/bin/env python3
"""Paladin Crypt rebrand guard (runs in CI). One block per completed rebrand category: no old name may
come back, the new names must be present, and fixed-size buffers must still fit them.

  python3 -I paladin/tools/check_rebrand.py      -> exit 0 when every completed category holds
"""
import os, re, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SRC = os.path.join(ROOT, "src")
fails = []


def text(rel):
    return open(os.path.join(ROOT, rel), "rb").read().decode("utf-8", "surrogateescape")


def grep_src(rx, exts=(".c", ".cpp", ".h")):
    hits = []
    for dp, _, fns in os.walk(SRC):
        if os.sep + "Release" + os.sep in dp + os.sep:
            continue
        for fn in fns:
            if fn.endswith(exts):
                p = os.path.join(dp, fn)
                for i, line in enumerate(open(p, "rb").read().decode("utf-8", "surrogateescape").splitlines(), 1):
                    if rx.search(line):
                        hits.append("%s:%d" % (os.path.relpath(p, ROOT), i))
    return hits


def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        fails.append(msg)


# ---- 2.1a device-name (kernel object names: coexistence with an installed VeraCrypt driver)
old = re.compile(r'\\\\Device\\\\VeraCrypt|\\\\DosDevices\\\\VeraCrypt|\\\\\\\\\.\\\\VeraCrypt')
hits = grep_src(old)
check(not hits, "2.1a no VeraCrypt kernel object names in src (%s)" % (", ".join(hits[:5]) or "none"))
api = text("src/Common/Apidrvr.h")
want = {"TC_UNIQUE_ID_PREFIX": '"PaladinCryptVolume"', "TC_MOUNT_PREFIX": 'L"\\\\Device\\\\PaladinCryptVolume"',
        "NT_MOUNT_PREFIX": 'DRIVER_STR("\\\\Device\\\\PaladinCryptVolume")', "NT_ROOT_PREFIX": 'DRIVER_STR("\\\\Device\\\\PaladinCrypt")',
        "DOS_ROOT_PREFIX": 'DRIVER_STR("\\\\DosDevices\\\\PaladinCrypt")', "WIN32_ROOT_PREFIX": 'DRIVER_STR("\\\\\\\\.\\\\PaladinCrypt")'}
for k, v in want.items():
    m = re.search(r"#define %s (.+)" % k, api)
    check(bool(m) and m.group(1).strip() == v, "2.1a %s = %s" % (k, v))
# Ntdriver.c holds these in WCHAR[32]: name + drive letter + NUL must fit
drv = text("src/Driver/Ntdriver.c")
m = re.search(r"WCHAR dosname\[(\d+)\], ntname\[(\d+)\]", drv)
cap = min(int(m.group(1)), int(m.group(2))) if m else 0
longest = max(len("\\Device\\PaladinCryptVolume") + 1, len("\\DosDevices\\PaladinCrypt"), len("\\Device\\PaladinCrypt"))
check(m is not None and longest + 1 <= cap, "2.1a names fit Ntdriver.c WCHAR[%d] (longest %d + NUL)" % (cap, longest))

print("%s: %d failure(s)" % ("FAILED" if fails else "OK", len(fails)))
sys.exit(1 if fails else 0)
