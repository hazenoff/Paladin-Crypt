#!/usr/bin/env python3
"""Paladin Crypt 2.2: display-name rebrand of the language files (src/Common/Language.xml + Translations/*.xml).

Rules (only the text inside <entry ...>TEXT</entry> is touched; the <VeraCrypt> root element, the schema,
attributes and keys stay as the loader expects them):
  1. File names first: VeraCrypt.exe / VeraCrypt Format.exe / VeraCryptExpander.exe / veracrypt[-x64].sys
     -> PaladinCrypt* / paladincrypt*; the volume extension .hc -> .pcvol.
  2. "VeraCrypt" -> "Paladin Crypt", EXCEPT where it names a pre-boot component that is still VeraCrypt's
     unchanged code and shows that name on screen (Boot Loader, Rescue Disk, EFI boot entries, custom keys),
     or the bundled user guide (still VeraCrypt's documentation). Casings VeraCrypt/Veracrypt/veraCrypt/VERACRYPT
     are display text; all-lowercase "veracrypt" is only URLs and file names and is kept.
       English: phrase-level (PROTECT regex).
       Translations: word order differs per language, so a key whose English text contains a protected
       phrase is left untouched in every translation (the key list is derived from English, not guessed).
  3. DIST_PACKAGE_CORRUPTED pointed to the VeraCrypt website: English is rewritten to this project's
     release page; translations drop the entry so the loader falls back to English (Language.c parses
     English first, then overlays the selected language).

  python3 -I paladin/tools/rebrand_lang.py            -> rewrite in place, print per-file counts
  python3 -I paladin/tools/rebrand_lang.py --check    -> exit 1 if any file would change (CI idempotence)
"""
import glob, os, re, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ENGLISH = os.path.join(ROOT, "src", "Common", "Language.xml")
ENTRY = re.compile(r'(<entry\b[^>]*\bkey="([^"]+)"[^>]*>)(.*?)(</entry>)', re.S)
PROTECT = re.compile(r'VeraCrypt(?=[ -](?:Boot Loader|boot loader|bootloader|Boot loader|Rescue Disk|rescue disk|entry|entries'
                     r"|EFI|custom keys|firmware|User's Guide|User Guide))")
PROTECT_UP = re.compile(r"VERACRYPT(?= (?:BOOT LOADER|RESCUE DISK|USER'S GUIDE|USER GUIDE))")
FILES = [(re.compile(r"VeraCrypt Format\.exe"), "PaladinCrypt Format.exe"),
         (re.compile(r"VeraCryptExpander\.exe"), "PaladinCryptExpander.exe"),
         (re.compile(r"VeraCrypt\.exe"), "PaladinCrypt.exe"),
         (re.compile(r"\bveracrypt-x64\.sys"), "paladincrypt-x64.sys"),
         (re.compile(r"\bveracrypt\.sys"), "paladincrypt.sys"),
         (re.compile(r"\.hc\b"), ".pcvol")]
DIST_KEY = "DIST_PACKAGE_CORRUPTED"
DIST_EN = ("This distribution package is damaged. Please try downloading it again (preferably from the official "
           "Paladin Crypt release page at https://github.com/hazenoff/Paladin-Crypt/releases).")
MARK = "\x00P\x00"
MARK_UP = "\x00U\x00"


def rebrand_text(t, phrase_protect):
    for rx, new in FILES:
        t = rx.sub(new, t)
    if phrase_protect:
        t = PROTECT.sub(MARK, t)
        t = PROTECT_UP.sub(MARK_UP, t)
    t = re.sub(r"VeraCrypt|Veracrypt|veraCrypt", "Paladin Crypt", t)   # all-lowercase = URLs/file names: kept
    t = t.replace("VERACRYPT", "PALADIN CRYPT")
    return t.replace(MARK, "VeraCrypt").replace(MARK_UP, "VERACRYPT")


def protected_keys(english_xml):
    return {m.group(2) for m in ENTRY.finditer(english_xml) if PROTECT.search(m.group(3)) or PROTECT_UP.search(m.group(3))}


def process(xml, is_english, pkeys):
    n = [0]

    def sub(m):
        head, key, body, tail = m.groups()
        if key == DIST_KEY:
            n[0] += 1
            return head + DIST_EN + tail if is_english else ""
        if not is_english and key in pkeys:
            return m.group(0)
        new = rebrand_text(body, is_english)
        if new != body:
            n[0] += 1
        return head + new + tail

    out = ENTRY.sub(sub, xml)
    # an entry dropped from a translation leaves an empty indented line: remove only those
    out = re.sub(r"\n[ \t]+(?=\r?\n)", "", out) if not is_english else out
    return out, n[0]


def main():
    check = "--check" in sys.argv
    eng_raw = open(ENGLISH, "rb").read().decode("utf-8")
    # protected keys must come from the ORIGINAL English (after the rewrite the phrases are still "VeraCrypt",
    # so deriving from the current file gives the same set -- PROTECT matches the kept phrases either way)
    pkeys = protected_keys(eng_raw)
    changed = []
    for path in [ENGLISH] + sorted(glob.glob(os.path.join(ROOT, "Translations", "Language.*.xml"))):
        raw = open(path, "rb").read()
        xml = raw.decode("utf-8")
        out, n = process(xml, path == ENGLISH, pkeys)
        if out != xml:
            changed.append(path)
            if not check:
                open(path, "wb").write(out.encode("utf-8"))
        print("%-40s entries changed: %d" % (os.path.relpath(path, ROOT), n))
    print("protected keys: %d" % len(pkeys))
    if check and changed:
        print("would change: %d file(s)" % len(changed))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
