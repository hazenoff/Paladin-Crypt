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
    p = os.path.join(ROOT, rel)
    return open(p, "rb").read().decode("utf-8", "surrogateescape") if os.path.exists(p) else ""


def grep_src(rx, exts=(".c", ".cpp", ".h")):
    exts = tuple(e.lower() for e in exts)
    hits = []
    for dp, _, fns in os.walk(SRC):
        if (os.sep + "Release" + os.sep in dp + os.sep and "Setup Files" not in dp) or os.sep + "Fuse" in dp:
            continue
        for fn in fns:
            if fn.lower().endswith(exts):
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

# ---- 2.1b driver-service (service name, driver/INF/catalog file names, filter registration)
old_svc = re.compile(r'(?i:services)(?:\\\\|\\)veracrypt\b|\bL?"veracrypt"|\b[AD]?veracrypt(-x64|-arm64)?\.(sys|inf|cat|pdb)\b|"veracrypt%lu"')
hits = [h for h in grep_src(old_svc, (".c", ".cpp", ".h", ".rc", ".vcxproj", ".wxs", ".inf", ".bat")) if "Fuse" not in h]
check(not hits, "2.1b no VeraCrypt service/driver file names (%s)" % (", ".join(hits[:5]) or "none"))
inf = text("src/Driver/paladincrypt.inf")
check(re.search(r"AddService\s*=\s*paladincrypt,", inf) is not None and "UpperFilters, 0x00010008, paladincrypt" in inf
      and "CatalogFile = paladincrypt.cat" in inf and not re.search(r"\bveracrypt\b", inf), "2.1b INF service/filter/catalog = paladincrypt")
check(not os.path.exists(os.path.join(SRC, "Driver", "veracrypt.Inf")), "2.1b old INF removed")
vcx = text("src/Driver/Driver.vcxproj")
check(vcx.count("<TargetName>paladincrypt</TargetName>") == 4 and "veracrypt" not in vcx, "2.1b Driver.vcxproj targets paladincrypt.sys")
m = re.search(r'memcmp \(data->Data \+ i, L"paladincrypt", (\d+) \* sizeof', drv)
check(bool(m) and int(m.group(1)) == len("paladincrypt"), "2.1b filter search length == len('paladincrypt')")
signed = [f for f in os.listdir(os.path.join(SRC, "Release", "Setup Files")) if f.lower().startswith("veracrypt") and f.lower().endswith((".sys", ".cat"))]
check(not signed, "2.1b no IDRIX-signed VeraCrypt driver binaries in Setup Files (%s)" % (signed or "none"))

# ---- 2.1c registry (app settings, uninstall entry, MSI marker, volume file class, AppUserModelID)
old_reg = re.compile(r'(?i)(?:Software|Uninstall|Classes)(?:\\\\|\\)VeraCrypt|L"VeraCryptVolume"|Value="VeraCryptVolume"|AMCrypto\.VeraCrypt')
hits = grep_src(old_reg, (".c", ".cpp", ".h", ".wxs"))
check(not hits, "2.1c no VeraCrypt registry keys / file class / AppUserModelID (%s)" % (", ".join(hits[:5]) or "none"))
check('#define TC_APPLICATION_ID\tL"Paladin.PaladinCrypt"' in text("src/Common/Dlgcode.h"), "2.1c TC_APPLICATION_ID = Paladin.PaladinCrypt")

# ---- 2.1d named objects (mutexes, window classes, window messages) -- coexistence with a running VeraCrypt
old_obj = re.compile(r'L"(?:Global|Local)\\\\VeraCrypt|"VeraCrypt(?:CustomDlg|SplashDlg|WaitDlgMessage|ShowWaitDialogParent|EnableElevatedCursorChange|SecureDesktopOwner|TaskBarIcon|Service)"|lpszClassName = L"VeraCrypt"')
hits = grep_src(old_obj, (".c", ".cpp", ".h", ".rc"))
check(not hits, "2.1d no VeraCrypt mutex/class/message names (%s)" % (", ".join(hits[:5]) or "none"))
dl = text("src/Common/Dlgcode.c")
check('#define TC_DLG_CLASS L"PaladinCryptCustomDlg"' in dl and 'L"PaladinCrypt", L"Paladin Crypt", 0,' in dl, "2.1d dialog + UAC helper window classes renamed")

# ---- 2.1e binary names (exe/dll/msi/lnk, project TargetNames, SDK lib)
old_bin = re.compile(r'VeraCrypt(?: Format| Setup| Portable| COMReg|COMRegBase|Expander|Format|Setup|Portable|COMReg)?(?:-x64|-x86|-arm64)?\.(?:exe|dll|msi|lnk|pdb|map|lib)\b|<TargetName[^>]*>VeraCrypt')
hits = grep_src(old_bin, (".c", ".cpp", ".h", ".vcxproj", ".wxs", ".bat", ".rc"))
check(not hits, "2.1e no VeraCrypt binary names (%s)" % (", ".join(hits[:5]) or "none"))
for proj, name in (("src/Mount/Mount.vcxproj", "PaladinCrypt"), ("src/Format/Format.vcxproj", "PaladinCryptFormat"),
                   ("src/ExpandVolume/ExpandVolume.vcxproj", "PaladinCryptExpander"), ("src/SetupDLL/SetupDLL.vcxproj", "PaladinCryptSetup")):
    check(">%s</TargetName>" % name in text(proj), "2.1e %s TargetName %s" % (proj.split("/")[-1], name))

# ---- 2.1g COM + MSI identity (CLSID/IID/LIBID/AppID, ProgIDs, MSI UpgradeCode, component GUIDs)
old_guids = [l.split()[0] for l in text("paladin/docs/GUID-MAP.txt").splitlines() if l and not l.startswith("#")]
check(len(old_guids) == 742, "2.1g GUID map has 742 entries (730 components + 2 UpgradeCodes + 2 ProductCodes + 8 COM)")
new_guids = {l.split()[1] for l in text("paladin/docs/GUID-MAP.txt").splitlines() if l and not l.startswith("#")}
blob = "\n".join(text(f).upper() for f in ("src/Mount/MainCom.idl", "src/Format/FormatCom.idl", "src/Setup/ComSetup.rgs",
                  "src/SetupDLL/ComSetup.rgs", "src/Release/Setup Files/Product64.wxs", "src/Release/Setup Files/ProductARM64.wxs"))
left = [g for g in old_guids if g in blob]
check(not left, "2.1g no VeraCrypt GUIDs left in IDL/RGS/WiX (%s)" % (left[:3] or "none"))
wx_all = text("src/Release/Setup Files/Product64.wxs") + text("src/Release/Setup Files/ProductARM64.wxs")
stray = sorted({g.upper() for g in re.findall(r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}", wx_all)} - new_guids)
check(not stray, "2.1g every GUID in the WiX sources is a Paladin uuid5 (%s)" % (stray[:3] or "none"))
rgs_t = text("src/Setup/ComSetup.rgs") + text("src/SetupDLL/ComSetup.rgs")
check(not re.search(r"\bVeraCrypt", rgs_t), "2.1g COM ProgIDs/AppId exe names are PaladinCrypt")

# ---- 2.1f folders, autostart, cleanup, and code that composes binary names (coexistence + 2.1e couplings)
old_dir = re.compile(r'(?<!EFI)\\\\VeraCrypt(?=\\\\|")|L"VeraCrypt\\\\|_T\(TC_APP_NAME\)\s*(?:L|_T\()"[^"]*\.exe|L"\\\\VeraCrypt (?:Format|Setup)"|L"\\\\VeraCryptExpander"|wcsstr \(szFiles\[i\], L"VeraCrypt')
hits = grep_src(old_dir, (".c", ".cpp", ".h"))
check(not hits, "2.1f no VeraCrypt app/config/start-menu/traveler paths or composed exe names (%s)" % (", ".join(hits[:5]) or "none"))
for f in ("src/Common/Dlgcode.c", "src/Setup/Setup.c", "src/SetupDLL/Setup.c"):
    t = text(f)
    check('regk, L"VeraCrypt"' not in t and not re.search(r'SearchAndDeleteRegistrySubString \([^;]*L"VeraCrypt"', t),
          "2.1f %s: Run value / MuiCache cleanup no longer target VeraCrypt" % f.split("/")[-2] + "/" + f.split("/")[-1])
check('#define TC_EXE_BASENAME' in text("src/Common/Tcdefs.h"), "2.1f TC_EXE_BASENAME defined")
wx = text("src/Release/Setup Files/Product64.wxs") + text("src/Release/Setup Files/ProductARM64.wxs")
check(wx.count('<Directory Id="APPLICATIONROOTFOLDER" Name="Paladin Crypt">') == 2, "2.1f MSI install folder 'Paladin Crypt'")

# ---- 2.2 display name (TC_APP_NAME, window titles/markers, resources, language files, MSI strings, file type)
tcd = text("src/Common/Tcdefs.h")
check(re.search(r'#define TC_APP_NAME\s+"Paladin Crypt"', tcd) is not None, "2.2 TC_APP_NAME = \"Paladin Crypt\"")
check(re.search(r'#define TC_BOOT_LOADER_SIGNATURE\s+"VeraCrypt"', tcd) is not None, "2.2 TC_BOOT_LOADER_SIGNATURE = \"VeraCrypt\" (unchanged loaders)")
hits = grep_src(re.compile(r"(?:BufferContainsString|BufferHasPattern|memcmp|strlen|wcslen)\s*\([^;]*TC_APP_NAME"), (".c", ".cpp"))
check(not hits, "2.2 boot-loader byte matches use the signature, not the display name (%s)" % (", ".join(hits[:5]) or "none"))
check('<VeraCrypt>"' in text("src/Common/Xml.c") and '</VeraCrypt>"' in text("src/Common/Xml.c")
      and '"VeraCrypt"))' in text("src/Mount/Mount.c"), "2.2 config XML root element stays <VeraCrypt> (Xml.c writer + Mount.c reader)")
m = re.search(r"#define TC_DLG_WINDOW_MARKER\s+'(....)'", tcd)
hits = grep_src(re.compile(r"\(LONG_PTR\) '(?:VERA|TRUE)'"), (".c", ".cpp"))
check(bool(m) and m.group(1) not in ("VERA", "TRUE") and not hits, "2.2 own dialog window marker, VeraCrypt/TrueCrypt markers not accepted (%s)" % (", ".join(hits[:3]) or "none"))
dlg_t = text("src/Common/Dlgcode.c") + text("src/Format/Tcformat.c")
check(dlg_t.count('wcsstr (name, L"Paladin Crypt")') == 3 and 'wcscmp (name, L"Paladin Crypt") == 0' in dlg_t
      and 'L"Paladin Crypt Setup"' in dlg_t and 'CAPTION "Paladin Crypt"' in text("src/Mount/Mount.rc"),
      "2.2 instance detection titles match the new window captions")
hits = grep_src(re.compile(r'CAPTION "[^"]*VeraCrypt|VALUE "(?:ProductName|FileDescription|LegalTrademarks)", "[^"]*VeraCrypt|"AM Crypto"'), (".rc", ".wxs"))
check(not hits, "2.2 no VeraCrypt captions / version-info names / AM Crypto (%s)" % (", ".join(hits[:5]) or "none"))
hits = [h for h in grep_src(re.compile(r"\.hc\b"), (".c", ".cpp", ".h", ".rc", ".wxs", ".wxl")) if not h.startswith("src/Main/")]  # src/Main = Linux/macOS UI
check(not hits, "2.2 volume extension is .pcvol, no .hc association left (%s)" % (", ".join(hits[:5]) or "none"))
wxl = text("src/Release/Setup Files/Strings-en.wxl")
check(wx_all.count('Manufacturer="Paladin Business Consulting"') == 4 and wx_all.count("var.ProductName = Paladin Crypt ") == 2
      and not re.search(r">[^<]*(?:VeraCrypt|\.hc\b)", wxl) and wx_all.count('Value="PaladinCryptVolume"') == 2, "2.2 MSI manufacturer/product/strings/file class")
check(not re.search(r'#define TC_(?:HOMEPAGE|APPLINK) L"https://(?:veracrypt|amcrypto)', tcd)
      and "veracrypt.jp\");" not in text("src/ExpandVolume/WinMain.cpp"), "2.2 homepage/app links point to the project")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rebrand_lang  # noqa: E402
eng = text("src/Common/Language.xml")
pk = rebrand_lang.protected_keys(eng)
redo = [os.path.basename(f) for f in [os.path.join(ROOT, "src", "Common", "Language.xml")] + sorted(
        __import__("glob").glob(os.path.join(ROOT, "Translations", "Language.*.xml")))
        if rebrand_lang.process(open(f, "rb").read().decode("utf-8"), f.endswith(os.path.join("Common", "Language.xml")), pk)[0]
        != open(f, "rb").read().decode("utf-8")]
check(not redo and len(pk) > 50, "2.2 language files rebranded (rule set idempotent, %d protected pre-boot keys) (%s)" % (len(pk), redo[:3] or "none"))
left = [m.group(2) for m in rebrand_lang.ENTRY.finditer(eng)
        if re.search(r"VeraCrypt|VERACRYPT", rebrand_lang.PROTECT_UP.sub("", rebrand_lang.PROTECT.sub("", m.group(3))))]
check(not left and eng.lstrip("\ufeff").startswith('<?xml version="1.0" encoding="utf-8"?>\n<VeraCrypt>'),
      "2.2 English strings: VeraCrypt only for pre-boot components/guide; root <VeraCrypt> kept (%s)" % (left[:3] or "none"))

print("%s: %d failure(s)" % ("FAILED" if fails else "OK", len(fails)))
sys.exit(1 if fails else 0)
