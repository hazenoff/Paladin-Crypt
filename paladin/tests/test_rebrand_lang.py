#!/usr/bin/env python3
"""Unit tests for paladin/tools/rebrand_lang.py (pure functions; no repo files are written)."""
import os, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))
import rebrand_lang as R  # noqa: E402

EN = """<?xml version="1.0" encoding="utf-8"?>
<VeraCrypt>
  <localization prog-version="1.27.0">
    <language langid="en" name="English" en-name="English" version="0.0.0" translators="TrueCrypt/VeraCrypt Teams" />
    <entry lang="en" key="A">Start VeraCrypt</entry>
    <entry lang="en" key="B">The VeraCrypt Boot Loader is damaged; VeraCrypt cannot continue.</entry>
    <entry lang="en" key="C">Copy 'VeraCrypt.exe', 'VeraCrypt Format.exe' and 'VeraCryptExpander.exe'; 'veracrypt.sys' and 'veracrypt-x64.sys'.</entry>
    <entry lang="en" key="D">Associate the .hc file &amp;extension with VeraCrypt</entry>
    <entry lang="en" key="E">Insert your VeraCrypt Rescue Disk.</entry>
    <entry lang="en" key="DIST_PACKAGE_CORRUPTED">Damaged (from the official VeraCrypt website at https://veracrypt.jp).</entry>
    <entry lang="en" key="F">Force VeraCrypt entry to be first; see https://veracrypt.jp/en/Troubleshooting.html</entry>
    <entry lang="en" key="G">multi
line VeraCrypt</entry>
    <entry lang="en" key="H">IMPORTANT: VERACRYPT WILL NOT ENCRYPT IT (SEE THE VERACRYPT USER'S GUIDE); Veracrypt, veraCrypt, veracrypt.org.</entry>
  </localization>
  <xs:schema><xs:element name="VeraCrypt"/></xs:schema>
</VeraCrypt>
"""
DE = """<VeraCrypt>
    <entry lang="de" key="A">VeraCrypt starten</entry>
    <entry lang="de" key="B">Der VeraCrypt-Bootloader ist defekt; VeraCrypt kann nicht fortfahren.</entry>
    <entry lang="de" key="DIST_PACKAGE_CORRUPTED">Defekt (https://veracrypt.jp).</entry>
    <entry lang="de" key="D">.hc-Dateien mit VeraCrypt verknuepfen</entry>
</VeraCrypt>
"""


class T(unittest.TestCase):
    def setUp(self):
        self.pk = R.protected_keys(EN)
        self.en, _ = R.process(EN, True, self.pk)
        self.de, _ = R.process(DE, False, self.pk)

    def test_protected_keys_from_english(self):
        self.assertEqual(self.pk, {"B", "E", "F", "H"})

    def test_root_schema_attrs_untouched(self):
        self.assertIn("<VeraCrypt>", self.en)
        self.assertIn("</VeraCrypt>", self.en)
        self.assertIn('<xs:element name="VeraCrypt"/>', self.en)
        self.assertIn('translators="TrueCrypt/VeraCrypt Teams"', self.en)

    def test_english_display(self):
        self.assertIn(">Start Paladin Crypt<", self.en)
        self.assertIn("The VeraCrypt Boot Loader is damaged; Paladin Crypt cannot continue.", self.en)
        self.assertIn("Insert your VeraCrypt Rescue Disk.", self.en)
        self.assertIn("Force VeraCrypt entry to be first; see https://veracrypt.jp/en/Troubleshooting.html", self.en)
        self.assertIn("multi\nline Paladin Crypt<", self.en)

    def test_casings(self):
        self.assertIn("IMPORTANT: PALADIN CRYPT WILL NOT ENCRYPT IT (SEE THE VERACRYPT USER'S GUIDE); Paladin Crypt, Paladin Crypt, veracrypt.org.", self.en)

    def test_file_names_and_extension(self):
        self.assertIn("'PaladinCrypt.exe', 'PaladinCrypt Format.exe' and 'PaladinCryptExpander.exe'; "
                      "'paladincrypt.sys' and 'paladincrypt-x64.sys'.", self.en)
        self.assertIn("Associate the .pcvol file &amp;extension with Paladin Crypt", self.en)

    def test_dist_package(self):
        self.assertIn(R.DIST_EN, self.en)
        self.assertNotIn("DIST_PACKAGE_CORRUPTED", self.de)
        self.assertNotIn("\n    \n", self.de)

    def test_translation(self):
        self.assertIn(">Paladin Crypt starten<", self.de)
        self.assertIn("Der VeraCrypt-Bootloader ist defekt; VeraCrypt kann nicht fortfahren.", self.de)  # protected key
        self.assertIn(".pcvol-Dateien mit Paladin Crypt verknuepfen", self.de)

    def test_idempotent(self):
        en2, _ = R.process(self.en, True, R.protected_keys(self.en))
        de2, _ = R.process(self.de, False, R.protected_keys(self.en))
        self.assertEqual(en2, self.en)
        self.assertEqual(de2, self.de)


if __name__ == "__main__":
    unittest.main(verbosity=2)
