#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Parsing of hashcat's cracked-hash output for mode 22000.

hashcat >= 7 prints a cracked hash as

    <pmkid>:<mac_ap>:<mac_sta>:<essid>:<password>

with no ``WPA*`` prefix, while older versions (and the ``.22000`` input
format) use ``WPA*02*...:<password>``.  Both shapes must yield the
password, and banner/status lines such as ``Status...: Cracked`` must not.
"""

import io
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import pytest

sys.path.insert(0, '..')

from wifite.tools.hashcat import Hashcat, HashcatCracker

pytestmark = pytest.mark.timeout(30)

PMKID = 'b90a516b6c01e44bb9132f78a7cd3ba0'
AP = 'c83a353e7548'
STA = '9afee0bc1288'
ESSID = 'Tenda_3E7548'


class TestExtractPassword(unittest.TestCase):

    def test_hashcat7_colon_form(self):
        line = f'{PMKID}:{AP}:{STA}:{ESSID}:12345678'
        self.assertEqual(HashcatCracker.extract_password(line), '12345678')

    def test_hashcat7_line_with_cr_and_padding(self):
        # hashcat redraws its interactive line before printing the result.
        line = f'\r              \r{PMKID}:{AP}:{STA}:{ESSID}:88886666'
        self.assertEqual(HashcatCracker.extract_password(line), '88886666')

    def test_hashcat7_essid_containing_colon(self):
        line = f'{PMKID}:{AP}:{STA}:my:net:secretpass'
        self.assertEqual(HashcatCracker.extract_password(line), 'secretpass')

    def test_hashcat6_short_form(self):
        # hashcat 6 printed <mac_ap>:<mac_sta>:<essid>:<password>.
        line = f'{AP}:{STA}:{ESSID}:12345678'
        self.assertEqual(HashcatCracker.extract_password(line), '12345678')

    def test_legacy_wpa_form(self):
        line = (f'WPA*02*{PMKID}*{AP}*{STA}'
                f'*54656e64615f334537353438*aa*bb*02:12345678')
        self.assertEqual(HashcatCracker.extract_password(line), '12345678')

    def test_hex_encoded_plain(self):
        line = f'{PMKID}:{AP}:{STA}:{ESSID}:$HEX[70617373776f7264]'
        self.assertEqual(HashcatCracker.extract_password(line), 'password')

    def test_spaces_in_password_are_preserved(self):
        line = f'{PMKID}:{AP}:{STA}:{ESSID}: pass word '
        self.assertEqual(HashcatCracker.extract_password(line), ' pass word ')

    def test_banner_lines_are_not_passwords(self):
        for line in (
            'Status...........: Cracked',
            'Hash.Mode........: 22000 (WPA-PBKDF2-PMKID+EAPOL)',
            'Hash.Target......: /tmp/target.22000',
            'Time.Started.....: Thu Dec 10 06:22:27 2026',
            'Stopped: Thu Dec 10 06:22:28 2026',
            '',
            'no colon here',
        ):
            self.assertIsNone(HashcatCracker.extract_password(line), line)


class TestCheckPotfile(unittest.TestCase):

    def test_hashcat7_show_output_is_parsed(self):
        stdout = f'{PMKID}:{AP}:{STA}:{ESSID}:12345678\n'
        with patch('wifite.tools.hashcat.Process.call',
                   return_value=(stdout, '')), \
                patch.object(Hashcat, 'should_use_force',
                             staticmethod(lambda: False)):
            self.assertEqual(Hashcat._check_potfile('t.22000'), '12345678')

    def test_empty_show_output(self):
        with patch('wifite.tools.hashcat.Process.call',
                   return_value=('', '')), \
                patch.object(Hashcat, 'should_use_force',
                             staticmethod(lambda: False)):
            self.assertIsNone(Hashcat._check_potfile('t.22000'))


class FakeStdoutProcess:
    def __init__(self, payload, returncode=0):
        self._returncode = returncode
        self.pid = SimpleNamespace(stdout=io.BytesIO(payload),
                                   stderr=io.BytesIO(b''))

    def poll(self):
        return self._returncode


class TestReaderCapturesHashcat7Line(unittest.TestCase):

    def test_reader_captures_password(self):
        payload = (b'\r            \r' + PMKID.encode() + b':' + AP.encode()
                   + b':' + STA.encode() + b':' + ESSID.encode()
                   + b':12345678\n')
        cracker = HashcatCracker('t.22000', 'words.txt')
        cracker.proc = FakeStdoutProcess(payload)
        cracker._read_output()
        self.assertEqual(cracker._result_key, '12345678')


if __name__ == '__main__':
    unittest.main()
