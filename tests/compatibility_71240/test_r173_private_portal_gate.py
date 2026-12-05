"""Synthetic-only tests for the client portal safety gate."""
import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest
HERE=Path(__file__).resolve().parents[2]/"tools"/"compatibility_71240"
sys.path.insert(0,str(HERE))
spec=importlib.util.spec_from_file_location("observe_text",HERE/"observe_71240_text_pages.py")
mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
class PortalGate(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.exe=Path(self.tmp.name)/"_retail_"/"Wow.exe"
        self.exe.parent.mkdir()
        self.cfg=self.exe.parent/"WTF"/"Config.wtf"
        self.cfg.parent.mkdir()
    def test_missing_refused(self):
        with self.assertRaises(mod.Refused):mod.require_private_portal(self.exe)
    def test_loopback_and_rfc1918(self):
        for host in ("127.0.0.1","10.3.2.1","172.16.4.20","192.168.1.25","localhost"):
            with self.subTest(host=host):
                self.cfg.write_text(f'SET portal "{host}"\n')
                self.assertTrue(mod.require_private_portal(self.exe))
    def test_public_dns_ambiguous_duplicates_refused(self):
        for value in ('SET portal "us"\n','SET portal "8.8.8.8"\n',
                      'SET portal "example.com"\n','SET portal "fe80::1"\n',
                      'SET portal "192.168.1.1"\nSET portal "127.0.0.1"\n',
                      'SET portal "192.168.1.1:1119"\n'):
            with self.subTest(value=value):
                self.cfg.write_text(value)
                with self.assertRaises(mod.Refused):mod.require_private_portal(self.exe)
if __name__=="__main__":unittest.main()
