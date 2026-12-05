"""Synthetic-only tests: no game process, PIDs, or Blizzard binary in CI."""
import importlib.util
from pathlib import Path
import sys
import unittest
HERE=Path(__file__).resolve().parents[2]/"tools"/"compatibility_71240"
sys.path.insert(0,str(HERE))
spec=importlib.util.spec_from_file_location("observe_text",HERE/"observe_71240_text_pages.py")
mod=importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

class WitnessTests(unittest.TestCase):
    def test_entropy_and_bound(self):
        self.assertAlmostEqual(mod.entropy(bytes(range(256))*16),8)
        self.assertEqual(mod.entropy(b"a"*4096),0)
        self.assertEqual(len(mod.indexes(15175,128)),128)
        self.assertEqual(mod.indexes(15175,128)[-1],15174)
        with self.assertRaises(mod.Refused):
            mod.indexes(15175,129)
    def test_only_aggregate(self):
        disk=bytes(range(256))*16*3
        def read_page(i):
            return b"x"*4096 if i==1 else disk[i*4096:(i+1)*4096]
        report=mod.summarize(disk,read_page,3)
        self.assertEqual(report["readable"],3)
        self.assertEqual(report["entropy_drop_pages"],1)
        self.assertEqual(report["low_entropy_pages"],1)
        self.assertFalse(report["raw_bytes_exported"])
        self.assertTrue(all(not isinstance(v,(bytes,bytearray)) for v in report.values()))
    def test_denied_page(self):
        result=mod.summarize(b"x"*8192,lambda i:None,2)
        self.assertEqual(result["unreadable"],2)
        self.assertIsNone(result["mean_memory_entropy"])
if __name__=="__main__":unittest.main()
