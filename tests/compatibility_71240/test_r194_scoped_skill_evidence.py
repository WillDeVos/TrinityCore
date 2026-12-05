"""R194: verify explicit scoped evidence boundaries; no game data embedded."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


class ScopedSkillEvidence(unittest.TestCase):
    def test_exact_input_digests_and_scope(self):
        runner = (ROOT / "tools/compatibility_71240/verify_public_wdc5_mixed.py").read_text()
        self.assertIn("94db0482552efaa9cd047520fd3dbd590050f5eaee89f45b7806bf53cf2d0641", runner)
        self.assertIn("14b80d06372b4615c8d97c2a53c5e32729d88579480931644dfaf6da8891c0ab", runner)
        self.assertIn('command.append("--readable-skill-only")', runner)
        self.assertIn('"full_binary_table_verified": not (atlas_scope or skill_scope)', runner)
        self.assertIn('"unmatched_csv_records": len(rows) - verified_count', runner)

    def test_all_readable_rows_and_fields_must_match(self):
        probe = (ROOT / "tools/compatibility_71240/native_public_wdc5.cpp").read_text()
        self.assertIn('skillReadableOnly ? 33u : 0u', probe)
        self.assertIn("physicalIds.size() == 18140 && rawMissing == 0 && rawMatched == 18140", probe)
        self.assertIn("materializedRows == 18140 && materializedMissing == 0 && materializedMatched == 18140", probe)
        self.assertIn("R194_SKILL_FIELD_DIFFERENCE", probe)
        self.assertIn("R194_NATIVE_PUBLIC_SKILL_READABLE_ONLY", probe)
