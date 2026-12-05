"""Synthetic-only negative-control tests; never open a game client."""
import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest import mock

TOOLS = Path(__file__).resolve().parents[2] / 'tools' / 'compatibility_71240'
sys.path.insert(0, str(TOOLS))
spec = importlib.util.spec_from_file_location('r175_word_control', TOOLS / 'triage_opcode_words.py')
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def section(*groups):
    out = bytearray()
    for group in groups:
        out.extend(struct.pack('<' + 'I'*len(group), *group))
        out.extend(bytes([0xFF]) * 4)  # delimiter
    return 1024, bytes(out)


class StaticFalsePositiveTriage(unittest.TestCase):
    def test_scanner_never_mistakes_these_for_verified_packet_ids(self):
        sample = section([0x400040] * 16)
        stats = mod.compare_sections({'.rdata': sample}, {'.rdata': sample})['.rdata']
        self.assertEqual(stats['identical_sequence_in_71319'], 1)
        self.assertEqual(stats['longest_run'], 16)
        self.assertTrue(stats['top_candidate_runs'][0]['likely_structured_false_positive'])
        self.assertEqual(stats['top_candidate_runs'][0]['utf16_ascii_pair_fraction'], 1)

    def test_unchanged_control_is_not_proof_of_opcode(self):
        values = [0x430029 + i for i in range(24)]
        report = mod.compare_sections({'.rdata': section(values)},
                                      {'.rdata': section(values)})['.rdata']
        self.assertEqual(report['identical_sequence_in_71319'], 1)
        self.assertTrue(report['top_candidate_runs'][0]['identical_in_71319_control'])

    def test_differing_control_is_still_not_proven_opcode(self):
        first = [0x3D0001 + i for i in range(20)]
        second = [0x3D0101 + i for i in range(20)]
        report = mod.compare_sections({'.rdata': section(first)},
                                      {'.rdata': section(second)})['.rdata']
        self.assertEqual(report['identical_sequence_in_71319'], 0)
        self.assertFalse(report['top_candidate_runs'][0]['identical_in_71319_control'])

    def test_stride_table_is_not_validated_as_dispatch(self):
        values = [0x2D0000 + 12 * i for i in range(40)]
        self.assertTrue(mod._score(values)['likely_structured_false_positive'])
        self.assertEqual(mod._score(values)['repeating_delta_fraction'], 1)

    def test_rdata_only_and_missing_sections_empty(self):
        report = mod.compare_sections({'.text': section([0x430029] * 20)},
                                      {'.text': section([0x430029] * 20)})
        self.assertEqual(report['.rdata']['exact_candidate_runs'], 0)
        self.assertEqual(report['.data']['exact_candidate_runs'], 0)

    def test_non_numeric_bytes_and_short_runs_rejected(self):
        self.assertEqual(mod.find_runs(bytes(40)), [])
        self.assertEqual(mod.find_runs(struct.pack('<I', 0x430029) * 11), [])
        with self.assertRaises(mod.TriageRefused):
            mod.find_runs('not bytes')
        with self.assertRaises(mod.TriageRefused):
            mod.find_runs(b'abc', minimum=1)

    def test_report_contains_no_client_bytes(self):
        stats = mod.compare_sections({'.rdata': section([0x400040] * 16)},
                                     {'.rdata': section([0x400040] * 16)})
        raw = json.dumps(stats)
        self.assertNotIn('0x400040', raw)
        self.assertNotIn('Wow.exe', raw)
        self.assertNotIn('00 40', raw)

    def test_nonoriginal_exe_rejected_before_observing_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / 'Wow.exe'
            bad.write_bytes(b'NO GAME CLIENT HERE')
            with mock.patch.object(mod, 'inspect', return_value={
                'binary_sha256': 'x' * 64,
                'build_info_sha256': mod.EXACT_BUILD_INFO_SHA
            }):
                with self.assertRaises(mod.TriageRefused):
                    mod.analyze(bad, bad, bad)


if __name__ == '__main__':
    unittest.main()
