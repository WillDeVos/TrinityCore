#!/usr/bin/env python3
"""Read-only paired control for apparent opcode words in original retail 71240.

This produces ONLY aggregate false-positive context. Four-byte numbers in a
Blizzard PE are NOT semantically identified packet opcodes. Does not launch WoW.
"""
import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path
import struct
import sys

from inspect_retail71240 import inspect, InspectionError
from probe_pe_71240 import pe_sections

EXACT_CLIENT_SHA = '706ddd955877fec3befb6e0e026503638ee3843f6995d54f537956a37b75f132'
EXACT_BUILD_INFO_SHA = 'd3fc3611ede614ab7888562e7995ae2fd38bac3ed5f975466c0866e9ae5b91b7'
CONTROL_71319_SHA = '0677a46bedbde45dc31826399b4e4e7abed7371bf5b97afc9659ee21e09fc7a4'
MIN_RUN = 12


class TriageRefused(ValueError):
    pass


def looks_like_opcode_word(value):
    """Intentionally broad historical numeric shape, not a packet grammar."""
    return (value >> 24 == 0 and 0x2A <= (value >> 16) <= 0x4C
            and (value >> 8) & 0xFF <= 6)


def find_runs(data, section_offset=0, minimum=MIN_RUN):
    if not isinstance(data, bytes) or minimum < 2 or not 0 <= section_offset:
        raise TriageRefused('invalid input')
    current = []
    output = []
    for pos in range(0, len(data) - 3, 4):
        value = struct.unpack_from('<I', data, pos)[0]
        if looks_like_opcode_word(value):
            current.append(value)
        else:
            if len(current) >= minimum:
                output.append(current)
            current = []
    if len(current) >= minimum:
        output.append(current)
    return output


def _score(run):
    if len(run) < 2:
        raise TriageRefused('short run')
    high_utf16 = sum(v & 0xFF00FF00 == 0 for v in run) / len(run)
    deltas = [run[i+1] - run[i] for i in range(len(run)-1)]
    counts = Counter(deltas)
    delta_fraction = counts.most_common(1)[0][1] / len(deltas)
    return dict(words=len(run), distinct_words=len(set(run)),
                utf16_ascii_pair_fraction=round(high_utf16, 3),
                repeating_delta_fraction=round(delta_fraction, 3),
                likely_structured_false_positive=(high_utf16 >= 0.9 or delta_fraction >= 0.75))


def compare_sections(exact_sections, control_sections):
    """Only data sections; control proves reproducibility, not packet meaning."""
    report = {}
    for section in ('.rdata', '.data'):
        exact = find_runs(exact_sections[section][1]) if section in exact_sections else []
        ctl = find_runs(control_sections[section][1]) if section in control_sections else []
        control_fingerprints = Counter(hashlib.sha256(struct.pack('<' + 'I'*len(row), *row)).digest() for row in ctl)
        shared = 0
        stats = []
        for row in sorted(exact, key=len, reverse=True):
            signature = hashlib.sha256(struct.pack('<' + 'I'*len(row), *row)).digest()
            in_control = control_fingerprints[signature] > 0
            if in_control:
                shared += 1
                control_fingerprints[signature] -= 1
            stats.append(dict(_score(row), identical_in_71319_control=in_control))
        report[section] = dict(exact_candidate_runs=len(exact),
                               identical_sequence_in_71319=shared,
                               longest_run=max((len(row) for row in exact), default=0),
                               top_candidate_runs=stats[:8])
    return report


def analyze(original_exe, build_info, control_exe):
    observed = inspect(original_exe, build_info)
    if (observed['binary_sha256'] != EXACT_CLIENT_SHA
            or observed['build_info_sha256'] != EXACT_BUILD_INFO_SHA):
        raise TriageRefused('exact original client or build info does not match')
    original = Path(original_exe).read_bytes()
    control = Path(control_exe).read_bytes()
    if (hashlib.sha256(original).hexdigest() != EXACT_CLIENT_SHA
            or hashlib.sha256(control).hexdigest() != CONTROL_71319_SHA):
        raise TriageRefused('client changed or wrong comparison build')
    return {'schema': 'tc-retail-71240-static-numeric-control-v1',
            'build': '12.1.7.71240',
            'original_sha256': EXACT_CLIENT_SHA,
            'control_71319_sha256': CONTROL_71319_SHA,
            'sections': compare_sections(pe_sections(original), pe_sections(control)),
            'read_only': True, 'client_launched': False,
            'bytes_exported': False, 'auth_key_verified': False,
            'opcodes_verified': False,
            'status': 'UNVERIFIED_OPCODE_LIKE_WORDS_FALSE_POSITIVE_TRIAGE',
            'warning': ('Even an unmatched original-client numeric run is not an opcode '
                        'mapping. Verify semantic packet-dispatch xrefs and independent '
                        'protocol evidence before changing any C++ opcode.')}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--exe', type=Path, required=True)
    parser.add_argument('--build-info', type=Path, required=True)
    parser.add_argument('--control-exe', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        report = analyze(args.exe, args.build_info, args.control_exe)
    except (InspectionError, TriageRefused, OSError, UnicodeError, ValueError,
            struct.error, IndexError, TypeError, KeyError):
        print('TRIAGE_REFUSED: wrong build, malformed client or invalid evidence', file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
