import csv
import json
import os
from pathlib import Path
import struct
import tempfile

from app.core.cache_engine import project_dir, sha256, atomic_json
from app.core.analyzer_app import run_pair
from app.core.pair_compare import compare_inventories
from app.core.pe_validation import PEImage


def make_pe(path, unique):
    b = bytearray(0x700)
    b[:2] = b'MZ'
    struct.pack_into('<I', b, 0x3C, 0x80)
    b[0x80:0x84] = b'PE\0\0'
    struct.pack_into('<HHIIIHH', b, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0)
    struct.pack_into('<H', b, 0x98, 0x20B)
    struct.pack_into('<I', b, 0x98+60, 0x200)
    sec = 0x98+0xF0
    b[sec:sec+8] = b'.text\0\0\0'
    struct.pack_into('<IIII', b, sec+8, 0x400, 0x1000, 0x400, 0x200)
    b[0x200:0x204] = bytes([0x48, 0x89, 0x11, unique])
    path.write_bytes(b)


def make_fake_headless(ghidra_dir):
    support = ghidra_dir / 'support'
    support.mkdir(parents=True)
    executable = support / 'analyzeHeadless'
    executable.write_text('''#!/usr/bin/env python3
import json, os, pathlib, sys
args = sys.argv[1:]
root = pathlib.Path(args[0])
project_name = args[1]
with open(os.environ['FAKE_GHIDRA_CALLS'], 'a') as f:
    f.write('import\\n' if '-import' in args else 'process\\n')
if '-import' in args:
    binary = pathlib.Path(args[args.index('-import')+1])
    (root / (project_name + '.gpr')).write_text(binary.name)
    (root / (project_name + '.rep')).mkdir(exist_ok=True)
    print('REPORT: Import succeeded')
elif '-process' in args:
    output = pathlib.Path(args[args.index('-postScript')+2])
    # Content is deterministic for identical binaries; enough to check cache/reuse.
    entry = {'rva':'0x1000', 'name':'Mock', 'body_bytes':8, 'instruction_count':2,
             'call_instructions':0, 'branch_instructions':0, 'bytes_readable':True,
             'byte_sha256': 'abc', 'mnemonic_sha256': '123',
             'inventory_schema':2, 'body_ranges':[['0x1000','0x1007']],
             'normalized_sha256':'n-123', 'normalized_status':'OK',
             'cfg_status':'OK', 'cfg_blocks':1, 'cfg_edges':0,
             'cfg_terminal_blocks':1, 'cfg_backward_edges':0,
             'direct_call_targets':[], 'direct_call_targets_truncated':False,
             'abi_hypothesis':{'parameter_count':0,'calling_convention':'default'}}
    output.write_text(json.dumps(entry) + '\\n', encoding='utf-8')
    print('INVENTORY_OK: 1 functions')
else:
    sys.exit(3)
''', encoding='utf-8')
    executable.chmod(0o755)


def main():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        make_fake_headless(root/'ghidra')
        known, target = root/'known.dll', root/'target.dll'
        make_pe(known, 0xAA)
        make_pe(target, 0xBB)
        reference = root/'reference.toml'
        reference.write_text('''[0x0001]
name = "Alpha"
rva = "0x1000"
sig = "48 89 ?? AA"

[0x0002]
name = "AlphaAlias"
rva = "0x1000"
sig = "48 89 ?? AA"
''', encoding='utf-8')
        assert PEImage(known).read_rva(0x1000, 4) == bytes.fromhex('48 89 11 AA')
        assert PEImage(known).read_rva(0x1400, 4) is None
        calls = root/'calls.txt'
        os.environ['FAKE_GHIDRA_CALLS'] = str(calls)
        out, cache = root/'out', root/'cache'
        first = run_pair(root/'ghidra', known, target, reference, out, cache, progress=lambda x: None, auto_location_enabled=False, dispatch_enabled=False, late_pipeline_enabled=False)
        assert not first['known']['cached_project']
        assert not first['target']['cached_project']
        assert first['toml_reference']['validation']['signature_match'] == 2
        assert first['comparison']['unique_identical_instruction_bytes'] == 1
        assert calls.read_text().splitlines() == ['import','import','process','process']
        # Legacy v0.5 flat cache, sha256 and prefix location.
        assert (project_dir(root/'ghidra', sha256(known), cache)/'analysis_ok.json').is_file()
        again = run_pair(root/'ghidra', known, target, reference, out, cache, progress=lambda x: None, auto_location_enabled=False, dispatch_enabled=False, late_pipeline_enabled=False)
        assert again['known']['cached_project'] and again['target']['cached_project']
        assert calls.read_text().splitlines() == ['import','import','process','process']
        current=Path(again['result_dir'])
        assert (current/'comparison_summary.json').is_file()
        with (current/'reference_validation.csv').open(encoding='utf-8-sig', newline='') as fp:
            rows = list(csv.DictReader(fp))
        assert len(rows) == 2 and all(r['signature_check'] == 'SIGNATURE_MATCH' for r in rows)
        same = run_pair(root/'ghidra', known, known, reference, out, cache, progress=lambda x: None, auto_location_enabled=False, dispatch_enabled=False, late_pipeline_enabled=False)
        assert same['same_binary_sha256'] is True
        # Metadata of v0.5 must be accepted without re-import.
        proj = project_dir(root/'ghidra', sha256(known), cache)
        metadata = proj/'analysis_ok.json'
        atomic_json(metadata, {'dll_sha256':sha256(known), 'dll_name':'known.dll'})
        again = run_pair(root/'ghidra', known, target, reference, out, cache, progress=lambda x: None, auto_location_enabled=False, dispatch_enabled=False, late_pipeline_enabled=False)
        assert again['known']['cached_project']
        print('PASS: legacy v0.6 regression adapted for v0.7: SHA-256, reuse, metadata, PE masks')
        print('Output files:', sorted(p.name for p in out.iterdir()))
    rows_a = [{'byte_sha256':'X', 'mnemonic_sha256':'Y', 'body_bytes': 8,'instruction_count': 2},
              {'byte_sha256':'Z', 'mnemonic_sha256':'Y2', 'body_bytes': 9,'instruction_count': 3}]
    rows_b = [{'byte_sha256':'X', 'mnemonic_sha256':'Y', 'body_bytes': 8,'instruction_count': 2}]
    result = compare_inventories(rows_a, rows_b)
    assert result['unique_identical_instruction_bytes'] == 1
    print('PASS: comparison summaries')

if __name__ == '__main__':
    main()
