"""Offline regression for v0.7. Fake Headless does not validate Ghidra Java API."""
import csv
import json
import os
from pathlib import Path
import struct
import tempfile

from app.core.analyzer_app import run_pair, APP_VERSION
from app.core.cache_engine import project_dir, sha256
from app.analysis.feature_validation import locate_reference_rva, validate_inventory_features
from app.analysis.comparison_evidence import build_evidence
from app.core.pe_validation import PEImage


def make_pe(path, byte):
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
    b[0x200:0x204] = bytes([0x48, 0x89, 0x11, byte])
    b[0x210:0x214] = bytes([0x40, 0x53, 0x55, 0x57])
    path.write_bytes(b)


def make_ghidra(base):
    support = base/'support'
    support.mkdir(parents=True)
    fake = support/'analyzeHeadless'
    fake.write_text('''#!/usr/bin/env python3
import json, os, pathlib, sys
args = sys.argv[1:]
root = pathlib.Path(args[0])
name = args[1]
with open(os.environ['FAKE_GHIDRA_CALLS'], 'a') as fp:
    fp.write('import\\n' if '-import' in args else 'process\\n')
if '-import' in args:
    binary = pathlib.Path(args[args.index('-import') + 1])
    (root / (name + '.gpr')).write_text(binary.name)
    (root / (name + '.rep')).mkdir(exist_ok=True)
    print('REPORT: Import succeeded')
elif '-process' in args:
    output = pathlib.Path(args[args.index('-postScript') + 2])
    old = output.parent.parent.parent.parent.name == 'KNOWN'  # unused, choose role based on binary
    binary = (root / (name + '.gpr')).read_text()
    if binary == 'known.dll':
        data = [
            {'rva':'0x1000', 'name':'Alpha', 'body_ranges':[['0x1000','0x103F'], ['0x1100','0x110F']],
             'byte_sha256':'hash-X', 'mnemonic_sha256':'m-X', 'normalized_sha256':'n-X'},
            {'rva':'0x1200', 'name':'Beta', 'body_ranges':[['0x1200','0x121F']],
             'byte_sha256':'hash-Y', 'mnemonic_sha256':'m-Y', 'normalized_sha256':'n-Y'}]
    else:
        data = [
            {'rva':'0x2000', 'name':'AlphaNew', 'body_ranges':[['0x2000','0x2040']],
             'byte_sha256':'hash-X', 'mnemonic_sha256':'m-X', 'normalized_sha256':'n-X'},
            {'rva':'0x2200', 'name':'BetaNew', 'body_ranges':[['0x2200','0x2230']],
             'byte_sha256':'hash-Y', 'mnemonic_sha256':'m-Y', 'normalized_sha256':'n-Y'}]
    for record in data:
        record.update({'inventory_schema':2, 'body_bytes':64, 'instruction_count':12,
                       'call_instructions':1, 'branch_instructions':2,
                       'bytes_readable':True, 'normalized_status':'OK',
                       'cfg_status':'OK','cfg_blocks':3,'cfg_edges':3,'cfg_terminal_blocks':1,
                       'cfg_backward_edges':0,'abi_hypothesis':{'parameter_count':1,'calling_convention':'default'},
                       'direct_call_targets':[],'direct_call_targets_truncated':False})
    output.write_text(''.join(json.dumps(v)+'\\n' for v in data), encoding='utf-8')
    print('INVENTORY_OK: ' + str(len(data)) + ' functions')
else:
    sys.exit(5)
''', encoding='utf-8')
    fake.chmod(0o755)


def run():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        make_ghidra(root/'ghidra')
        known, target = root/'known.dll', root/'target.dll'
        make_pe(known, 0xAA)
        make_pe(target, 0xBB)
        ref = root/'ref.toml'
        ref.write_text('''[0xA]
name = "Alpha"
rva = "0x1000"
sig = "48 89 ?? AA"

[0xB]
name = "AlphaAlias"
rva = "0x1000"
sig = "48 89 ?? AA"

[0xC]
name = "AlphaInterior"
rva = "0x1010"
sig = "40 53 55 57"

[0xD]
name = "Beta"
rva = "0x1200"
sig = "00 00"
''', encoding='utf-8')
        calls = root/'calls.log'
        os.environ['FAKE_GHIDRA_CALLS'] = str(calls)
        out = root/'reports'
        cache = root/'cache'
        report = run_pair(root/'ghidra', known, target, ref, out, cache, progress=lambda _:None, auto_location_enabled=False, dispatch_enabled=False, late_pipeline_enabled=False)
        assert report['version'] == APP_VERSION
        assert report['toml_reference']['validation']['reference_entries'] == 4
        assert report['toml_reference']['validation']['unique_rvas'] == 3
        assert report['toml_reference']['validation']['alias_groups'] == 1
        assert report['toml_reference']['validation']['ghidra_inside_function'] == 1
        assert report['comparison']['unique_identical_instruction_bytes'] == 2
        assert (out/'evidence_report.json').is_file()
        records = json.loads((out/'evidence_report.json').read_text())['items']
        assert [r['status'] for r in records] == [
            'EXACT_BYTES_UNIQUE_REVIEW', 'EXACT_BYTES_UNIQUE_REVIEW',
            'INTERIOR_NEEDS_ALIGNMENT', 'EXACT_BYTES_UNIQUE_REVIEW']
        assert records[2]['source_owners'][0]['offset'] == 0x10
        assert records[2]['candidates'][0]['target_function_rva'] == '0x2000'
        assert records[0]['alias_names'] == ['Alpha', 'AlphaAlias']
        with (out/'reference_validation.csv').open(encoding='utf-8-sig', newline='') as f:
            validation = list(csv.DictReader(f))
        assert validation[2]['ghidra_location'] == 'INSIDE_FUNCTION'
        assert validation[2]['owner_function_rva'] == '0x1000'
        assert validation[2]['offset_inside_function'] == '0x10'
        assert calls.read_text().splitlines() == ['import', 'import', 'process', 'process']
        second = run_pair(root/'ghidra', known, target, ref, out, cache, progress=lambda _:None, auto_location_enabled=False, dispatch_enabled=False, late_pipeline_enabled=False)
        assert second['known']['cached_project'] and second['target']['cached_project']
        assert calls.read_text().splitlines() == ['import', 'import', 'process', 'process']
        # Exactly identical binaries: useful self-test, no duplicate import.
        same=run_pair(root/'ghidra', known, known, ref, out, cache, progress=lambda _:None, auto_location_enabled=False, dispatch_enabled=False, late_pipeline_enabled=False)
        assert json.loads((Path(same['result_dir'])/'analysis_summary.json').read_text())['same_binary_sha256']
        assert calls.read_text().splitlines() == ['import', 'import', 'process', 'process']
        # Existing v0.6 project layout is unchanged; new v2 inventories are side-by-side.
        folder = project_dir(root/'ghidra', sha256(known), cache)
        inventory = next((folder/'function_inventories').glob('inventory_*.jsonl'))
        manifest = inventory.with_suffix('.meta.json')
        assert manifest.is_file()
        metadata = json.loads(manifest.read_text())
        assert metadata['complete'] and metadata['inventory_schema'] == 2
        assert (folder/'feature_exports').is_dir()
        # Corrupted checksum must never be silently reused.
        metadata['inventory_sha256'] = 'broken'
        manifest.write_text(json.dumps(metadata))
        try:
            run_pair(root/'ghidra', known, target, ref, out, cache, progress=lambda _:None, auto_location_enabled=False, dispatch_enabled=False, late_pipeline_enabled=False)
        except RuntimeError as exc:
            assert 'несовместим' in str(exc)
        else:
            raise AssertionError('Corrupt cache must not be reused')
        # Exact coverage of disjoint Ghidra body ranges, not rva+size.
        fake_rows = [{'rva':'0x1000', 'body_ranges':[['0x1000','0x1010'],['0x2000','0x2010']]}]
        assert locate_reference_rva(0x1500, fake_rows)['status'] == 'NOT_IN_GHIDRA_FUNCTION'
        assert locate_reference_rva(0x2005, fake_rows)['status'] == 'INSIDE_FUNCTION'
        assert locate_reference_rva(0x1002, [{'rva':'0x1000','body_bytes':50}])['status'] == 'BODY_RANGES_UNAVAILABLE'
        # One target hit is not a globally unique byte match if the known DLL has duplicates.
        row = {'rva':'0x1000', 'body_ranges':[['0x1000','0x1020']],
               'bytes_readable':True,'byte_sha256':'X','instruction_count':10,'body_bytes':20}
        another = {**row, 'rva':'0x1200', 'body_ranges':[['0x1200','0x1220']]}
        new_row = {**row, 'rva':'0x2200', 'body_ranges':[['0x2200','0x2220']]}
        from app.analysis.comparison_evidence import build_evidence
        e = build_evidence([{'section':'ID','name':'F','old_rva':0x1000,'old_rva_text':'0x1000'}],
                           [{'section':'ID','signature_check':'SIGNATURE_MATCH'}],
                           [row, another], [new_row])
        assert e['items'][0]['status'] == 'UNIQUE_CANDIDATE_REVIEW'
        assert PEImage(known).read_rva(0x1010, 4) == bytes.fromhex('40 53 55 57')
        print('PASS v0.7: aliases, interior offsets, sidecars, manifest checks, repeat cache, identical binaries')


if __name__ == '__main__':
    run()
