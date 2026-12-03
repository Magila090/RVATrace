"""Offline regression tests for v0.9.1 pair-keyed VT cache and BSim bridge."""
import csv
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from app.ghidra import vt_cache
from app.ghidra.bsim_bridge import annotate_bsim, load_bsim_json
from app.ghidra.vt_bridge import md5_file


def write_test_vt(path, md5_a, md5_b):
    with Path(path).open('w', encoding='utf-8', newline='') as f:
        w = csv.writer(f)
        w.writerow(['source_md5', 'target_md5', 'correlator', 'source_rva',
                    'target_rva', 'similarity', 'confidence'])
        w.writerow([md5_a, md5_b, 'Exact Function Instructions Match',
                    '0x100', '0x200', '1.0', '100'])


def run():
    with TemporaryDirectory() as td:
        root = Path(td)
        ghidra = root / 'ghidra'
        src = root / 'known.dll'; tgt = root / 'target.dll'
        src.write_bytes(b'known binary'); tgt.write_bytes(b'target binary')
        script = root / 'ghidra_scripts/ExportVersionTrackingReview.java'
        script.parent.mkdir()
        script.write_text('// test script', encoding='utf-8')
        calls = []

        def pretend_execute(cmd, logfile, progress, required_marker=None):
            calls.append(list(map(str, cmd)))
            project_root = Path(cmd[1]); (project_root / 'VTPairAnalysis.rep').mkdir(exist_ok=True)
            (project_root / 'VTPairAnalysis.gpr').write_text('project', encoding='utf-8')
            if '-postScript' in cmd:
                i = cmd.index('-postScript')
                assert cmd[i+2].endswith('.csv')
                write_test_vt(cmd[i+2], md5_file(src), md5_file(tgt))
                assert required_marker == 'VT_EXPORT_OK:'
            else:
                assert '-import' in cmd
                assert required_marker == 'REPORT: Import succeeded'

        with patch.object(vt_cache, 'find_headless', return_value=ghidra / 'headless'), \
             patch.object(vt_cache, 'resource_dir', return_value=script.parent), \
             patch.object(vt_cache, 'ghidra_build_fingerprint', return_value='versionbuild'), \
             patch.object(vt_cache, 'execute', side_effect=pretend_execute):
            dest, first = vt_cache.prepare_vt(ghidra, src, tgt, root / 'cache', root)
            assert dest.is_file() and first['vt_rows'] == 1 and first['cache_hit'] is False
            assert len(calls) == 3, calls
            assert src.read_bytes() == b'known binary' and tgt.read_bytes() == b'target binary'
            again, second = vt_cache.prepare_vt(ghidra, src, tgt, root / 'cache', root)
            assert again == dest and second['cache_hit'] and len(calls) == 3
            metadata = json.loads(dest.with_suffix('.meta.json').read_text(encoding='utf-8'))
            assert metadata['known_sha256'] == hashlib.sha256(src.read_bytes()).hexdigest()
            assert metadata['target_sha256'] == hashlib.sha256(tgt.read_bytes()).hexdigest()
            assert metadata['complete'] is True
            dest.write_text('broken', encoding='utf-8')
            try:
                vt_cache.prepare_vt(ghidra, src, tgt, root/'cache', root)
            except RuntimeError as e:
                assert 'Контрольная сумма' in str(e)
            else:
                raise AssertionError('VT cache accepted corruption')

        bsim = root/'bsim_results.json'
        bsim.write_text(json.dumps({'status':'ok', 'target_md5': md5_file(tgt),
            'functions':[{'rva':'0x200', 'matches':[
                {'reference_md5':md5_file(src), 'reference_address':'0x140000100',
                 'similarity':0.96,'confidence':4.2},
                {'reference_md5':'f'*32, 'reference_address':'0x140000100',
                 'similarity':1,'confidence':99}]}]}), encoding='utf-8')
        maps, metrics = load_bsim_json(bsim, md5_file(src), md5_file(tgt), 0x140000000)
        assert metrics['accepted_hits'] == metrics['rejected_hits'] == 1
        evidence = {'items':[{'section':'sec','reference_rva':'0x100',
            'signature_check':'SIGNATURE_MATCH','location_status':'FUNCTION_START',
            'source_owners':[{'rva':'0x100'}],
            'candidates':[{'target_function_rva':'0x200'}]}]}
        annotate_bsim(evidence, maps, metrics)
        assert evidence['items'][0]['bsim_status'] == 'AGREES_WITH_TOP_REVIEW'
        assert evidence['items'][0]['candidates'][0]['bsim_similarity'] == 0.96
        try:
            load_bsim_json(bsim, md5_file(src), '0'*32, 0x140000000)
        except ValueError as e:
            assert 'target_md5' in str(e)
        else:
            raise AssertionError('Mismatched target BSim JSON accepted')
    print('PASS v0.9.1: VT paired cache, checksum, source metadata, BSim source filtering, candidate annotation')


if __name__ == '__main__':
    run()
