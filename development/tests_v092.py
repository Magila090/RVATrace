"""v0.9.2 offline contract tests for automatic H2 BSim DB and pair query caches."""
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from app.ghidra import auto_bsim
from app.ghidra.bsim_bridge import load_selected_bsim_json, annotate_bsim
from app.ghidra.vt_bridge import md5_file


def run():
    with TemporaryDirectory() as td:
        root = Path(td)
        known, target = root/'a.dll', root/'b.dll'
        known.write_bytes(b'known test'); target.write_bytes(b'target test')
        known_project = {'project_dir': str(root/'known_project'), 'program_name': 'a.dll'}
        target_project = {'project_dir': str(root/'target_project'), 'program_name': 'b.dll'}
        root.joinpath('out').mkdir()
        references = [{'old_rva': 0x100}, {'old_rva': 0x100}, {'old_rva': 0x200}]
        calls = []

        def fake_execute(cmd, log_path, progress, required_marker=None):
            cmd = [str(v) for v in cmd]
            calls.append(cmd)
            Path(log_path).write_text('FAKE ' + ' '.join(cmd[:2]), encoding='utf-8')
            if cmd[1] == 'createdatabase':
                assert cmd[2].startswith('file:')
                assert cmd[3] == 'medium_nosize'
                Path(cmd[2][5:] + '.mv.db').write_bytes(b'Valid H2 simulation')
            elif cmd[1] == 'generatesigs':
                assert 'ghidra:' in cmd[2]
                assert '--bsim' in cmd
                Path(cmd[3], 'sigs_fake.xml').write_text('<sigs/>', encoding='utf-8')
            elif cmd[1] == 'commitsigs':
                assert cmd[2].startswith('file:')
                assert Path(cmd[3], 'sigs_fake.xml').is_file()
            else:
                assert required_marker == 'BSIM_SELECTED_OK:'
                i = cmd.index('-postScript')
                assert cmd[i+1] == 'QueryBSimSelected.py'
                output, db, selected = Path(cmd[i+2]), Path(cmd[i+3]), Path(cmd[i+4])
                assert db.is_file()
                # Simulate H2 touching its opened database on a read query.
                # It must be a disposable snapshot, not the canonical DB.
                assert db.parent.name.startswith('h2_snapshot_')
                db.write_bytes(db.read_bytes() + b' h2 touched during query')
                rvas = json.loads(selected.read_text(encoding='utf-8'))
                assert rvas == sorted(set(rvas))
                result = {
                    'status': 'ok', 'schema': 'bsim_selected_v1',
                    'source_md5': md5_file(known), 'target_md5': md5_file(target),
                    'functions': [{'source_rva': rva, 'matches': ([{
                        'target_rva': '0x300', 'target_md5': md5_file(target),
                        'similarity': 0.9, 'confidence': 12.0
                    }] if rva == '0x100' else [])} for rva in rvas],
                    'not_function_start': []
                }
                output.write_text(json.dumps(result), encoding='utf-8')

        with patch.object(auto_bsim, 'find_headless', return_value=root/'headless'), \
             patch.object(auto_bsim, 'find_bsim', return_value=root/'bsim'), \
             patch.object(auto_bsim, 'ghidra_build_fingerprint', return_value='ghidra-v123'), \
             patch.object(auto_bsim, 'resource_dir', return_value=Path(__file__).parent.parent/'ghidra_scripts'), \
             patch('app.core.pe_validation.PEImage', return_value=SimpleNamespace(image_base=0x140000000)), \
             patch.object(auto_bsim, 'execute', side_effect=fake_execute):
            path, mappings, info = auto_bsim.prepare_auto_bsim(
                root, known, target, references, known_project, target_project,
                root/'cache', root/'out')
            assert (info['database_cache_hit'], info['query_cache_hit']) == (False, False)
            assert len(calls) == 4
            assert info['selected_unique_rvas'] == 2
            assert mappings[0x100][0x300]['similarity'] == 0.9
            assert info['accepted_hits'] == 1
            assert info['queried_source_functions'] == 2
            assert path.name.startswith('bsim_')
            second, _, info2 = auto_bsim.prepare_auto_bsim(
                root, known, target, references, known_project, target_project,
                root/'cache', root/'out')
            assert second == path
            assert info2['database_cache_hit'] and info2['query_cache_hit']
            assert len(calls) == 4
            # A changed reference selection reuses the DB; only the query reruns.
            changed = references + [{'old_rva': 0x300}]
            third, _, info3 = auto_bsim.prepare_auto_bsim(
                root, known, target, changed, known_project, target_project,
                root/'cache', root/'out')
            assert info3['database_cache_hit'] and not info3['query_cache_hit']
            assert len(calls) == 5
            assert third != second
            # Changed query parameter also reuses DB.
            _, _, info4 = auto_bsim.prepare_auto_bsim(
                root, known, target, changed, known_project, target_project,
                root/'cache', root/'out', similarity=0.8)
            assert info4['database_cache_hit'] and not info4['query_cache_hit']
            assert len(calls) == 6
            # Full query corruption is rejected, not silently reused.
            third.write_text('broken', encoding='utf-8')
            try:
                auto_bsim.prepare_auto_bsim(root, known, target, changed,
                     known_project, target_project, root/'cache', root/'out')
                raise AssertionError('corrupt query was accepted')
            except RuntimeError as e:
                assert 'Контрольная сумма' in str(e)
            # Restore only within this isolated test directory for independent DB corruption check.
            third.unlink()
            third.with_name(third.stem + '.meta.json').unlink()
            database = Path(info['database_file'])
            assert database.read_bytes() == b'Valid H2 simulation'
            database.write_bytes(b'changed H2 bytes')
            # A previously verified query can still be read, without using the
            # changed DB; new queries must not trust the altered DB.
            old_result, _, recovered = auto_bsim.prepare_auto_bsim(
                root, known, target, references, known_project,
                target_project, root/'cache', root/'out')
            assert old_result == path
            assert recovered['query_cache_hit'] and not recovered['database_cache_hit']
            assert 'database_integrity_warning' in recovered
            assert len(calls) == 6
            # v0.9.3: a NEW query rebuilds a separate clean H2 DB.
            assert database.read_bytes() == b'changed H2 bytes'
            fresh, _, recovered_info = auto_bsim.prepare_auto_bsim(
                root, known, target, references + [{'old_rva': 0x400}],
                known_project, target_project, root/'cache', root/'out')
            assert recovered_info['database_rebuilt_for_recovery']
            assert not recovered_info['database_cache_hit']
            assert recovered_info['database_file'] != str(database)
            assert Path(recovered_info['database_file']).exists()
            assert database.read_bytes() == b'changed H2 bytes'  # Original not modified.
            call_count = len(calls)
            again, _, hit_info = auto_bsim.prepare_auto_bsim(
                root, known, target, references + [{'old_rva': 0x400}],
                known_project, target_project, root/'cache', root/'out')
            assert again == fresh and hit_info['query_cache_hit']
            assert hit_info['database_cache_hit'] or hit_info.get('database_integrity_warning')
            assert len(calls) == call_count

        data = json.loads(path.read_text(encoding='utf-8'))
        data['target_md5'] = '0'*32
        fake = root/'wrong.json'; fake.write_text(json.dumps(data), encoding='utf-8')
        try:
            load_selected_bsim_json(fake, md5_file(known), md5_file(target))
            raise AssertionError('wrong target accepted')
        except ValueError as e:
            assert 'target MD5' in str(e)
        data['target_md5'] = md5_file(target)
        data['functions'][0]['matches'].append({'target_rva':'0x400', 'target_md5':'0'*32,
                                                 'similarity': 1, 'confidence': 999})
        fake.write_text(json.dumps(data), encoding='utf-8')
        results, metrics = load_selected_bsim_json(fake, md5_file(known), md5_file(target))
        assert metrics['rejected_hits'] == 1
        evidence = {'items':[{'reference_rva':'0x100','location_status':'FUNCTION_START',
                              'signature_check':'SIGNATURE_MATCH',
                              'source_owners':[{'rva':'0x100'}],
                              'candidates':[{'target_function_rva':'0x300'}]}]}
        annotate_bsim(evidence, results, metrics)
        assert evidence['items'][0]['bsim_status'] == 'AGREES_WITH_TOP_REVIEW'
    print('PASS v0.9.2: auto BSim create/query, repeat cache, scoped RVA, validation, corruption')

if __name__ == '__main__':
    run()
