"""Optional, persistent pair-specific VT export (experimental headless integration).

A separate VT project is built once. Existing per-binary Ghidra projects remain unchanged.
Never edits the original binaries/TOML and never accepts/applies VT markup.
"""
import hashlib
import json
import os
from pathlib import Path
from app.reports.report_layout import report_root
import shutil
from app.core.analysis_control import quarantine_on_cancel

from app.core.cache_engine import (ExclusiveLock, atomic_json, execute, find_headless,
                          ghidra_build_fingerprint, resource_dir, sha256)
from app.ghidra.vt_bridge import load_vt_csv, md5_file

VT_CACHE_SCHEMA = 1
PAIR_PROJECT_NAME = 'VTPairAnalysis'


def cache_paths(cache_root, known_sha, target_sha, script_sha, ghidra_hash):
    """Order-sensitive pair directory. Full SHA256 lives in sidecar metadata."""
    name = '{}__{}'.format(known_sha[:16], target_sha[:16])
    root = Path(cache_root) / 'vt_pairs' / name
    version_id = hashlib.sha256(('vt-pair-v1:' + known_sha + ':' + target_sha + ':' +
                                 script_sha + ':' + str(ghidra_hash)).encode('utf-8')).hexdigest()[:16]
    stem = 'vt_{}__{}__{}'.format(known_sha[:12], target_sha[:12], version_id)
    return root, root / (stem + '.csv'), root / (stem + '.meta.json')


def _import_pair_file(ghidra_home, src, root, cache_name, out, log_name, progress):
    """Import a renamed byte-for-byte temporary copy; hashes of originals are unchanged."""
    marker = root / (cache_name + '.import_ok.json')
    gpr = root / (PAIR_PROJECT_NAME + '.gpr')
    rep = root / (PAIR_PROJECT_NAME + '.rep')
    src_hash = sha256(src)
    if marker.is_file():
        info = json.loads(marker.read_text(encoding='utf-8'))
        if (info.get('sha256') != src_hash or info.get('project_name') != PAIR_PROJECT_NAME
                or not gpr.is_file() or not rep.is_dir()):
            raise RuntimeError('Несовместимый кэш VT-импорта: ' + str(marker))
        progress('VT: готовый импорт {}'.format(cache_name))
        return
    if (gpr.exists() != rep.exists()):
        raise RuntimeError('Неполный VT-проект: ' + str(root))
    inp_dir = root / 'temporary_inputs'
    inp_dir.mkdir(parents=True, exist_ok=True)
    temp_input = inp_dir / cache_name
    if not temp_input.exists():
        shutil.copyfile(src, temp_input)
    if sha256(temp_input) != src_hash:
        raise RuntimeError('Хеш временной копии DLL не совпадает с исходником: ' + str(temp_input))
    cmd = [str(find_headless(ghidra_home)), str(root), PAIR_PROJECT_NAME,
           '-import', str(temp_input), '-max-cpu', '4']
    progress('VT: первый импорт {} (отдельный парный Ghidra-проект)'.format(cache_name))
    with quarantine_on_cancel((gpr,rep,*root.glob('*.import_ok.json'),root/(PAIR_PROJECT_NAME+'.lock'),root/(PAIR_PROJECT_NAME+'.lock~')),marker):
        execute(cmd, out / log_name, progress, required_marker='REPORT: Import succeeded')
    if not gpr.is_file() or not rep.is_dir():
        raise RuntimeError('Ghidra не создала VT-проект: ' + str(root))
    atomic_json(marker, {'sha256': src_hash, 'project_name': PAIR_PROJECT_NAME,
                         'program_name': cache_name, 'complete': True})
    temp_input.unlink(missing_ok=True)


def prepare_vt(ghidra_home, known_dll, target_dll, cache_dir, out_dir, progress=print):
    known, target = Path(known_dll).resolve(), Path(target_dll).resolve()
    known_sha, target_sha = sha256(known), sha256(target)
    script = resource_dir() / 'ExportVersionTrackingReview.java'
    if not script.is_file():
        raise FileNotFoundError('Нет скрипта ExportVersionTrackingReview.java')
    ghidra_hash = ghidra_build_fingerprint(ghidra_home)
    script_sha = sha256(script)
    root, destination, meta = cache_paths(cache_dir, known_sha, target_sha, script_sha, ghidra_hash)
    root.mkdir(parents=True, exist_ok=True)
    expected = dict(cache_schema=VT_CACHE_SCHEMA, known_sha256=known_sha,
                    target_sha256=target_sha, script_sha256=script_sha,
                    ghidra_build_fingerprint=ghidra_hash,
                    source_md5=md5_file(known), target_md5=md5_file(target))
    with ExclusiveLock(root / 'vt.lock'):
        if destination.exists() or meta.exists():
            if not (destination.is_file() and meta.is_file()):
                raise RuntimeError('Неполный кэш VT, файлы сохранены для диагностики: ' + str(root))
            data = json.loads(meta.read_text(encoding='utf-8'))
            if any(data.get(k) != v for k, v in expected.items()) or not data.get('complete'):
                raise RuntimeError('Кэш VT относится к другой паре/версии Ghidra: ' + str(meta))
            if data.get('vt_csv_sha256') != sha256(destination):
                raise RuntimeError('Контрольная сумма VT CSV не совпала: ' + str(destination))
            _, metrics = load_vt_csv(destination, expected['source_md5'], expected['target_md5'])
            progress('VT: использую кэш {}'.format(destination.name))
            return destination, {**metrics, 'cache_hit': True, 'cache_file': str(destination)}
        if Path(str(destination) + '.partial').exists():
            raise RuntimeError('Незавершённый VT CSV: {}. Сохрани и проверь его.'.format(destination))
        # Completed CSVs use the historical keys. New imports must never open
        # an unversioned pair project left by a different Ghidra build.
        build_key = hashlib.sha256(str(ghidra_hash or find_headless(ghidra_home)).encode('utf-8')).hexdigest()[:24]
        workspace = root/('project_'+build_key)
        workspace.mkdir(exist_ok=True)
        kname = 'known_{}.dll'.format(known_sha[:16])
        tname = 'target_{}.dll'.format(target_sha[:16])
        _import_pair_file(ghidra_home, known, workspace, kname, report_root(out_dir),
                          'ghidra_vt_import_known.log', progress)
        _import_pair_file(ghidra_home, target, workspace, tname, report_root(out_dir),
                          'ghidra_vt_import_target.log', progress)
        # The Java script itself atomically writes destination on success.
        progress('VT: запускаю три коррелятора в Headless...')
        cmd = [str(find_headless(ghidra_home)), str(workspace), PAIR_PROJECT_NAME,
               '-process', kname, '-scriptPath', str(resource_dir()), '-postScript',
               script.name, str(destination), kname, tname, expected['source_md5'],
               expected['target_md5'], '-noanalysis', '-readOnly', '-max-cpu', '4']
        with quarantine_on_cancel((destination,Path(str(destination)+'.partial')),meta):
            execute(cmd, report_root(out_dir) / 'ghidra_vt_export.log', progress,
                    required_marker='VT_EXPORT_OK:')
        if not destination.is_file():
            raise RuntimeError('VT экспорт завершился без CSV: ' + str(destination))
        _, metrics = load_vt_csv(destination, expected['source_md5'], expected['target_md5'])
        atomic_json(meta, {**expected, 'complete': True,
                           'vt_csv_sha256': sha256(destination),
                           'vt_rows': metrics['vt_rows'], 'project_dir': str(workspace),
                           'file_name': destination.name, 'method_counts': metrics['correlator_counts'],
                           'known_original_path': str(known), 'target_original_path': str(target),
                           'known_original_name': known.name, 'target_original_name': target.name,
                           'known_size_bytes': known.stat().st_size,
                           'target_size_bytes': target.stat().st_size})
        progress('VT: CSV сохранён в кэше: {}'.format(destination))
        return destination, {**metrics, 'cache_hit': False, 'cache_file': str(destination)}
