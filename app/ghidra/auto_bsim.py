"""Automatic BSim H2 cache, generated once per target binary, queried per source pair.

This is a read-only similarity diagnostic: no addresses are applied and no TOML is modified.
On partial failures, keep artifacts for inspection and never auto-delete caches.
"""
from app.core.analysis_control import quarantine_on_cancel, detail
import hashlib
import json
import os
import shutil
import tempfile
from pathlib import Path
from app.reports.report_layout import report_root

from app.core.cache_engine import (ExclusiveLock, atomic_json, execute, find_headless,
                          ghidra_build_fingerprint, resource_dir, sha256)
from app.ghidra.vt_bridge import md5_file
from app.ghidra.bsim_bridge import load_selected_bsim_json

SCHEMA = 1
DB_TEMPLATE = 'medium_nosize'
DB_PROJECT = 'DLLAnalysis'


def find_bsim(ghidra_home):
    support = Path(ghidra_home).expanduser().resolve()/'support'
    opts = [support/'bsim.bat', support/'bsim']
    if os.name != 'nt':
        opts.reverse()
    for p in opts:
        if p.is_file():
            return p
    raise FileNotFoundError('Не найден Ghidra/support/bsim(.bat): ' + str(support))


def _ghidra_url(path, scheme):
    """Canonical Ghidra/H2 local URL, including the Windows drive separator."""
    p = Path(path).resolve().as_posix()
    return scheme + (('/' if not p.startswith('/') else '') + p)


def _key(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=True).encode('utf-8')).hexdigest()[:20]


def _verify_file_and_meta(file, meta, expected, payload_key):
    if not file.exists() and not meta.exists():
        return False
    if not file.is_file() or not meta.is_file():
        raise RuntimeError('Неполный BSim-кэш. Сначала проверь файлы: ' + str(file.parent))
    info = json.loads(meta.read_text(encoding='utf-8'))
    if not info.get('complete') or any(info.get(k) != v for k, v in expected.items()):
        raise RuntimeError('BSim-кэш несовместим с файлами или версией алгоритма: ' + str(meta))
    if info.get(payload_key) != sha256(file):
        raise RuntimeError('Контрольная сумма BSim-кэша не совпала: ' + str(file))
    return True


def _bsim_run(cmd, log_path, progress):
    """Use the same strict non-zero exit handling as the inventory runner."""
    execute(cmd, log_path, progress)


def prepare_auto_bsim(ghidra_home, known, target, references,
                      known_project, target_project, cache_root, output_dir,
                      similarity=0.7, max_results=32, progress=print):
    """Return (diagnostic_json, metrics) with separate DB-cache and query-cache hits.

    DB: target SHA + Ghidra fingerprint + template + tool version.
    Query: known SHA + target DB digest + sorted source RVA set + params + script.
    This avoids re-creating H2 when only the TOML or reference DLL changes.
    """
    if not 0 <= similarity <= 1 or not 1 <= max_results <= 100:
        raise ValueError('BSim: similarity должна быть 0..1, max_results 1..100')
    home = Path(ghidra_home).expanduser().resolve()
    headless = find_headless(home)
    bsim_executable = find_bsim(home)
    script = resource_dir()/'QueryBSimSelected.py'
    if not script.is_file():
        raise FileNotFoundError('Отсутствует QueryBSimSelected.py: ' + str(script))
    known, target = Path(known).resolve(), Path(target).resolve()
    cache_root = Path(cache_root).resolve()
    output_dir = report_root(output_dir).resolve()
    known_hash, target_hash = sha256(known), sha256(target)
    known_md5, target_md5 = md5_file(known), md5_file(target)
    ghidra_build = ghidra_build_fingerprint(home)

    # Use cached target Ghidra project to populate an H2 database; no new Ghidra import.
    db_expected = {
        'schema': SCHEMA, 'target_sha256': target_hash, 'target_md5': target_md5,
        'ghidra_build': ghidra_build, 'config_template': DB_TEMPLATE,
        'target_project_name': target_project['program_name'],
        'db_tool': 'bsim-v1',
    }
    db_dir = cache_root/'bsim_databases'/target_hash/('db_' + _key(db_expected))
    db_stem = db_dir/'target_functions'
    db_file = db_dir/'target_functions.mv.db'
    db_meta = db_dir/'target_functions.meta.json'
    db_url = _ghidra_url(db_stem, 'file:')
    db_dir.mkdir(parents=True, exist_ok=True)
    selected = sorted({int(ref['old_rva']) for ref in references})
    if not selected:
        raise ValueError('BSim: TOML не содержит RVA')

    def query_locations(database_digest):
        # This key also locates query results generated before the H2 file
        # changed during a previous run. Do not bind a cached JSON to a
        # modified database unless the original creation metadata matches.
        expected = {
            'schema': SCHEMA, 'known_sha256': known_hash, 'target_sha256': target_hash,
            'known_md5': known_md5, 'target_md5': target_md5,
            'ghidra_build': ghidra_build, 'db_sha256': database_digest,
            'script_sha256': sha256(script), 'selected_rvas': selected,
            'similarity': float(similarity), 'max_results': int(max_results),
        }
        folder = cache_root/'bsim_queries'/('{}__{}'.format(known_hash[:16], target_hash[:16]))/('query_' + _key(expected))
        stem = 'bsim_{}__{}__{}'.format(known_hash[:12], target_hash[:12], _key(expected))
        return expected, folder, folder/(stem + '.json'), folder/(stem + '.meta.json')

    # Existing v0.9.2 caches remain readable. A pre-Hotfix H2 database can
    # change its bytes after a client query; we never rewrite its manifest,
    # delete the original DB, or silently accept a new checksum. The old
    # query result is independently verified first. If the selected query
    # has not been cached, rebuild a clean *separate* DB generation once.
    db_cache_hit = False
    db_rebuilt_for_recovery = False
    db_integrity_warning = None
    legacy_db_file = db_file
    legacy_db_meta = db_meta
    legacy_db_dir = db_dir
    with ExclusiveLock(legacy_db_dir/'bsim.lock'):
        try:
            db_cache_hit = _verify_file_and_meta(
                legacy_db_file, legacy_db_meta, db_expected, 'db_sha256')
        except RuntimeError as exc:
            if 'Контрольная сумма BSim-кэша не совпала:' not in str(exc):
                raise
            db_integrity_warning = str(exc)
            saved_db_digest = json.loads(
                legacy_db_meta.read_text(encoding='utf-8'))['db_sha256']
            expected, folder, previous_json, previous_meta = query_locations(saved_db_digest)
            # Reusing a verified output is preferable even when a separate
            # recovered database was previously generated. These results
            # are bound to both DLLs, selected RVA set and query algorithm.
            if previous_json.exists() or previous_meta.exists():
                with ExclusiveLock(folder/'bsim_query.lock'):
                    _verify_file_and_meta(previous_json, previous_meta,
                                          expected, 'result_sha256')
                    mappings, metrics = load_selected_bsim_json(
                        previous_json, known_md5, target_md5)
                metrics.update({
                    'database_file': str(legacy_db_file),
                    'database_cache_hit': False,
                    'database_rebuilt_for_recovery': False,
                    'query_cache_hit': True,
                    'selected_unique_rvas': len(selected),
                    'query_file': str(previous_json),
                    'database_integrity_warning': db_integrity_warning,
                })
                progress('BSim: предыдущий запрос загружен по проверенному JSON; '
                         'старая H2-база не используется.')
                return previous_json, mappings, metrics

    if db_integrity_warning:
        # The original DB and its metadata remain untouched. Recover by
        # creating a new generation in a distinct SHA-256 keyed directory.
        recovery_expected = {**db_expected, 'db_tool': 'bsim-v1-recovery1'}
        db_dir = cache_root/'bsim_databases'/target_hash/('db_' + _key(recovery_expected))
        db_dir.mkdir(parents=True, exist_ok=True)
        db_expected = recovery_expected
        db_stem = db_dir/'target_functions'
        db_file = db_dir/'target_functions.mv.db'
        db_meta = db_dir/'target_functions.meta.json'
        db_url = _ghidra_url(db_stem, 'file:')
        progress('BSim: исходная H2-база изменилась; создаю отдельную '
                 'проверенную базу для новых запросов. Старый кэш сохраняется.')

    with ExclusiveLock(db_dir/'bsim.lock'):
        if db_integrity_warning:
            db_cache_hit = _verify_file_and_meta(
                db_file, db_meta, db_expected, 'db_sha256')
        if not db_cache_hit:
            # Never overwrite incomplete or unverified H2 files. This is
            # especially important if Ghidra terminated unexpectedly.
            if db_file.exists() or db_meta.exists():
                raise RuntimeError('Незавершённая или некорректная база BSim: ' + str(db_file))
            signature_dir = db_dir/'signature_xml'
            if signature_dir.exists():
                raise RuntimeError('Остались сигнатуры незавершённой сборки BSim: ' + str(signature_dir))
            with quarantine_on_cancel((signature_dir,db_file,db_dir/'target_functions.trace.db',db_dir/'target_functions.lock.db'),db_meta):
                signature_dir.mkdir()
                progress('BSim: создаю H2-базу для исследуемой DLL ({})'.format(target_hash[:12]))
                detail(('BSim: создание H2 — пройдено 0/3 операций базы',0.0),True)
                _bsim_run([bsim_executable, 'createdatabase', db_url, DB_TEMPLATE],
                          output_dir/'ghidra_bsim_create.log', progress)
                if not db_file.is_file():
                    raise RuntimeError('Ghidra bsim не создал H2 базу: ' + str(db_file))
                project_url = _ghidra_url(Path(target_project['project_dir'])/DB_PROJECT, 'ghidra:')
                progress('BSim: генерирую сигнатуры из готового Ghidra-проекта')
                detail(('BSim: генерация сигнатур — пройдено 1/3 операций базы',1/3),True)
                _bsim_run([bsim_executable, 'generatesigs', project_url,
                           signature_dir, '--bsim', db_url],
                          output_dir/'ghidra_bsim_generate.log', progress)
                if not any(signature_dir.iterdir()):
                    raise RuntimeError('BSim не экспортировал sigs-файлы. См. ghidra_bsim_generate.log')
                progress('BSim: добавляю сигнатуры в базу H2')
                detail(('BSim: запись сигнатур — пройдено 2/3 операций базы',2/3),True)
                _bsim_run([bsim_executable, 'commitsigs', db_url, signature_dir],
                          output_dir/'ghidra_bsim_commit.log', progress)
                if db_file.stat().st_size == 0:
                    raise RuntimeError('BSim создал пустую H2-базу: ' + str(db_file))
                atomic_json(db_meta, {**db_expected, 'complete': True,
                                      'db_sha256': sha256(db_file),
                                      'db_size_bytes': db_file.stat().st_size,
                                      'recovered_from': str(legacy_db_file)
                                          if db_integrity_warning else None})
                detail(('BSim: база готова — пройдено 3/3 операций базы',1.0),True)
                progress('BSim: база сохранена — ' + str(db_file))
                db_rebuilt_for_recovery = bool(db_integrity_warning)
        else:
            progress('BSim: использую сохранённую H2-базу для {}'.format(target_hash[:12]))

    query_expected, query_dir, json_path, query_meta = query_locations(sha256(db_file))
    query_dir.mkdir(parents=True, exist_ok=True)
    query_cache_hit = False
    with ExclusiveLock(query_dir/'bsim_query.lock'):
        query_cache_hit = _verify_file_and_meta(json_path, query_meta, query_expected, 'result_sha256')
        if not query_cache_hit:
            selected_json = query_dir/'source_rvas.json'
            atomic_json(selected_json, ['0x{:X}'.format(rva) for rva in selected])
            partial = json_path.with_name(json_path.name + '.partial')
            if partial.exists():
                raise RuntimeError('Незавершённый BSim-запрос: ' + str(partial))
            # BSim database contains target DLL. Query ONLY known functions from TOML.
            from app.core.pe_validation import PEImage
            target_image_base = PEImage(target).image_base
            progress('BSim: сравниваю {} уникальных RVA из TOML с базой исследуемой DLL'.format(len(selected)))
            # Never query the canonical H2 database in-place. Some H2 client
            # connections modify bookkeeping pages even for similarity reads.
            # A disposable snapshot keeps the canonical db_sha256 stable.
            with tempfile.TemporaryDirectory(prefix='h2_snapshot_', dir=query_dir) as snapshot_dir:
                snapshot_file = Path(snapshot_dir)/'target_functions.mv.db'
                shutil.copy2(db_file, snapshot_file)
                command = [headless, known_project['project_dir'], DB_PROJECT,
                           '-process', known_project['program_name'],
                           '-scriptPath', resource_dir(),
                           '-postScript', script.name, partial, snapshot_file, selected_json,
                           '0x{:X}'.format(target_image_base), target_md5,
                           str(similarity), str(max_results),
                           '-noanalysis', '-readOnly', '-max-cpu', '4']
                with quarantine_on_cancel((partial,),query_meta):
                    detail('BSim: пакетный запрос, точный процент недоступен',True)
                    execute(command, output_dir/'ghidra_bsim_query.log', progress,
                            required_marker='BSIM_SELECTED_OK:')
            if sha256(db_file) != query_expected['db_sha256']:
                raise RuntimeError('H2-база изменилась во время запроса, результат не кэширован: ' + str(db_file))
            if not partial.is_file():
                raise RuntimeError('Ghidra не создала BSim JSON: ' + str(partial))
            # Validate before committing cache.
            load_selected_bsim_json(partial, known_md5, target_md5)
            os.replace(partial, json_path)
            atomic_json(query_meta, {**query_expected, 'complete': True,
                                     'result_sha256': sha256(json_path)})
            progress('BSim: результаты запроса сохранены в кэш — ' + str(json_path))
        else:
            progress('BSim: использую сохранённый результат запроса для этой пары DLL')

    mappings, metrics = load_selected_bsim_json(json_path, known_md5, target_md5)
    metrics['database_file'] = str(db_file)
    metrics['database_cache_hit'] = db_cache_hit
    metrics['database_rebuilt_for_recovery'] = db_rebuilt_for_recovery
    if db_integrity_warning:
        metrics['database_integrity_warning'] = db_integrity_warning
    metrics['query_cache_hit'] = query_cache_hit
    metrics['selected_unique_rvas'] = len(selected)
    metrics['query_file'] = str(json_path)
    return json_path, mappings, metrics
