"""Persistent, SHA-256-addressed Ghidra project and inventory cache.

No modification of binaries or hook configuration; intended for offline change auditing.
Compatible with v0.3-v0.5 flat analysis_cache/<sha>/ghidra_<id> layout.
"""
import hashlib
import re
import json
import os
from pathlib import Path
from app.reports.report_layout import report_root
import subprocess
import sys
from app.core.analysis_control import detail, quarantine_on_cancel

CACHE_VERSION = 2
INVENTORY_SCHEMA = 2
# Exact v0.16.4 exporter; v0.16.5 changes only progress printing.
LEGACY_INVENTORY_SHA = "9e192731658370bc8b9f7fbcec22cf5db17ad6a41a133302caf1faba1ea968d9"
PROJECT_NAME = 'DLLAnalysis'
PROJECT_LOCKS = ('analysis.lock', 'inventory.lock', PROJECT_NAME+'.lock', PROJECT_NAME+'.lock~')


from app.paths import application_root, ghidra_scripts_dir

def app_dir():
    return application_root()


def resource_dir():
    return ghidra_scripts_dir()


def sha256(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as fp:
        for block in iter(lambda: fp.read(2 * 1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def find_headless(ghidra_home):
    root = Path(ghidra_home).expanduser().resolve()
    candidates = [root/'support'/'analyzeHeadless.bat', root/'support'/'analyzeHeadless']
    if os.name != 'nt':
        candidates = [root/'support'/'analyzeHeadless', root/'support'/'analyzeHeadless.bat']
    for p in candidates:
        if p.is_file():
            return p
    raise FileNotFoundError('Не найден Ghidra/support/analyzeHeadless(.bat) в ' + str(root))


def legacy_ghidra_cache_id(ghidra_home):
    return hashlib.sha256(str(find_headless(ghidra_home)).encode('utf-8')).hexdigest()[:12]


def ghidra_build_fingerprint(ghidra_home):
    properties = Path(ghidra_home).expanduser().resolve()/'Ghidra'/'application.properties'
    return sha256(properties) if properties.is_file() else None


def ghidra_cache_id(ghidra_home):
    # Keep the existing directory shape and metadata fingerprint, not installation paths.
    build = ghidra_build_fingerprint(ghidra_home)
    return build[:12] if build else legacy_ghidra_cache_id(ghidra_home)


def project_metadata(root, binary_sha, build):
    """Validate identity of a completed project; no destructive recovery."""
    from app.core.cache_manager import linked
    root = Path(root)
    for p in (root, root/'analysis_ok.json', root/(PROJECT_NAME+'.gpr'), root/(PROJECT_NAME+'.rep')):
        if linked(p.lstat()):
            raise ValueError('Ссылка в кэше Ghidra: '+str(p))
    if not (root/(PROJECT_NAME+'.gpr')).is_file() or not (root/(PROJECT_NAME+'.rep')).is_dir():
        raise ValueError('Неполный кэш Ghidra: '+str(root))
    data = json.loads((root/'analysis_ok.json').read_text(encoding='utf-8'))
    if not isinstance(data, dict) or data.get('dll_sha256') != binary_sha:
        raise ValueError('Кэш проекта не соответствует SHA-256 DLL: '+str(root))
    if data.get('ghidra_build_fingerprint') != build:
        raise ValueError('Несовместимый fingerprint Ghidra: '+str(root))
    schema = data.get('cache_schema', CACHE_VERSION)
    # Schema 1 used the same Ghidra project layout. Only reuse it with
    # an explicitly confirmed build fingerprint, never by folder name alone.
    if type(schema) is not int or (schema != CACHE_VERSION and not (schema == 1 and build)):
        raise ValueError('Несовместимая схема кэша ({}): {}'.format(schema, root))
    return data


def project_dir(ghidra_home, binary_sha, cache_root):
    """Find one compatible project in place; old directories are never renamed.

    A verified canonical project wins. An unfinished canonical directory
    cannot hide a compatible completed legacy project. Preserve all directories.
    """
    parent = Path(cache_root).expanduser().resolve()/binary_sha
    build = ghidra_build_fingerprint(ghidra_home)
    preferred = parent/('ghidra_' + ghidra_cache_id(ghidra_home))
    if preferred.is_symlink() or not build:
        return preferred
    if preferred.exists():
        from app.core.cache_manager import linked
        if not preferred.is_dir() or linked(preferred.lstat()) or any((preferred/n).exists() for n in PROJECT_LOCKS):
            return preferred
        try:
            project_metadata(preferred, binary_sha, build)
        except (OSError, ValueError, TypeError):
            pass
        else:
            return preferred
    matches = []
    for candidate in sorted(parent.glob('ghidra_*')):
        if candidate == preferred or not re.fullmatch(r'ghidra_[0-9a-f]{12}',candidate.name):
            continue
        try:
            project_metadata(candidate, binary_sha, build)
        except (OSError, ValueError, TypeError):
            continue
        matches.append(candidate)
    if len(matches) > 1:
        # Do not silently select arbitrary historical evidence from duplicates.
        exact = parent/('ghidra_' + legacy_ghidra_cache_id(ghidra_home))
        if exact in matches:
            return exact
        raise RuntimeError('Несколько совместимых проектов Ghidra; оставь в копии кэша один: '+str(parent))
    return matches[0] if matches else preferred


def selected_project(ghidra_home, binary_sha, cache_root):
    root = project_dir(ghidra_home, binary_sha, cache_root)
    build = ghidra_build_fingerprint(ghidra_home)
    metadata = project_metadata(root, binary_sha, build)
    for name in PROJECT_LOCKS:
        if (root/name).exists():
            raise RuntimeError('Кэш Ghidra занят: '+str(root/name))
    return root, metadata, build


def atomic_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + '.partial')
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding='utf-8')
    os.replace(temp, path)


def execute(cmd, log_path, progress, required_marker=None, timeout=None):
    from app.core.process_control import stream_process
    log_path = Path(log_path)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    tail=[]; marker_seen=False; error_seen=False; vt_completed=0
    with log_path.open('w',encoding='utf-8',errors='replace') as logfile:
        def on_line(line):
            nonlocal marker_seen,error_seen,vt_completed
            logfile.write(line); logfile.flush()
            line=line.strip()
            if required_marker and required_marker in line:marker_seen=True
            if any(mark in line for mark in ('REPORT SCRIPT ERROR:','INVENTORY_ERROR:','BSIM_ANALYZER_ERROR:')):error_seen=True
            match=re.search(r'INVENTORY_PROGRESS:\s*(\d+)(?:/(\d+))?',line)
            if match:
                n=int(match[1]);total=int(match[2] or 0)
                detail((f'Функций: {n}/{total}',n/total) if total and n<=total else f'Функций обработано: {n}',force=bool(total and n==total))
            elif 'VT_EXPORT:' in line:
                vt_completed+=1
                detail((f'VT: корреляторы {min(vt_completed,3)}/3', min(vt_completed,3)/3),True)
            elif 'BSIM_SELECTED:' in line:
                detail(line[line.index('BSIM_SELECTED:'):],True)
            elif 'REPORT: Analysis succeeded' in line:
                detail('Ghidra: автоанализ завершён, сохранение проекта',True)
            elif 'REPORT: Import succeeded' in line:
                detail('Ghidra: импорт завершён',True)
            elif any(x in line for x in ('Analyzing','ANALYZING','Analysis running','Analyzer:','Analyzing changes','Analysis complete')):
                detail(line[:220])
            if line.startswith('INVENTORY_') and not match:progress(line)
            tail.append(line)
            if len(tail)>16:tail.pop(0)
        try:code=stream_process(cmd,app_dir(),on_line,timeout)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError('Ghidra: превышено время выполнения; лог: '+str(log_path)) from exc
    if code!=0 or error_seen or (required_marker is not None and not marker_seen):
        raise RuntimeError('Ghidra завершилась некорректно (exit {}, маркер={}, ошибка={}).\nЛог: {}\n{}'.format(code,marker_seen,error_seen,log_path,'\n'.join(tail[-8:])))


class ExclusiveLock:
    def __init__(self, path):
        self.path = Path(path)

    def __enter__(self):
        try:
            fd = os.open(str(self.path), os.O_EXCL | os.O_CREAT | os.O_WRONLY, 0o600)
        except FileExistsError:
            raise RuntimeError('Кэш занят или оставлен после сбоя: {}. Убедись, что другая копия не работает; '
                               'затем можно удалить только этот файл блокировки.'.format(self.path))
        with os.fdopen(fd, 'w') as f:
            f.write('pid={}\n'.format(os.getpid()))
        return self

    def __exit__(self, typ, value, tb):
        self.path.unlink(missing_ok=True)


def prepare_project(ghidra_home, binary, cache_root, output_dir, role, progress=print):
    headless = find_headless(ghidra_home)
    binary = Path(binary).expanduser().resolve()
    if not binary.is_file() or binary.suffix.lower() not in ('.dll', '.exe'):
        raise ValueError('Укажи существующую DLL/EXE: ' + str(binary))
    digest = sha256(binary)
    root = project_dir(ghidra_home, digest, cache_root)
    from app.core.cache_manager import linked
    if root.is_symlink() or (root.exists() and linked(root.lstat())):
        raise RuntimeError('Ссылка вместо проекта кэша: '+str(root))
    root.mkdir(parents=True, exist_ok=True)
    gpr = root / (PROJECT_NAME + '.gpr')
    rep = root / (PROJECT_NAME + '.rep')
    marker = root / 'analysis_ok.json'
    metadata = None
    if marker.is_file():
        try:
            metadata = json.loads(marker.read_text(encoding='utf-8'))
        except Exception as exc:
            raise RuntimeError('Повреждён маркер кэша: {}: {}'.format(marker, exc))
    cached = gpr.is_file() and rep.is_dir() and metadata is not None
    current_build = ghidra_build_fingerprint(ghidra_home)
    if cached:
        try:
            metadata = project_metadata(root, digest, current_build)
        except (ValueError, OSError, TypeError) as exc:
            raise RuntimeError('Повреждённый или несовместимый кэш Ghidra: '+str(exc)) from exc
    for name in PROJECT_LOCKS:
        if (root/name).exists():
            raise RuntimeError('Кэш Ghidra занят: '+str(root/name))
    if not cached and (gpr.exists() or rep.exists() or marker.exists()):
        raise RuntimeError('Неполный кэш Ghidra: {}. Сначала сохрани резервную копию папки, '
                           'затем переименуй её; программа ничего не удаляет.'.format(root))
    if cached:
        program_name = metadata.get('dll_name') or binary.name
        progress('{}: кэш найден, пропускаю анализ ({})'.format(role, digest[:12]))
        if current_build and root.name != 'ghidra_'+ghidra_cache_id(ghidra_home):
            progress('{}: совместимый старый кэш Ghidra (fingerprint совпадает), использую без переноса'.format(role))
    else:
        program_name = binary.name
        if current_build:
            for candidate in sorted(root.parent.glob('ghidra_*')):
                if candidate == root or not re.fullmatch(r'ghidra_[0-9a-f]{12}', candidate.name):
                    continue
                try:
                    project_metadata(candidate, digest, current_build)
                except (OSError, ValueError, TypeError) as exc:
                    progress('{}: старый кэш {} не используется: {}'.format(role, candidate.name, exc))
        progress('{}: новый анализ DLL, SHA-256={}...'.format(role, digest[:16]))
        with ExclusiveLock(root/'analysis.lock'), quarantine_on_cancel((gpr,rep,root/(PROJECT_NAME+'.lock'),root/(PROJECT_NAME+'.lock~')),marker):
            cmd = [str(headless), str(root), PROJECT_NAME,
                   '-import', str(binary), '-max-cpu', '4']
            log = report_root(output_dir)/('ghidra_import_' + role + '.log')
            execute(cmd, log, progress, required_marker='REPORT: Import succeeded')
            if not (gpr.is_file() and rep.is_dir()):
                raise RuntimeError('Ghidra не сохранила проект: ' + str(root))
            atomic_json(marker, {
                'dll_sha256': digest, 'dll_name': program_name,
                'original_path': str(binary), 'bytes': binary.stat().st_size,
                'ghidra': str(headless), 'ghidra_build_fingerprint': current_build,
                'cache_schema': CACHE_VERSION,
                'note': 'This project is a cached analysis, not a BSim database.'
            })
        progress('{}: готовый проект сохранён'.format(role))
    warnings = []
    if cached and not current_build:
        warnings.append('Старый проект не содержит fingerprint версии Ghidra: совместимость не доказана.')
    return {'sha256': digest, 'binary': str(binary), 'program_name': program_name,
            'project_dir': str(root), 'cached_project': cached,
            'ghidra_build_fingerprint': current_build, 'cache_warnings': warnings}



def load_inventory(path):
    rows = []
    with Path(path).open('r', encoding='utf-8') as inp:
        for lineno, line in enumerate(inp, 1):
            if not line.strip():
                continue
            item = json.loads(line)
            if not isinstance(item, dict) or 'rva' not in item or 'byte_sha256' not in item:
                raise ValueError('Некорректная запись inventory: {}:{}'.format(path, lineno))
            rows.append(item)
    if not rows:
        raise ValueError('Инвентарь функций пуст: ' + str(path))
    return rows


def prepare_inventory(ghidra_home, project, output_dir, role, progress=print):
    """Versioned schema-2 inventory, independently cached from the Ghidra project.

    A sidecar manifest records provenance, complete state and SHA256 of output.
    Any broken cache is retained for manual inspection, never silently deleted.
    """
    script = resource_dir()/'ExportFunctionInventory.java'
    if not script.is_file():
        raise FileNotFoundError('В комплекте отсутствует ExportFunctionInventory.java')
    root = Path(project['project_dir'])
    folder = root/'function_inventories'
    folder.mkdir(exist_ok=True)
    exporter_sha = sha256(script)
    build_hash = ghidra_build_fingerprint(ghidra_home)
    version = exporter_sha[:16]
    destination = folder/('inventory_' + version + '.jsonl')
    manifest = folder/('inventory_' + version + '.meta.json')

    # Reuse the exact old exporter only when no new-version artifacts exist.
    # Its JSONL schema and computation are unchanged; normal full validation follows.
    if not destination.exists() and not manifest.exists():
        old_destination=folder/('inventory_'+LEGACY_INVENTORY_SHA[:16]+'.jsonl')
        old_manifest=folder/('inventory_'+LEGACY_INVENTORY_SHA[:16]+'.meta.json')
        if old_destination.is_file() and old_manifest.is_file():
            destination,manifest=old_destination,old_manifest
            exporter_sha=LEGACY_INVENTORY_SHA

    def validate_file(path):
        rows = load_inventory(path)
        if any(r.get('inventory_schema') != INVENTORY_SCHEMA for r in rows):
            raise ValueError('Ожидался inventory_schema={}'.format(INVENTORY_SCHEMA))
        if any(r.get('body_ranges') is None for r in rows):
            raise ValueError('Нет диапазонов body_ranges')
        return rows

    if destination.exists() or manifest.exists():
        if not (destination.is_file() and manifest.is_file()):
            raise RuntimeError('Неполная пара inventory + meta в кэше: {}. Сохрани копию для проверки.'.format(folder))
        try:
            metadata = json.loads(manifest.read_text(encoding='utf-8'))
            rows = validate_file(destination)
            expected = {'complete': True, 'inventory_schema': INVENTORY_SCHEMA,
                        'source_binary_sha256': project['sha256'],
                        'exporter_sha256': exporter_sha,
                        'ghidra_build_fingerprint': build_hash,
                        'inventory_sha256': sha256(destination),
                        'function_count': len(rows)}
            if any(metadata.get(k) != v for k, v in expected.items()):
                raise ValueError('Контрольные данные inventory/meta не совпадают')
            progress('{}: готовый inventory v2 из кэша ({} функций)'.format(role, len(rows)))
            return destination, rows
        except Exception as exc:
            raise RuntimeError('Кэш inventory v2 повреждён или несовместим: {}: {}. '
                               'Проверь файлы, программа не удаляет их автоматически.'.format(folder, exc)) from exc

    progress('{}: экспортирую inventory v2 из сохранённого Ghidra-проекта'.format(role))
    with ExclusiveLock(root/'inventory.lock'):
        temp = folder/('inventory_' + version + '.partial.jsonl')
        if temp.exists():
            raise RuntimeError('Незавершённый inventory v2: {}. Сохрани копию и проверь перед повтором.'.format(temp))
        cmd = [str(find_headless(ghidra_home)), str(root), PROJECT_NAME,
               '-process', project['program_name'], '-scriptPath', str(resource_dir()),
               '-postScript', script.name, str(temp), '-noanalysis', '-readOnly', '-max-cpu', '4']
        with quarantine_on_cancel((temp,destination),manifest):
            execute(cmd, report_root(output_dir)/('ghidra_inventory_' + role + '.log'), progress,
                    required_marker='INVENTORY_OK:')
        rows = validate_file(temp)
        # Replace the inventory first, then publish the manifest as the commit marker.
        os.replace(temp, destination)
        atomic_json(manifest, {
            'complete': True, 'inventory_schema': INVENTORY_SCHEMA,
            'source_binary_sha256': project['sha256'],
            'exporter_sha256': exporter_sha,
            'ghidra_build_fingerprint': build_hash,
            'function_count': len(rows), 'inventory_sha256': sha256(destination),
            'program_name': project['program_name'], 'ghidra_project': str(root),
        })
    progress('{}: экспортировано {} функций (schema v2)'.format(role, len(rows)))
    return destination, rows
