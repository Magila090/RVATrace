"""Headless BSim engine for an existing Ghidra database; CLI retained."""
import argparse
import hashlib
import json
import shutil
import os
from pathlib import Path
from app.reports.report_layout import report_root
import subprocess
import sys
import threading
import traceback

from app.reports.report import build_reports
from app.core.reference_audit import build_reference_audit, parse_reference

APP_VERSION = '0.5-toml-rva-candidate-report'
QUERY_CACHE_COMPAT_VERSION = '0.3-bsim-persistent-cache'


from app.paths import application_root, ghidra_scripts_dir

def resource_dir():
    return ghidra_scripts_dir()


def find_headless(ghidra_home):
    root = Path(ghidra_home).expanduser().resolve()
    bat = root / 'support' / 'analyzeHeadless.bat'
    if os.name == 'nt' and bat.is_file():
        return bat
    exe = root / 'support' / 'analyzeHeadless'
    if exe.is_file():
        return exe
    if bat.is_file():
        return bat
    raise FileNotFoundError('Не найден Ghidra support/analyzeHeadless.bat')


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def app_base_dir():
    """Cache lives beside the executable, or beside this source file in developer mode."""
    if getattr(sys, 'frozen', False):
        return Path(sys.executable).resolve().parent
    return application_root()


def get_project_cache(ghidra_home, new_dll, cache_dir=None):
    digest = sha256(new_dll)
    from app.core.cache_engine import project_dir
    return project_dir(ghidra_home,digest,cache_dir or app_base_dir()/'analysis_cache'),digest


def query_fingerprint(ghidra_home, db_path, similarity, max_results):
    db = Path(db_path).resolve()
    stat = db.stat()
    script = resource_dir() / 'QueryBSimInventory.py'
    return {
        'version': QUERY_CACHE_COMPAT_VERSION,
        'database': str(db),
        'db_size': stat.st_size,
        'db_mtime_ns': stat.st_mtime_ns,
        'similarity': similarity,
        'max_results': max_results,
        'script_sha256': sha256(script)
    }


def execute_ghidra(cmd, log_path, progress):
    from app.core.process_control import stream_process
    last=[];script_failed=False;success_import=False
    with Path(log_path).open('w',encoding='utf-8',errors='replace') as logfile:
        def on_line(line):
            nonlocal script_failed,success_import
            logfile.write(line);logfile.flush()
            stripped=line.strip()
            if 'REPORT SCRIPT ERROR:' in stripped or 'BSIM_ANALYZER_ERROR:' in stripped:script_failed=True
            if 'REPORT: Import succeeded' in stripped:success_import=True
            if stripped.startswith('BSIM_ANALYZER'):progress(stripped)
            last.append(stripped)
            if len(last)>35:last.pop(0)
        try:code=stream_process(cmd,app_base_dir(),on_line)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError('BSim: превышено время выполнения Ghidra; лог: '+str(log_path)) from exc
    if code!=0 or script_failed:
        raise RuntimeError('Ошибка Ghidra (exit {}). Проверьте лог: {}\n{}'.format(code,log_path,'\n'.join(last[-12:])))
    return success_import


def run_analysis(ghidra_home, db_path, new_dll, output_dir,
                 similarity=0.7, max_results=8, progress=print,
                 reference_toml=None, cache_dir=None, reference_base=None, expected_reference_md5=None):
    ghidra = find_headless(ghidra_home)
    new_dll = Path(new_dll).expanduser().resolve()
    db_path = Path(db_path).expanduser().resolve()
    output_dir = report_root(output_dir).expanduser().resolve()
    if reference_toml:
        parse_reference(reference_toml)  # fail before running expensive Ghidra analysis
    if not new_dll.is_file() or new_dll.suffix.lower() not in ('.dll', '.exe'):
        raise ValueError('Укажи существующий файл DLL/EXE')
    if not db_path.is_file() or not db_path.name.lower().endswith('.mv.db'):
        raise ValueError('Укажи существующую BSim-базу *.mv.db')
    if not 0 <= similarity <= 1 or not 1 <= max_results <= 100:
        raise ValueError('Неверные параметры поиска BSim')
    script_dir = resource_dir()
    script = script_dir / 'QueryBSimInventory.py'
    if not script.is_file():
        raise FileNotFoundError('Отсутствует QueryBSimInventory.py')

    output_dir.mkdir(parents=True, exist_ok=True)
    project_root, dll_hash = get_project_cache(ghidra_home, new_dll, cache_dir=cache_dir)
    project_root.mkdir(parents=True, exist_ok=True)
    project_name = 'DLLAnalysis'
    gpr = project_root / (project_name + '.gpr')
    rep = project_root / (project_name + '.rep')
    meta = project_root / 'analysis_ok.json'
    lockfile = project_root / 'analysis.lock'
    project_ok = gpr.is_file() and rep.is_dir() and meta.is_file()
    # Only reuse a project explicitly marked as fully imported and analyzed.
    if project_ok:
        try:
            from app.core.cache_engine import project_metadata, ghidra_build_fingerprint
            saved_meta = project_metadata(project_root,dll_hash,ghidra_build_fingerprint(ghidra_home))
            project_ok = saved_meta.get('dll_name') == new_dll.name
        except (OSError, ValueError):
            project_ok = False
    if not project_ok and (gpr.exists() or rep.exists() or meta.exists()):
        raise RuntimeError('Неполный кэш Ghidra: {}.\n'
                           'Сделай резервную копию папки, затем переименуй её перед повторным запуском.'
                           .format(project_root))

    # Cache BSim query output separately from the expensive analyzed project.
    fingerprint = query_fingerprint(ghidra_home, db_path, similarity, max_results)
    query_digest = hashlib.sha256(json.dumps(fingerprint, sort_keys=True).encode('utf-8')).hexdigest()
    query_cache_dir = project_root / 'bsim_queries'
    cached_query = query_cache_dir / (query_digest + '.json')
    query_result = output_dir / 'bsim_results.json'
    if project_ok and cached_query.is_file():
        try:
            data = json.loads(cached_query.read_text(encoding='utf-8'))
            if data.get('status') == 'ok':
                progress('Кэш SHA-256: найден готовый проект и результат BSim.')
                if cached_query.resolve() != query_result.resolve():
                    shutil.copyfile(cached_query, query_result)
                return (build_reference_audit(query_result, reference_toml, output_dir, reference_base, expected_reference_md5)
                        if reference_toml else build_reports(query_result, output_dir))
        except (ValueError, OSError, TypeError):
            pass

    # The lock file is intentionally a simple cross-process exclusive-creation guard.
    # If a process crashed and left the lock, never delete it automatically.
    try:
        lockfd = os.open(str(lockfile), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        raise RuntimeError('Кэш сейчас занят (или оставлен после сбоя): {}\n'
                           'Закрой другие экземпляры анализатора. Если их нет, удали только файл analysis.lock.'
                           .format(lockfile))
    try:
        with os.fdopen(lockfd, 'w', encoding='utf-8') as f:
            f.write('DLL SHA-256: ' + dll_hash + '\n')
        if not project_ok:
            progress('Впервые анализирую DLL: ' + new_dll.name)
            progress('SHA-256: ' + dll_hash)
            progress('Кэш проекта: ' + str(project_root))
            # NO postscript here: a BSim failure must not cause loss of the expensive analysis.
            import_cmd = [str(ghidra), str(project_root), project_name,
                          '-import', str(new_dll), '-max-cpu', '4']
            from app.core.analysis_control import quarantine_on_cancel
            with quarantine_on_cancel((gpr,rep,project_root/(project_name+'.lock'),project_root/(project_name+'.lock~')),meta):
                imported = execute_ghidra(import_cmd, output_dir / 'ghidra_import.log', progress)
            if not imported or not gpr.is_file() or not rep.is_dir():
                raise RuntimeError('Импорт Ghidra не подтверждён. Проверь ghidra_import.log.')
            from app.core.cache_engine import ghidra_build_fingerprint, CACHE_VERSION, atomic_json
            atomic_json(meta, {
                'dll_sha256': dll_hash, 'dll_name': new_dll.name,
                'ghidra': str(ghidra), 'app_version': APP_VERSION,
                'ghidra_build_fingerprint': ghidra_build_fingerprint(ghidra_home), 'cache_schema': CACHE_VERSION
            })
            project_ok = True
            progress('Анализ сохранён в кэш. Повторять его не потребуется.')
        else:
            progress('Кэш SHA-256: анализ этой DLL уже есть. Пропускаю импорт.')

        query_cache_dir.mkdir(parents=True, exist_ok=True)
        # Existing project only; disable re-analysis explicitly. BSim DB is read-only.
        query_result.unlink(missing_ok=True)
        progress('Запускаю BSim-запрос к готовой базе ' + db_path.name)
        query_cmd = [str(ghidra), str(project_root), project_name,
                     '-process', new_dll.name,
                     '-scriptPath', str(script_dir),
                     '-postScript', script.name,
                     str(query_result), str(db_path), str(similarity), str(max_results),
                     '-noanalysis', '-readOnly', '-max-cpu', '4']
        execute_ghidra(query_cmd, output_dir / 'ghidra_query.log', progress)
        if not query_result.is_file():
            raise RuntimeError('BSim не создал bsim_results.json. Проверь ghidra_query.log.')
        data = json.loads(query_result.read_text(encoding='utf-8'))
        if data.get('status') != 'ok' or not isinstance(data.get('functions'), list):
            raise RuntimeError('BSim вернул некорректный JSON. Проверь ghidra_query.log.')
        summary = (build_reference_audit(query_result, reference_toml, output_dir, reference_base, expected_reference_md5)
                   if reference_toml else build_reports(query_result, output_dir))
        shutil.copyfile(query_result, cached_query)
        if reference_toml:
            progress('Готово. Записей TOML: {}, с совпадениями: {}.'.format(
                summary['reference_entries'], summary['bsim_hit_entries']))
        else:
            progress('Готово. Кандидатов: {}. Без совпадений: {}.'.format(
                summary['candidate_rows'], summary['functions_without_candidates']))
        return summary
    finally:
        lockfile.unlink(missing_ok=True)




if __name__ == '__main__':
    p = argparse.ArgumentParser(description='Analyze only the new DLL against an existing Ghidra H2 BSim database')
    p.add_argument('--cli', action='store_true')
    p.add_argument('--audit', action='store_true', help='Offline TOML reference audit using saved BSim JSON')
    p.add_argument('--ghidra')
    p.add_argument('--db')
    p.add_argument('--new')
    p.add_argument('--out')
    p.add_argument('--sim', type=float, default=0.7)
    p.add_argument('--max-results', type=int, default=8)
    p.add_argument('--reference-toml')
    p.add_argument('--bsim-json')
    p.add_argument('--cache-dir')
    p.add_argument('--reference-base')
    p.add_argument('--selftest', action='store_true')
    a = p.parse_args()
    if a.selftest:
        from app.reports.report import selftest
        print('Report selftest:', selftest())
    elif a.audit:
        if not all((a.reference_toml, a.bsim_json, a.out)):
            p.error('--audit requires --reference-toml --bsim-json --out')
        print(json.dumps(build_reference_audit(a.bsim_json, a.reference_toml,
            a.out, a.reference_base), ensure_ascii=False, indent=2))
    elif a.cli:
        if not all((a.ghidra, a.db, a.new, a.out)):
            p.error('--cli requires --ghidra --db --new --out')
        print(json.dumps(run_analysis(a.ghidra, a.db, a.new, a.out,
            a.sim, a.max_results, reference_toml=a.reference_toml,
            cache_dir=a.cache_dir, reference_base=a.reference_base), ensure_ascii=False, indent=2))
    else:
        p.print_help()
