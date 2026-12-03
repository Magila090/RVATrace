"""Headless orchestration of existing export and cache operations.
No Qt dependency; output formats and cache deletion rules remain shared with GUI.
"""
from pathlib import Path
import queue
import sys
import threading

from app.paths import application_root
from app.core.cache_manager import OperationGate, inventory, delete_entries, overlaps, protected_paths
from app.reports.result_storage import select_run, result_state, historical_inputs, read_object
from app.ui.qt_export import ExportOperation, availability
from app.ui.qt_cache_tools import human
from app.ui.shared.path_validation import resolve_path

EXPORT_MODES = ('none', 'functions', 'interfaces', 'both')
INPUT_FIELDS = ('known','target','reference','interface_reference')
FIELD_MAP = {'reference':'toml','interface_reference':'interface_toml'}


def add_parsers(sub):
    p = sub.add_parser('export', help='Экспорт сохранённых результатов без повторного анализа')
    p.add_argument('--json',action='store_true',default=False,help='Машиночитаемые события JSON Lines')
    p.add_argument('--result',required=True,metavar='PATH',help='Корневая папка одиночного или двойного анализа')
    p.add_argument('--format',choices=EXPORT_MODES[1:],default='both',help='Формат экспорта (по умолчанию both)')
    p.add_argument('--overwrite',action='store_true',help='Разрешить замену существующих файлов')
    p.add_argument('--allow-partial',action='store_true',help='Явно разрешить экспорт безопасного плана неполного анализа')
    for prefix in ('','client_','ui_'):
        for field in INPUT_FIELDS:
            p.add_argument('--'+(prefix+field).replace('_','-'),metavar='PATH',help='Резервный путь к исходному файлу, если записанный путь недоступен')
    p = sub.add_parser('cache',help='Просмотр и безопасное удаление записей кэша')
    p.add_argument('--json',action='store_true',default=False,help='Машиночитаемые события JSON Lines')
    actions = p.add_subparsers(dest='cache_action',required=True)
    for action,description in [('list','Список записей'),('info','Сводка кэша'),('verify','Проверка маркеров готовности и структуры'),('remove','Удалить конкретные записи'),('clear','Удалить все доступные записи')]:
        s=actions.add_parser(action,help=description)
        s.add_argument('--json',action='store_true',default=False,help='Машиночитаемые события JSON Lines')
        s.add_argument('--cache',default='./analysis_cache',metavar='PATH',help='Корень кэша')
        if action=='remove':
            s.add_argument('entries',nargs='+',help='Точные относительные ID из cache list')
        if action in ('remove','clear'):
            s.add_argument('--yes',action='store_true',help='Выполнить удаление; без флага только предварительный просмотр')
        s.add_argument('--protect',action='append',default=[],metavar='PATH',help='Дополнительный защищённый путь (можно повторять)')


def request_inputs(request):
    return {j.slot:dict(zip(('known','target','toml'),j.values[1:]),
             interface_toml=j.kwargs.get('interface_reference_toml') or '',
             hints=j.kwargs.get('location_hints_file') or '', vt=j.kwargs.get('vt_csv') or '',
             db=j.kwargs.get('db_path') or '', json=j.kwargs.get('bsim_json') or '') for j in request.jobs}


def historical_command(args, *, event=None):
    configured={}
    for slot,prefix in [('single',''),('steamclient','client_'),('steamui','ui_')]:
        configured[slot]={FIELD_MAP.get(f,f):resolve_path(getattr(args,prefix+f),Path.cwd())
                          for f in INPUT_FIELDS if getattr(args,prefix+f) is not None}
    try:
        return export_results(resolve_path(args.result,Path.cwd()),args.format,configured,args.overwrite,args.allow_partial,event=event)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        print('Ошибка экспорта: '+str(exc),file=sys.stderr,flush=True)
        if event: event('error', operation='export', message=str(exc))
        return 5


def export_results(folder, mode, configured=None, overwrite=False, allow_partial=False, *, stdout=None, stderr=None, event=None):
    stdout=sys.stdout if stdout is None else stdout
    stderr=sys.stderr if stderr is None else stderr
    if mode not in EXPORT_MODES[1:]:raise ValueError('Неизвестный формат экспорта')
    if not folder:raise ValueError('Нет папки результатов')
    if event: event('export_started', folder=str(Path(folder).resolve()), format=mode)
    root=Path(folder).resolve(strict=True)
    double=(root/'batch_summary.json').exists() or any((root/s).is_dir() for s in ('steamclient','steamui'))
    summary_path=root/'batch_summary.json'
    if summary_path.exists():
        manifest=read_object(summary_path)
        if not manifest or manifest.get('status') not in ('OK','PARTIAL','FAILED','CANCELLED','RUNNING'):
            raise ValueError('Повреждён или некорректен batch_summary.json')
    paths,batch=select_run(root,double)
    configured=configured or {}
    if any(v for s,v in configured.items() if s not in paths):
        raise ValueError('Параметры исходных файлов не соответствуют типу анализа')
    if double and batch.get('status') not in (None,'OK') and not (allow_partial and batch.get('status')=='PARTIAL'):
        raise ValueError('Двойной анализ не завершён успешно')
    values={s:historical_inputs(p,configured.get(s,{})) for s,p in paths.items()}
    choices=[]; problems=[]; skipped=[]
    for slot,v in values.items():
        state,summary=result_state(v['out'])
        if state not in ('OK','UNKNOWN') and not (allow_partial and state=='PARTIAL'):
            problems.append(f'{slot}: анализ не завершён успешно ({state})');continue
        for fmt in (('functions','interfaces') if mode=='both' else (mode,)):
            info=(summary or {}).get('interface_toml_v159') or {}
            if fmt=='interfaces' and info.get('status')=='NEEDS_SOURCE_INTERFACE_TEMPLATE' and not v.get('interface_toml'):
                skipped.append(f'{slot}: интерфейсы отсутствуют (нет исходного шаблона)');continue
            ok,reason=availability(v,fmt,True)
            if ok:choices.append((slot,fmt))
            else:problems.append(f'{slot} / {fmt}: {reason}')
    for line in skipped:
        print('Пропуск: '+line,file=stderr,flush=True)
        if event: event('warning', operation='export', message=line)
    if problems or not choices:
        for line in problems:print('Ошибка экспорта: '+line,file=stderr,flush=True)
        if not choices:print('Нет доступных форматов экспорта.',file=stderr,flush=True)
        if event: event('export_completed', status='error', exit_code=5, files=[], outcomes=problems, skipped=skipped)
        return 5
    interrupted=threading.Event()
    def approve(job,dest,exists):
        if interrupted.is_set():return False
        if exists and not overwrite:
            print('Файлы уже существуют: '+str(dest)+' (для замены нужен --overwrite)',file=stderr,flush=True)
            return False
        return True
    op=ExportOperation(root,values,choices,True,approval=approve)
    op.start();result=None
    try:
        while result is None:
            try:
                kind,data=op.events.get(timeout=.2)
                if kind=='finished':result=data
                elif kind=='log':print(data,file=stderr,flush=True)
            except queue.Empty:
                if not op.alive() and op.events.empty():raise RuntimeError('Экспорт завершился без итогового события')
            except KeyboardInterrupt:
                interrupted.set()
    finally:
        while op.alive():
            try:op.thread.join(.2)
            except KeyboardInterrupt:interrupted.set()
    outcomes,saved=result
    for line in outcomes:print(line,file=stdout,flush=True)
    for path in saved:print('Экспорт: '+path,file=stdout,flush=True)
    code=130 if interrupted.is_set() else 0 if len(outcomes)==len(choices) and all(x.endswith(': OK') for x in outcomes) else 5
    if event: event('export_completed', status={0:'success',5:'error',130:'cancelled'}[code], exit_code=code, files=saved, outcomes=outcomes, skipped=skipped)
    return code


def cache_protected(extra):
    # All cache operations read local GUI preferences only for protection, never change them.
    from app.ui.qt_backend import DEFAULTS
    from app.ui.shared.preferences import load_preferences
    from app.ui.qt_settings_tools import protected_cache_paths
    base=application_root(); settings_file=base/'qt_settings.json'
    from app.local_setup import startup_defaults
    settings,warning=load_preferences(settings_file,startup_defaults(DEFAULTS,settings_file,base))
    if warning:raise ValueError('Не удалось проверить защищённые пути GUI: '+warning)
    return protected_cache_paths(settings,{},(),base,settings_file)+tuple(resolve_path(p,Path.cwd()) for p in extra)


def cache_command(args, *, stdout=None, stderr=None, event=None):
    stdout=sys.stdout if stdout is None else stdout
    stderr=sys.stderr if stderr is None else stderr
    gate=OperationGate()
    try:
        gate.acquire()
        data=inventory(resolve_path(args.cache,Path.cwd()))
        action=args.cache_action
        protected=cache_protected(args.protect)
        protected_resolved=protected_paths(protected)
        def allowed(e):return e.deletable and not any(overlaps((data.root/e.relative).resolve(),p) for p in protected_resolved)
        if event: event('cache_summary', action=action, root=str(data.root), entries=len(data.entries), libraries=data.libraries, size_bytes=data.size, free_bytes=data.free, deletable=sum(allowed(e) for e in data.entries))
        print('Кэш: '+str(data.root),file=stdout)
        print(f'Записей: {len(data.entries)}; DLL: {data.libraries}; размер: {human(data.size)}; свободно: {human(data.free)}',file=stdout)
        print(f'Доступно для удаления: {sum(allowed(e) for e in data.entries)}; защищено: {sum(not allowed(e) for e in data.entries)}',file=stdout)
        if action=='info':return 0
        if action in ('list','verify'):
            for e in data.entries:
                if event: event('cache_entry', id=e.relative, category=e.category, kind=e.kind, size_bytes=e.size, status=e.status, deletable=allowed(e))
                print(f'{e.relative} | {e.kind} | {human(e.size)} | {e.status} | '+('можно удалить' if allowed(e) else 'защищено'),file=stdout)
            if action=='verify':
                print('Проверены структура и маркеры готовности, не содержимое всех файлов.',file=stdout)
                return 4 if any(e.category!='other' and e.status!='Маркер готовности' for e in data.entries) else 0
            return 0
        by_id={e.relative:e for e in data.entries}
        if action=='remove':
            ids=list(dict.fromkeys(p.replace('\\','/') for p in args.entries))
            invalid=[p for p in ids if p not in by_id or not allowed(by_id[p])]
            if invalid:raise ValueError('Неизвестные или защищённые записи: '+', '.join(invalid))
            selected=[by_id[p] for p in ids]
        else:
            selected=[e for e in data.entries if allowed(e)]
            print(f'Пропущено защищённых записей: {len(data.entries)-len(selected)}',file=stdout)
        if event: event('cache_selection', ids=[e.relative for e in selected], size_bytes=sum(e.size for e in selected), dry_run=not args.yes)
        for e in selected:print('К удалению: '+e.relative+' | '+human(e.size),file=stdout)
        print(f'Всего к удалению: {len(selected)}; {human(sum(e.size for e in selected))}',file=stdout,flush=True)
        if not args.yes:
            print('Только предварительный просмотр. Для удаления добавь --yes.',file=stdout);return 0
        if not selected:return 0
        removed,errors=delete_entries(data,[e.relative for e in selected],protected)
        if event: event('cache_removed', ids=removed, errors=errors)
        for p in removed:print('Удалено: '+p,file=stdout)
        for error in errors:print('Ошибка удаления: '+error,file=stderr)
        return 1 if errors else 0
    except KeyboardInterrupt:return 130
    except Exception as exc:
        print('Ошибка кэша: '+str(exc),file=stderr)
        if event: event('error', operation='cache', message=str(exc))
        return 1
    finally:gate.release()
