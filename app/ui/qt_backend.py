"""Qt-independent operation adapter for the unchanged v0.20.0.1 engine."""
from dataclasses import dataclass
from pathlib import Path
from datetime import datetime
import os, queue, threading, traceback, tempfile
from app.core.analysis_control import AnalysisControl, AnalysisCancelled, active
from app.core.batch_runner import run_batch
from app.core.cache_engine import atomic_json, app_dir
from app.core.cache_manager import OperationGate
from app.ui.shared.analysis_preflight import path_issues
from app.ui.shared.path_validation import resolve_path
from app.ui.shared.preferences import load_preferences, save_preferences
from app.core.pipeline_control import OPTIONS, missing_dependencies
from app.reports.report_layout import initialize_layout, report_root
from app.reports.result_storage import allocate_run
from app.ui.qt_theme_data import DEFAULT_THEME

SLOTS=('steamclient','steamui')
PAIR_KEYS=('known','target','toml','interface_toml','hints','vt','db','json')
COMMON_PATHS=('ghidra','cache','single_results_base','batch_results_base')
DEFAULTS={**{k:k!='interior_alignment' for k in OPTIONS},
          **{k:'' for k in PAIR_KEYS if k not in ('known','target')},
          **{slot+'.'+k:'' for slot in SLOTS for k in PAIR_KEYS if k!='target'},
          'ghidra':os.environ.get('GHIDRA_HOME',''),'cache':'./analysis_cache',
          'single_results_base':'./results','batch_results_base':'./results_batch',
          'window_geometry':'','window_maximized':False,'theme':DEFAULT_THEME}
PATH_KEYS=tuple(k for k,v in DEFAULTS.items() if isinstance(v,str) and k not in ('window_geometry','theme'))

def import_settings(path):
    path=Path(path).resolve()
    settings,warning=load_preferences(path,DEFAULTS)
    if not path.is_file():raise ValueError('Файл настроек не найден')
    if warning:raise ValueError(warning)
    # Preserve semantics of relative paths from the old installation, not the new one.
    for key in PATH_KEYS:
        if settings[key]:settings[key]=resolve_path(settings[key],path.parent)
    return settings

@dataclass(frozen=True)
class Job:
    slot:str
    values:tuple
    kwargs:dict
    selected:dict

@dataclass(frozen=True)
class Request:
    base:str
    jobs:tuple

def prepare_request(settings, main, double, base_dir=None):
    """Pure snapshot construction. No file writes. Main DLLs are never persisted."""
    base_dir=Path(base_dir or app_dir())
    selected={k:bool(settings[k]) for k in OPTIONS}
    slots=SLOTS if double else ('single',)
    base=resolve_path(settings['batch_results_base' if double else 'single_results_base'],base_dir)
    required=[]; warnings=[]; jobs=[]
    for slot in slots:
        ctx={k:resolve_path(settings[k],base_dir) for k in ('ghidra','cache')}
        ctx.update(selected)
        for key in PAIR_KEYS:
            if key=='target':raw=main.get(slot+'.target','')
            elif key=='known' and slot=='single':raw=main.get('single.known','')
            else:raw=settings.get((slot+'.' if slot!='single' else '')+key,'')
            ctx[key]=resolve_path(raw,base_dir)
        for issue in path_issues(ctx,base):
            bucket=required if issue.startswith(('Известная DLL:','Новая DLL:','Эталонный TOML:','Ghidra:','Папка результатов:','Кэш:')) else warnings
            bucket.append(slot+': '+issue)
        for k,deps in missing_dependencies(selected,bool(ctx['vt'])).items():
            warnings.append(slot+': '+k+' → '+', '.join(deps)+' (этап может быть пропущен)')
        kwargs={p:selected[k] for k,p in OPTIONS.items()}
        kwargs.update(grouped_results=True,cache_dir=ctx['cache'] or None,db_path=ctx['db'] or None,
            location_hints_file=ctx['hints'] or None,vt_csv=ctx['vt'] or None,bsim_json=ctx['json'] or None,
            interface_reference_toml=ctx['interface_toml'] or None)
        jobs.append(Job(slot,tuple(ctx[k] for k in ('ghidra','known','target','toml')),kwargs,dict(selected)))
    return Request(base,tuple(jobs)),required,warnings

class AnalysisOperation:
    """Only the worker touches the engine. UI polls the queue, never joins live work."""
    def __init__(self,request,runner=None,gate=None):
        if not request.base or len(request.jobs) not in (1,2):raise ValueError('Неверный запрос анализа')
        if len(request.jobs)==2 and tuple(j.slot for j in request.jobs)!=SLOTS:raise ValueError('Неверный порядок пар')
        self.request=request;self.runner=runner;self.gate=gate or OperationGate()
        self.events=queue.Queue();self.thread=None;self.folder=None
        self._last_stage=None;self._log=None
        self.control=AnalysisControl(len(request.jobs),self._progress)
    def _progress(self,*v):
        key=(v[2],v[3])
        if key!=self._last_stage:
            self._last_stage=key
            if self._log:self._log(v[2]+': '+v[3],True)
        self.events.put(('progress',v))
    def start(self):
        if self.thread is not None:raise RuntimeError('Операция уже запущена')
        self.gate.acquire()
        try:
            self.thread=threading.Thread(target=self._work,name='DLL-Analyzer',daemon=False);self.thread.start()
        except BaseException:
            self.gate.release();raise
    def cancel(self):self.control.cancel()
    def alive(self):return self.thread is not None and self.thread.is_alive()
    def _work(self):
        status='FAILED';summary={};error='';log=None
        try:
            # Log into a temporary stream until reserve_results has claimed the empty folder.
            log=tempfile.TemporaryFile(mode='w+',encoding='utf-8')
            def post(message,important=False):
                text=datetime.now().strftime('[%H:%M:%S] ')+str(message)
                log.write(text+'\n');self.events.put(('phase_log' if important else 'log',text))
            self._log=post
            post('Начало анализа',True)
            with active(self.control):
                self.control.check()
                runner=self.runner
                if runner is None:
                    from app.core.analyzer_app import run_pair
                    runner=run_pair
                jobs=self.request.jobs
                self.folder=allocate_run(self.request.base,[(j.values[1],j.values[2]) for j in jobs])
                self.events.put(('folder',str(self.folder)))
                self.control.check()
                if len(jobs)==2:
                    initialize_layout(self.folder,batch=True)
                    summary=run_batch(runner,[(j.slot,list(j.values),j.kwargs,j.selected) for j in jobs],self.folder,post,
                        on_pair=lambda *a:self.events.put(('pair',a)))
                    status=summary['status']
                else:
                    j=jobs[0];self.control.start_pair(0,'DLL')
                    summary=runner(*j.values,str(self.folder),progress=post,**j.kwargs)
                    # Normally unchanged; retain exact run path if the core reserved a different folder.
                    if summary.get('result_dir'):
                        self.folder=Path(summary['result_dir']);self.events.put(('folder',str(self.folder)))
                    self.control.pair_done()
                    status='OK' if (summary.get('pipeline') or {}).get('status')=='OK' else 'PARTIAL'
        except AnalysisCancelled:
            status='CANCELLED'
        except BaseException as exc:
            status='FAILED';error=str(exc) or type(exc).__name__
            if log is not None:post(traceback.format_exc())
        finally:
            try:
                if self.folder is not None and status in ('CANCELLED','FAILED'):
                    # Preserve per-pair status files. Do not replace an existing batch summary.
                    root=report_root(self.folder)
                    if len(self.request.jobs)==1:
                        name='pipeline_status.json' if status=='CANCELLED' else 'pipeline_failure.json'
                        data={'status':status,'selected_options':self.request.jobs[0].selected}
                        if error:data['error']=error
                        atomic_json(root/name,data)
                    elif not (root/'batch_summary.json').is_file():
                        atomic_json(root/'batch_summary.json',{'status':status,'pairs':{}})
                if log is not None:
                    post('Статус анализа: '+status)
                    if self.folder is not None:
                        log.seek(0)
                        with (report_root(self.folder)/'execution.log').open('w',encoding='utf-8') as fp:
                            for line in log:fp.write(line)
            except Exception as exc:
                self.events.put(('log','Не удалось сохранить статус или журнал: '+str(exc)))
                error=(error+'\n' if error else '')+str(exc)
                if status=='OK':status='PARTIAL'
            finally:
                self._log=None
                if log is not None:log.close()
                summary_view=None
                if self.folder is not None and len(self.request.jobs)==2:
                    try:
                        from app.reports.result_storage import select_run
                        from app.ui.qt_read_tasks import saved_summary
                        paths,batch=select_run(self.folder,True);summary_view=saved_summary(paths,batch,True)
                    except Exception:pass # Preserve terminal event even if an optional summary is unreadable.
                self.gate.release()
                self.events.put(('finished',{'status':status,'folder':str(self.folder or ''),'summary':summary,'error':error,'summary_view':summary_view}))
