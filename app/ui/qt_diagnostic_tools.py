"""Diagnostic snapshots and gated operation lifecycle (no Qt dependency)."""
from pathlib import Path
from queue import Queue
from threading import Thread
from app.core.analysis_control import AnalysisControl, AnalysisCancelled, active
from app.core.cache_manager import OperationGate
from app.core.cache_engine import sha256
from app.diagnostics.diagnostic_availability import RULES, availability, AvailabilityProbe, cached_digest
from app.diagnostics.diagnostic_launch import combine_actions, mode_availability, MODES, copy_pair
from app.ui.shared.diagnostic_inputs import diagnostic_values
from app.ui.shared.saved_results import detect_run, pair_description, ReportSpec
from app.ui.shared.path_validation import resolve_path
from app.ui.qt_backend import PAIR_KEYS, SLOTS
from app.reports.result_storage import result_state, read_object, select_run
from app.reports.report_layout import report_root
from app.core.pipeline_control import OPTIONS
from app.ui.shared.ui_catalog import categorize_diagnostics, diagnostic_name
from app.ui.qt_results_tools import SPECS, EMPTY_PAIR_TITLE, EMPTY_PAIR_SUMMARY
import traceback

# Original order within categories (including offline/fresh order).
KEYS=('cache','bsim','vt','quality','independent_offline','independent_refresh','decompile_fresh','decompile_offline','abi_fresh','abi_offline','recovery','focused','wrappers','calls','transfers','arguments','flow','caller','fusion','positional','crossvalidation','deep_context','table_usage','owner_recovery','owner_flow','owner_score','export','experimental','provenance','cfg','owners','references_fresh','references_offline')
GROUPS,COMBINED=combine_actions(categorize_diagnostics([('',[(k,diagnostic_name(k),None) for k in KEYS])]))
COPY_KEYS={k for _,_,*keys in MODES.values() for k in keys}
assert set(KEYS)==set(RULES)

def configured_values(settings, main, slot, base):
    v={k:resolve_path(settings.get(k,''),base) for k in ('ghidra','cache')}
    v.update({k:bool(settings.get(k)) for k in OPTIONS})
    for k in PAIR_KEYS:
        val=main.get(slot+'.'+k,'') if k=='target' or (k=='known' and slot=='single') else settings.get((slot+'.' if slot!='single' else '')+k,'')
        v[k]=resolve_path(val,base)
    return v

def snapshot_values(slot,folder,settings,main,base,current_paths,digest=cached_digest):
    actual=slot;current=False
    if folder is not None:
        folder=Path(folder).resolve()
        for candidate,path in current_paths.items():
            if Path(path).resolve()==folder:
                actual=candidate;current=True;break
        else:
            if slot=='single':
                _,summary=result_state(folder)
                name=str(((summary or {}).get('target') or {}).get('path') or '').replace('\\','/').rsplit('/',1)[-1].lower()
                if folder.name in SLOTS:actual=folder.name
                elif name=='steamui.dll' and settings.get('steamui.known'):actual='steamui'
                elif name=='steamclient64.dll' and settings.get('steamclient.known'):actual='steamclient'
    return diagnostic_values(folder,configured_values(settings,main,actual,base),current=current,digest=digest if folder is not None else None)

def scan(folder, double, inputs, allocated=False):
    settings,main,base,current_paths,main_double=inputs
    if folder is None:root=None;pairs=[(s,None) for s in (SLOTS if main_double else ('single',))];batch={}
    elif allocated and double is False:root=Path(folder).resolve();pairs=[('single',root)];batch={}
    else:root,pairs,batch=detect_run(folder,double)
    output=[]
    for slot,path in pairs:
        try:
            values=snapshot_values(slot,path,settings,main,base,current_paths);probe=AvailabilityProbe(path);checks={}
            for key in RULES:
                try:checks[key]=availability(key,path,values,probe=probe)
                except Exception as exc:checks[key]=(False,'Не удалось проверить требования: '+str(exc))
        except Exception as exc:checks={k:(False,'Не удалось проверить параметры: '+str(exc)) for k in RULES}
        title,summary=pair_description(slot,path,batch) if path is not None else (slot if slot!='single' else EMPTY_PAIR_TITLE,EMPTY_PAIR_SUMMARY)
        output.append((slot,path,title,summary,checks))
    return root,tuple(output)

def report_spec(filename):
    if filename=='owner_flow_recheck_review.json':return ReportSpec(filename,gate='owner_flow_recheck',schema=1,manual=True)
    return next((spec for spec in SPECS if spec.files==filename),ReportSpec(filename,manual=True))

class DiagnosticOperation:
    def __init__(self,key,slot,folder,inputs,copy=False,truth='',gate=None,runner=None):
        if key not in RULES or (copy and key not in COPY_KEYS):raise ValueError('Недопустимая операция')
        self.key=key;self.slot=slot;self.folder=folder;self.inputs=inputs;self.copy=copy;self.truth=truth;self.gate=gate or OperationGate();self.runner=runner
        self.events=Queue();self.thread=None;self.control=AnalysisControl(1,lambda *a:self.events.put(('progress',a)))
    def start(self):
        if self.thread is not None:raise RuntimeError('Операция уже запущена')
        self.gate.acquire()
        try:self.thread=Thread(target=self.work,name='DLL-Analyzer-diagnostic',daemon=False);self.thread.start()
        except BaseException:self.gate.release();raise
    def alive(self):return self.thread is not None and self.thread.is_alive()
    def cancel(self):self.control.cancel()
    def work(self):
        status='FAILED';error='';result={};folder=self.folder;destination=None
        def post(message,*_):self.events.put(('log',str(message)))
        try:
            with active(self.control):
                self.control.check();settings,main,base,current_paths,_=self.inputs
                values=snapshot_values(self.slot,folder,settings,main,base,current_paths,sha256)
                ok,reason=availability(self.key,folder,values,digest=sha256)
                if not ok:raise ValueError(reason)
                if self.copy:
                    post('Копирование результатов…');destination=copy_pair(folder);values['out']=str(destination)
                    for key in ('vt','json','hints','toml','interface_toml'):
                        if values.get(key):
                            try:relative=Path(values[key]).resolve().relative_to(Path(folder).resolve())
                            except ValueError:continue
                            values[key]=str(destination/relative)
                    folder=destination;self.events.put(('copy',str(destination)))
                self.control.check()
                runner=self.runner
                if runner is None:from app.ui.qt_diagnostic_runners import run_action as runner
                result=runner(self.key,values,post,self.truth);result['values']=values
                if result.get('filename') and result.get('folder'):
                    doc=read_object(report_root(result['folder'])/result['filename'])
                    result['report_state']=None if doc is None else {'status':doc.get('status')}
                status='OK'
                if self.control.event.is_set():result['late_cancel']=True
        except AnalysisCancelled:status='CANCELLED'
        except Exception as exc:error=str(exc);post(traceback.format_exc())
        finally:
            self.gate.release();self.events.put(('finished',dict(status=status,error=error,result=result,folder=str(folder or ''),copy=str(destination or ''))))
