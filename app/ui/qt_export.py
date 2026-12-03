"""Qt-independent export orchestration using the original validated exporters."""
from dataclasses import dataclass
from pathlib import Path
import os, queue, threading
from app.core.cache_manager import OperationGate
from app.reports.result_storage import (historical_inputs, history_availability, verify_history,
    verify_proposal, result_state, select_run, read_object)
from app.reports.report_layout import report_root
from app.reports.pattern_export import destination, validate_destination, save_pattern, output_files
from app.ui.shared.result_summary import read_summary, export_availability
from app.ui.shared.notification_messages import export_completion_notice
from app.ui.shared.path_validation import resolve_path

FORMATS=('functions','interfaces')
SLOTS=('steamclient','steamui')

def contexts(settings, main, folder, double, base_dir, historical=True):
    paths,_=select_run(folder,double)
    result={}
    for slot,path in paths.items():
        prefix='' if slot=='single' else slot+'.'
        raw={'known':main.get('single.known','') if slot=='single' else settings.get(prefix+'known',''),
             'target':main.get(slot+'.target','')}
        raw.update({k:settings.get(prefix+k,'') for k in ('toml','interface_toml','vt','db','json','hints')})
        vals={k:resolve_path(v,base_dir) for k,v in raw.items()};vals['out']=path
        result[slot]=historical_inputs(path,vals) if historical else vals
    return result

def availability(values,fmt,historical=True):
    folder=values['out']
    if historical:return history_availability(folder,fmt,values)
    state,summary=result_state(folder)
    if state in ('CANCELLED','FAILED','RUNNING','NOT_STARTED'):return False,'Анализ не завершён успешно'
    ok,reason=export_availability(summary,fmt)
    if not ok:return ok,reason
    for k,report in (('known','known'),('target','target'),('toml','toml_reference')):
        v=values.get(k,'');old=(summary.get(report) or {}).get('path')
        if not v or not Path(v).is_file():return False,'Не найден файл: '+k
        if old and os.path.normcase(str(Path(old).resolve()))!=os.path.normcase(str(Path(v).resolve())):return False,'Отчёт относится к другим файлам'
    return True,reason

@dataclass(frozen=True)
class ExportJob:
    slot:str
    fmt:str
    values:dict
    historical:bool=True
    @property
    def tag(self):return ('' if self.slot=='single' else self.slot+' / ')+('RVA + SIG' if self.fmt=='functions' else 'Интерфейсы')

class ExportOperation:
    def __init__(self,folder,all_values,choices,historical=True,gate=None,approval=None):
        self.folder=str(Path(folder).resolve());self.values={s:dict(v) for s,v in all_values.items()}
        self.jobs=[ExportJob(s,f,self.values[s],historical) for s,f in choices if s in self.values and f in FORMATS]
        if not self.jobs:raise ValueError('Выбери хотя бы один доступный формат.')
        self.approval=approval
        self.gate=gate or OperationGate();self.events=queue.Queue();self.answers=queue.Queue();self.thread=None
    def start(self):
        if self.thread is not None:raise RuntimeError('Операция уже запущена')
        self.gate.acquire()
        try:self.thread=threading.Thread(target=self._work,name='DLL-Analyzer-export');self.thread.start()
        except BaseException:self.gate.release();raise
    def alive(self):return self.thread is not None and self.thread.is_alive()
    def answer(self,yes):self.answers.put(bool(yes))
    def _work(self):
        outcomes=[];saved=[];used=set()
        try:
            hashes={s:((read_summary(v['out']) or {}).get('target') or {}).get('sha256') for s,v in self.values.items()}
            protected=tuple(v.get(k) for v in self.values.values() for k in ('known','target','toml','interface_toml','vt','db','json','hints'))
            for job in self.jobs:
                try:
                    v=job.values;fmt=job.fmt;interfaces=fmt=='interfaces'
                    ok,reason=availability(v,fmt,job.historical)
                    if not ok:raise ValueError(reason)
                    if job.historical:verify_history(v['out'],fmt,v)
                    if interfaces:
                        from app.analysis.interface_toml import build_plan,write_plan,save_toml as save_plan
                        plan=build_plan(v['known'],v['target'],v['toml'],v.get('interface_toml') or None,v['out'],v.get('vt') or None)
                    else:
                        from app.reports.rva_final import build_plan,write_plan,save_full_toml as save_plan
                        plan=build_plan(v['toml'],v['known'],v['target'],v['out'])
                    if job.historical:verify_proposal(v['out'],fmt,plan)
                    else:write_plan(plan)
                    info=plan['summary']
                    if not info['safe_to_write']:raise ValueError('Экспорт заблокирован: '+', '.join(info['blocking_sections']))
                    if interfaces:msg=('Таблиц: {interfaces}, методов: {methods}.\nИндексы, funcHash, fencepost и argc скопированы из шаблона.\nСоответствия предварительные.').format(**info)
                    else:
                        from app.reports.rva_final import format_full_export_confirmation
                        msg=format_full_export_confirmation(info)
                    state,_=result_state(v['out'])
                    if state!='OK':msg='ВНИМАНИЕ: анализ этой пары завершён не полностью.\n\n'+msg
                    h=plan['pair_identity']['target_sha256'];other=hashes.get('steamui' if job.slot=='steamclient' else 'steamclient')
                    distinguish=job.slot!='single' and (not other or other.lower()==h.lower())
                    dest=destination(v['out'] if job.slot=='single' else self.folder,job.slot,fmt,h,distinguish)
                    protect=protected+tuple(plan.get(k) for k in ('source_toml_path','regular_toml_path','interface_template_path','known_dll_path','target_dll_path','vt_file_path'))
                    overwrite=validate_destination(dest,protect)
                    msg+='\n\nФайл: '+str(dest)+'\nЖурнал: '+str(dest.with_suffix('.export.json'))
                    if overwrite:msg+='\n\nФайлы уже существуют. Заменить отличающиеся файлы? Совпадающие останутся без изменений.'
                    key=os.path.normcase(str(dest))
                    if key in used:raise ValueError('Этот путь уже выбран для другого файла')
                    if self.approval is None:
                        self.events.put(('confirm',('Экспорт: '+job.tag,msg)))
                        approved=self.answers.get()
                    else:
                        approved=self.approval(job,dest,overwrite)
                    if not approved:outcomes.append(job.tag+': отменён');continue
                    used.add(key)
                    result=save_pattern(plan,dest,save_plan,overwrite=overwrite,protected=protect)
                    saved.extend(str(p) for p in output_files(dest));outcomes.append(job.tag+': OK')
                    self.events.put(('log',job.tag+': '+result['toml']+'\nЖурнал: '+result['audit']))
                except Exception as exc:outcomes.append(job.tag+': ошибка: '+str(exc))
        except Exception as exc:outcomes.append('Экспорт: ошибка: '+str(exc))
        finally:
            self.gate.release();self.events.put(('finished',(outcomes,saved)))
