"""Read-only preparation for Qt. No widget calls or mutable UI references."""
from pathlib import Path
from queue import Queue
from threading import Thread
from app.reports.result_storage import select_run, result_state
from app.reports.report_layout import report_root
from app.ui.shared.result_summary import summary_text, STATUS
from app.ui.qt_log_tools import historical_records
from app.ui.qt_export import contexts, availability

class LatestRead:
    """At most one running read plus the latest pending request per channel."""
    def __init__(self):
        self.generation=0; self.pending=None; self.running=False; self.events=Queue()
    def invalidate(self):
        self.generation+=1; self.pending=None
    def submit(self,fn,*args):
        self.invalidate();self.pending=(self.generation,fn,args);self._start()
    def _start(self):
        if self.running or self.pending is None:return
        gen,fn,args=self.pending;self.pending=None;self.running=True
        def work():
            try:self.events.put((gen,fn(*args),None))
            except Exception as exc:self.events.put((gen,None,str(exc)))
        Thread(target=work,daemon=True,name='DLL-Analyzer-read').start()
    def poll(self):
        if self.events.empty():return None
        gen,data,error=self.events.get_nowait();self.running=False;self._start()
        return (data,error) if gen==self.generation else None
    @property
    def active(self):return self.running or self.pending is not None

def saved_summary(paths,batch,double):
    pairs=[]
    if double:
        items=batch.get('pairs') or {};complete=sum(v.get('status') in ('OK','PARTIAL','FAILED') for v in items.values());text='Двойной анализ: '+STATUS.get(batch.get('status'),batch.get('status','Неизвестно'))+f' · Завершено пар: {complete}/2'
        for slot in ('steamclient','steamui'):
            state,summary=result_state(paths[slot]);item=items.get(slot) or {};state=item.get('status',state)
            pairs.append(STATUS.get(state,state)+('\n'+summary_text(summary) if summary else '')+('\n'+item['description'] if item.get('description') and not summary else ''))
    else:
        state,summary=result_state(paths['single']);text=STATUS.get(state,state)+('\n'+summary_text(summary) if summary else '')
    return text,pairs

def read_history(folder,double):
    paths,batch=select_run(folder,double);root=Path(folder).resolve()
    if not batch and all(result_state(p)[0]=='NOT_STARTED' for p in paths.values()) and not any((Path(p)/'results_manifest.json').is_file() for p in paths.values()):raise ValueError('Нет сохранённых отчётов анализа')
    text,pairs=saved_summary(paths,batch,double)
    try:
        records=historical_records((report_root(root)/'execution.log').read_text(encoding='utf-8'))
        if not any('Подготовка и проверка файлов' in line for line,_ in records):records=[(line,True) for line,_ in records]
    except (OSError,UnicodeError):records=[]
    return root,text,pairs,records or [('Журнал сохранённого анализа отсутствует.',True)]

def read_export(key,settings,main,folder,double,base,historical,formats):
    values={};valid={}
    if folder:
        try:values=contexts(settings,main,folder,double,base,historical)
        except (ValueError,OSError,TypeError):pass
    for slot,fmt in formats:
        try:ok,reason=availability(values[slot],fmt,historical) if slot in values else (False,'Нет отчёта анализа')
        except (ValueError,OSError,TypeError,AttributeError,KeyError) as exc:ok,reason=False,str(exc)
        valid[slot,fmt]=(ok,reason)
    return key,values,valid
