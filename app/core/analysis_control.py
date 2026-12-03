"""Cooperative cancellation and measured phase progress, scoped to one worker."""
from contextlib import contextmanager
from pathlib import Path
from threading import Event, local
from uuid import uuid4
import time

class AnalysisCancelled(BaseException):
    """Not caught by optional algorithm error handlers."""

_state=local()
PHASES=('Подготовка и проверка файлов','Ghidra: известная DLL','Ghidra: новая DLL',
        'Инвентаризация известной DLL','Инвентаризация новой DLL','Auto Location',
        'Базовое сравнение','Version Tracking','BSim','Кандидаты','Deep CFG','Call XREF',
        'Data XREF','Table Alignment','Local Alignment','Adaptive Candidates','Structural Recovery',
        'Joint Graph','Global Consistency','Usage Context','Table Identity','Table Family',
        'Positional Alignment','Cross Validation','Deep Context','Table Usage','Owner Recovery',
        'Owner Flow','Interior Alignment','Сводка','Automatic Recovery','Caller First / Strategy Fusion',
        'Адресные этапы','Dispatch','Подготовка RVA + SIG','Подготовка интерфейсов','Запись отчётов')

class AnalysisControl:
    def __init__(self, pairs, callback):
        self.event=Event(); self.pairs=pairs; self.callback=callback
        self.index=0; self.position=0; self.name=''; self.last_detail=0
    def cancel(self): self.event.set()
    def check(self):
        if self.event.is_set(): raise AnalysisCancelled('Анализ остановлен пользователем')
    def start_pair(self, index, name):
        self.check(); self.index=index; self.position=0; self.last_detail=0; self.name=name; self.emit('Подготовка')
    def emit(self, phase, detail=None):
        self.callback(self.index*len(PHASES)+self.position,self.pairs*len(PHASES),self.name,phase,detail)
    def phase(self, name):
        self.check(); self.position=PHASES.index(name); self.last_detail=0; self.emit(name)
    def detail(self, text, force=False):
        self.check(); now=time.monotonic()
        if force or now-self.last_detail>=0.15:
            self.last_detail=now; self.emit(PHASES[self.position],text)
    def pair_done(self):
        self.position=len(PHASES); self.emit('Пара обработана')

@contextmanager
def active(control):
    previous=getattr(_state,'control',None); _state.control=control
    try: yield
    finally: _state.control=previous

def current(): return getattr(_state,'control',None)
def checkpoint():
    control=current()
    if control: control.check()
def phase(name):
    control=current()
    if control: control.phase(name)
def detail(text, force=False):
    control=current()
    if control: control.detail(text,force)

@contextmanager
def quarantine_on_cancel(paths, committed=None):
    """Only artifacts of the interrupted transaction, under its existing lock.
    Preserve them for inspection rather than deleting them. Call only after
    validating that there are no pre-existing incomplete artifacts.
    """
    try: yield
    except AnalysisCancelled:
        if committed is None or not Path(committed).is_file():
            for path in paths:
                path=Path(path)
                if path.exists():
                    path.rename(path.with_name(path.name+'.cancelled-'+uuid4().hex[:8]))
        raise


def measured(items, label):
    """Progress for sized sequences, cancellation before each item; no materialization."""
    control=current()
    if control is None:
        yield from items
        return
    total=len(items)
    for i,item in enumerate(items):
        control.check()
        control.detail((f'{label}: {i}/{total}', i/max(total,1)))
        yield item
    control.detail((f'{label}: {total}/{total}',1.0),True)
