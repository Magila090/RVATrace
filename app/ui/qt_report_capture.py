"""Pure Python presentation recorder for mechanically ported legacy formatters.
No Tk objects, callbacks to a GUI, or global monkeypatching.  A recorder is local
 to one report worker.  Selection callbacks are evaluated against its own rows.
"""
from types import SimpleNamespace
from dataclasses import dataclass
from app.ui.shared.local_alignment_chart import parse_segments, number

class Node:
    def __init__(self,parent=None,**kw):
        self.parent=parent;self.children=[];self.options=kw
        if isinstance(parent,Node):parent.children.append(self)
    def pack(self,**kw):pass
    def configure(self,**kw):self.options.update(kw)
    config=configure
    def bind(self,*a):pass
    def title(self,*a):pass
    def geometry(self,*a):pass
    def minsize(self,*a):pass
    def add(self,child,**kw):pass
    def set(self,*a):pass
    def yview(self,*a):pass
    def xview(self,*a):pass
    def see(self,*a):pass
    def focus(self,*a):pass
    def after_idle(self,fn):fn()

class Var:
    def __init__(self,master=None,value=''):self.value=value
    def set(self,value):self.value=value
    def get(self):return self.value
    def trace_add(self,*a):pass

class Label(Node):pass
class Button(Node):pass
class Notebook(Node):
    def __init__(self,*a,**kw):super().__init__(*a,**kw);self.tabs=[]
    def add(self,child,**kw):self.tabs.append((kw['text'],child))

class Table(Node):
    def __init__(self,*a,columns=(),**kw):
        super().__init__(*a,**kw);self.columns=tuple(columns);self.headers={};self.widths={};self.rows={};self.picked=();self.callback=None
    def heading(self,key,**kw):self.headers[key]=kw.get('text',key)
    def column(self,key,**kw):self.widths[key]=kw.get('width',150)
    def insert(self,*a,iid,values,**kw):self.rows[str(iid)]=tuple(values)
    def delete(self,*ids):
        for k in ids:self.rows.pop(k,None)
        self.picked=tuple(k for k in self.picked if k in self.rows)
    def get_children(self):return tuple(self.rows)
    def selection(self):return self.picked
    def selection_set(self,*ids):self.picked=tuple(map(str,ids))
    def selection_remove(self,*ids):self.picked=tuple(k for k in self.picked if k not in ids)
    def bind(self,event,fn):
        if event=='<<TreeviewSelect>>':self.callback=fn

class Text(Node):
    def __init__(self,*a,**kw):super().__init__(*a,**kw);self.value=''
    def delete(self,*a):self.value=''
    def insert(self,index,value):self.value+=str(value)

class CaptureMap(Node):
    def __init__(self,parent,segments):super().__init__(parent);self.segments=segments;self.details=Var();self.marker=None;self.selected=None
    def select_function(self,*a):pass
    def paint(self,*a):pass

class Notices:
    @staticmethod
    def showwarning(title,text,**kw):raise ValueError(str(title)+'\n'+str(text))
    showerror=showwarning
    showinfo=showwarning
    @staticmethod
    def askyesno(*a,**kw):raise RuntimeError('Confirmation is handled by the native Qt window')

notifications=messagebox=Notices()
tk=SimpleNamespace(Toplevel=Node,Text=Text,StringVar=Var,END='end')
ttk=SimpleNamespace(Frame=Node,Label=Label,Button=Button,Notebook=Notebook,Panedwindow=Node,Treeview=Table,Scrollbar=Node,Entry=Node)
def prepare_refresh(tree):pass

def walk(node):
    for child in node.children:
        yield child
        yield from walk(child)

@dataclass(frozen=True)
class Record:
    key: str
    values: tuple
    details: str
    children: tuple
    note: str

@dataclass(frozen=True)
class Page:
    title: str
    labels: tuple
    headers: tuple
    widths: tuple
    records: tuple
    child_headers: tuple
    child_widths: tuple
    wrap: bool
    initial: str | None
    segments: tuple=()
    action: bool=False

@dataclass(frozen=True)
class ReportPages:
    pages: tuple


def capture_page(title,node,partial_modules=False):
    nodes=list(walk(node));tables=[n for n in nodes if isinstance(n,Table)]
    texts=[n for n in nodes if isinstance(n,Text)]
    if not 1<=len(tables)<=2 or len(texts)>1:raise ValueError('Unexpected report layout')
    table=tables[0];child=tables[1] if len(tables)==2 else None;txt=texts[0] if texts else None
    labels=tuple(str(n.options.get('text','')) for n in nodes if isinstance(n,Label) and 'textvariable' not in n.options and n.options.get('text'))
    variables=[n.options['textvariable'] for n in nodes if isinstance(n,Label) and 'textvariable' in n.options]
    chart=next((n for n in nodes if isinstance(n,CaptureMap)),None)
    initial=table.picked[0] if table.picked else None
    records=[]
    for key,values in table.rows.items():
        table.selection_set(key)
        if txt:txt.value=''
        if child:child.rows.clear()
        if table.callback:
            try:table.callback()
            except (OSError,ValueError) as exc:
                if not partial_modules or txt is None:raise
                txt.value='Подробный отчёт модуля недоступен: '+str(exc)
        records.append(Record(key,values,txt.value if txt else '',tuple(child.rows.values()) if child else (), '\n'.join(str(v.get()) for v in variables)))
    headers=lambda t:tuple(t.headers.get(c,c) for c in t.columns) if t else ()
    widths=lambda t:tuple(t.widths.get(c,150) for c in t.columns) if t else ()
    if any(len(r.values)!=len(table.columns) or (child and any(len(c)!=len(child.columns) for c in r.children)) for r in records):
        raise ValueError('Несовместимые столбцы отчёта')
    return Page(title,labels,headers(table),widths(table),tuple(records),headers(child),widths(child),bool(txt and txt.options.get('wrap')=='word'),initial,tuple(chart.segments) if chart else (),any(isinstance(n,Button) for n in nodes))


def capture(view,folder,*,partial_modules=False):
    root=Node();view(root,folder)
    if len(root.children)!=1:raise ValueError('Не удалось сформировать окно отчёта')
    win=root.children[0];book=next((n for n in walk(win) if isinstance(n,Notebook)),None)
    return ReportPages(tuple(capture_page(title,node,partial_modules) for title,node in book.tabs) if book else (capture_page('',win,partial_modules),))
