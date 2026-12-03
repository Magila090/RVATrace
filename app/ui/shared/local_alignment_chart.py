"""Toolkit-independent graph math and rendering protocol used by Qt."""
from dataclasses import dataclass
import math


def signed_hex(value):
    return ('-' if value < 0 else '+' if value > 0 else '') + f'0x{abs(value):X}'


def number(value):
    if isinstance(value, int):
        return value
    return int(str(value).strip().replace('−', '-'), 16)


@dataclass(frozen=True)
class Segment:
    start: int
    end: int
    delta: int
    anchors: object
    byte_anchors: object
    index: int


def parse_segments(rows):
    segments = []
    for i, row in enumerate(rows):
        try:
            a, b, d = (number(row[k]) for k in ('first_source_rva', 'last_source_rva', 'delta'))
            if a < 0 or b < a:
                continue
            segments.append(Segment(a, b, d, row.get('anchor_count', '—'), row.get('byte_anchors', '—'), i))
        except (KeyError, ValueError, TypeError):
            continue
    return sorted(segments, key=lambda s: (s.start, s.end, s.index))


class Axis:
    def __init__(self, lo, hi):
        self.lo = float(lo)
        self.hi = float(max(lo+1, hi))
        self.reset()

    def reset(self):
        self.start, self.span = self.lo, self.hi-self.lo

    def move(self, start):
        self.start = min(max(start, self.lo), self.hi-self.span)

    def zoom(self, factor, at=.5):
        focus = self.start + self.span*at
        self.span = min(self.hi-self.lo, max(1., self.span*factor))
        self.move(focus-self.span*at)

    def fractions(self):
        length = self.hi-self.lo
        return ((self.start-self.lo)/length, (self.start+self.span-self.lo)/length)

    def scroll(self, *args, reverse=False):
        if args[0] == 'moveto':
            fraction = float(args[1])
            if reverse:
                fraction = 1-fraction-self.span/(self.hi-self.lo)
            self.move(self.lo+fraction*(self.hi-self.lo))
        elif args[0] == 'scroll':
            step = self.span*(.85 if args[2]=='pages' else .08)
            self.move(self.start+int(args[1])*step*(-1 if reverse else 1))

    def reveal(self, value):
        if not self.start <= value <= self.start+self.span:
            self.move(value-self.span/2)


class LocalMap:

    def bounds(self):
        return 104, 12, max(105,self.canvas.winfo_width()-16), max(13,self.canvas.winfo_height()-32)

    def zoom(self, axis, factor, at=.5):
        getattr(self,axis).zoom(factor,at);self.paint()

    def reset(self):
        self.x.reset();self.y.reset();self.paint()

    def scroll_x(self,*args):
        self.x.scroll(*args);self.paint()

    def scroll_y(self,*args):
        self.y.scroll(*args,reverse=True);self.paint()

    def wheel(self,event):
        direction = 1 if getattr(event,'num',None)==4 or getattr(event,'delta',0)>0 else -1
        ctrl, shift = bool(event.state&4), bool(event.state&1)
        l,t,r,b=self.bounds()
        if ctrl:
            axis='y' if shift else 'x'
            at=(b-event.y)/(b-t) if shift else (event.x-l)/(r-l)
            self.zoom(axis, .75 if direction>0 else 1/.75, max(0,min(1,at)))
        else:
            axis=self.x if shift else self.y
            axis.move(axis.start+direction*axis.span*.12*(1 if not shift else -1));self.paint()
        return 'break'

    def press(self,event):
        self.canvas.focus_set();self.drag=(event.x,event.y,self.x.start,self.y.start);self.moved=False

    def pan(self,event):
        if self.drag is None:return
        px,py,x,y=self.drag;l,t,r,b=self.bounds()
        if abs(event.x-px)+abs(event.y-py)>4:self.moved=True
        if self.moved:
            self.x.move(x-(event.x-px)*self.x.span/(r-l))
            self.y.move(y+(event.y-py)*self.y.span/(b-t));self.paint()

    def release(self,event):
        if not self.moved:
            seg=self.nearest(event.x,event.y)
            if seg is not None:self.select_segment(seg,notify=True)
        self.drag=None

    def nearest(self,x,y):
        l,t,r,b=self.bounds()
        if not (l<=x<=r and t<=y<=b):return None
        choices=[]
        for xa,xb,yy,seg in self.hit:
            d=math.hypot(max(xa-x,0,x-xb),y-yy)
            if d<=8:choices.append((d,seg.index,seg))
        return min(choices)[2] if choices else None

    @staticmethod
    def describe(seg):
        return f'0x{seg.start:X} – 0x{seg.end:X} | Сдвиг: {signed_hex(seg.delta)} | Опоры: {seg.anchors} (байтовые: {seg.byte_anchors})'

    def motion(self,event):
        seg=self.nearest(event.x,event.y)
        self.hover.set(self.describe(seg) if seg else '')

    def go_segment(self):
        try:i=int(self.segment_number.get())-1
        except ValueError:i=-1
        if not 0<=i<len(self.segments):
            self.hover.set(f'Введите номер от 1 до {len(self.segments)}.');return
        self.hover.set('');self.select_segment(self.segments[i],notify=True);self.reveal_selected()

    def step_segment(self,direction):
        if self.selected is None:i=0 if direction>0 else len(self.segments)-1
        else:i=min(len(self.segments)-1,max(0,self.positions[self.selected.index]+direction))
        self.segment_number.set(str(i+1));self.go_segment()

    def select_segment(self,seg,notify=False):
        self.selected=seg;self.marker=None;self.segment_number.set(str(self.positions[seg.index]+1));self.details.set(self.describe(seg));self.paint()
        if notify and self.on_pick:self.on_pick(seg)

    def select_function(self,rva,delta):
        self.marker=(rva,delta)
        matches=[s for s in self.segments if s.start<=rva<=s.end and s.delta==delta]
        self.selected=matches[0] if matches else None
        if self.selected:self.segment_number.set(str(self.positions[self.selected.index]+1))
        self.details.set(f'Прогноз функции: 0x{rva:X} | {signed_hex(delta)}'+(' | '+self.describe(self.selected) if self.selected else ' | Нет совпадающего сегмента VT'))
        if not (self.x.lo<=rva<=self.x.hi and self.y.lo<=delta<=self.y.hi):
            self.details.set(self.details.get()+' | За пределами диапазона карты VT')
        self.reveal_selected()

    def reveal_selected(self):
        if self.marker is not None:a,d=self.marker
        elif self.selected is not None:a,d=(self.selected.start+self.selected.end)/2,self.selected.delta
        else:return
        self.x.reveal(a);self.y.reveal(d);self.paint()

    def paint(self,event=None):
        c=self.canvas;c.delete('all');self.hit=[];l,t,r,b=self.bounds()
        def xx(v):return l+(v-self.x.start)/self.x.span*(r-l)
        def yy(v):return b-(v-self.y.start)/self.y.span*(b-t)
        c.create_rectangle(l,t,r,b,outline='#cbd5e1')
        for i in range(6):
            val=round(self.y.start+self.y.span*i/5);y=yy(val)
            if t-1<=y<=b+1 and (val!=0):
                c.create_line(l,y,r,y,fill='#e2e8f0');c.create_text(l-6,y,text=signed_hex(val),anchor='e',fill='#334155')
        if self.y.start<=0<=self.y.start+self.y.span:
            c.create_line(l,yy(0),r,yy(0),fill='#64748b',width=2);c.create_text(l-6,yy(0),text='0x0',anchor='e',fill='#334155')
        for i in range(5):
            val=round(self.x.start+self.x.span*i/4);x=xx(val)
            if not l-1<=x<=r+1:continue
            c.create_line(x,t,x,b,fill='#e2e8f0');c.create_text(x,b+12,text=f'0x{val:X}',anchor='w' if i==0 else 'e' if i==4 else 'center',fill='#334155')
        for s in self.segments:
            if s.end<self.x.start or s.start>self.x.start+self.x.span or not self.y.start<=s.delta<=self.y.start+self.y.span:continue
            xa=max(l,min(r-2,xx(s.start)));xb=min(r,max(xa+2,xx(s.end)));y=yy(s.delta)
            c.create_line(xa,y,xb,y,fill='#d97706' if s.delta<0 else '#64748b' if s.delta==0 else '#2563eb',width=5 if s==self.selected else 3,capstyle='round')
            if s==self.selected:c.create_oval(xa-3,y-3,xa+3,y+3,outline='#111827',width=2)
            self.hit.append((xa,xb,y,s))
        if self.marker:
            a,d=self.marker
            if self.x.start<=a<=self.x.start+self.x.span and self.y.start<=d<=self.y.start+self.y.span:
                x,y=xx(a),yy(d);c.create_line(x,t,x,b,fill='#7c3aed',dash=(3,3));c.create_oval(x-4,y-4,x+4,y+4,outline='#7c3aed',width=2)
        self.hbar.set(*self.x.fractions());f1,f2=self.y.fractions();self.vbar.set(1-f2,1-f1)
        self.status.set(f'В области: {len(self.hit)} / {len(self.segments)}')
