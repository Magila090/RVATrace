"""Qt rendering of the original signed local-displacement map and navigation."""
from app.ui.qt_widgets import LocalLineEdit
from app.ui.qt_theme import current_theme
from app.ui.qt_theme_data import graph_color
from types import SimpleNamespace
from PySide6.QtCore import Qt, QPointF, QRectF, QSignalBlocker
from PySide6.QtGui import QPainter,QPen,QColor
from PySide6.QtWidgets import QWidget,QVBoxLayout,QHBoxLayout,QGridLayout,QLabel,QLineEdit,QPushButton,QScrollBar
from app.ui.shared.local_alignment_chart import LocalMap,Axis

class Value:
    def __init__(self,widget):self.widget=widget
    def get(self):return self.widget.text()
    def set(self,text):self.widget.setText(str(text))

class Bar(QScrollBar):
    def __init__(self,orientation,callback):
        super().__init__(orientation);self.setRange(0,10000);self.valueChanged.connect(lambda v:callback('moveto',v/10000))
    def set(self,a,b):
        with QSignalBlocker(self):
            self.setRange(0,max(0,round((1-b+a)*10000)));self.setPageStep(max(1,round((b-a)*10000)));self.setValue(round(a*10000))

class Canvas(QWidget):
    def __init__(self,chart):
        super().__init__();self.chart=chart;self.setProperty('themeCanvas',True);self.setMinimumHeight(170);self.setMouseTracking(True);self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
    def winfo_width(self):return self.width()
    def winfo_height(self):return self.height()
    def focus_set(self):self.setFocus()
    def delete(self,*a):pass
    def pen(self,color,width=1,dash=None):
        p=QPen(QColor(graph_color(color,current_theme())),width);p.setCapStyle(Qt.PenCapStyle.RoundCap)
        if dash:p.setStyle(Qt.PenStyle.DashLine)
        self.painter.setPen(p);self.painter.setBrush(Qt.BrushStyle.NoBrush)
    def create_line(self,x,y,a,b,fill,width=1,dash=None,**kw):
        self.pen(fill,width,dash);self.painter.drawLine(QPointF(x,y),QPointF(a,b))
    def create_rectangle(self,x,y,a,b,outline,width=1):
        self.pen(outline,width);self.painter.drawRect(QRectF(x,y,a-x,b-y))
    def create_oval(self,x,y,a,b,outline,width=1):
        self.pen(outline,width);self.painter.drawEllipse(QRectF(x,y,a-x,b-y))
    def create_text(self,x,y,text,anchor,fill):
        self.pen(fill);fm=self.painter.fontMetrics();w=fm.horizontalAdvance(text);left=x-w if anchor=='e' else x if anchor=='w' else x-w/2
        self.painter.drawText(QPointF(left,y+(fm.ascent()-fm.descent())/2),text)
    def paintEvent(self,event):
        self.painter=QPainter(self)
        try:
            self.painter.fillRect(self.rect(),QColor(graph_color('#f8fafc',current_theme())));self.painter.setRenderHint(QPainter.RenderHint.Antialiasing);LocalMap.paint(self.chart)
        finally:self.painter.end();self.painter=None
    def translate(self,event):
        p=event.position();m=event.modifiers();state=(4 if m & Qt.KeyboardModifier.ControlModifier else 0)|(1 if m & Qt.KeyboardModifier.ShiftModifier else 0)
        return SimpleNamespace(x=p.x(),y=p.y(),state=state,delta=event.angleDelta().y() if hasattr(event,'angleDelta') else 0)
    def mousePressEvent(self,event):
        if event.button()==Qt.MouseButton.LeftButton:self.chart.press(self.translate(event));event.accept()
    def mouseMoveEvent(self,event):
        e=self.translate(event)
        if event.buttons() & Qt.MouseButton.LeftButton:self.chart.pan(e)
        else:self.chart.motion(e)
    def mouseReleaseEvent(self,event):
        if event.button()==Qt.MouseButton.LeftButton:self.chart.release(self.translate(event))
    def wheelEvent(self,event):self.chart.wheel(self.translate(event));event.accept()
    def leaveEvent(self,event):self.chart.hover.set('')

class QtLocalMap(QWidget):
    # Reuse exact tested axis/selection logic from the old graph. Only the canvas is new.
    bounds=LocalMap.bounds;zoom=LocalMap.zoom;reset=LocalMap.reset;scroll_x=LocalMap.scroll_x;scroll_y=LocalMap.scroll_y
    wheel=LocalMap.wheel;press=LocalMap.press;pan=LocalMap.pan;release=LocalMap.release;nearest=LocalMap.nearest;describe=staticmethod(LocalMap.describe)
    motion=LocalMap.motion;go_segment=LocalMap.go_segment;step_segment=LocalMap.step_segment;select_segment=LocalMap.select_segment;select_function=LocalMap.select_function;reveal_selected=LocalMap.reveal_selected
    def __init__(self,segments,on_pick=None):
        super().__init__();self.segments=segments;self.on_pick=on_pick;self.positions={s.index:i for i,s in enumerate(segments)};self.selected=None;self.marker=None;self.drag=None;self.moved=False;self.hit=[]
        self.x=Axis(min(s.start for s in segments),max(s.end for s in segments));lo=min(0,min(s.delta for s in segments));hi=max(0,max(s.delta for s in segments));pad=max(1,(hi-lo)*.04);self.y=Axis(lo-pad,hi+pad)
        lay=QVBoxLayout(self);lay.setContentsMargins(0,0,0,0);lay.setSpacing(3)
        def btn(bar,name,fn):b=QPushButton(name);b.clicked.connect(fn);bar.addWidget(b)
        bar=QHBoxLayout();lay.addLayout(bar)
        for name,fn in [('X −',lambda:self.zoom('x',1.6)),('X +',lambda:self.zoom('x',.625)),('Y −',lambda:self.zoom('y',1.6)),('Y +',lambda:self.zoom('y',.625)),('Показать всё',self.reset),('К выбранному',self.reveal_selected)]:btn(bar,name,fn)
        status=QLabel();self.status=Value(status);bar.addWidget(status);bar.addStretch()
        nav=QHBoxLayout();lay.addLayout(nav);btn(nav,'◀',lambda:self.step_segment(-1));entry=LocalLineEdit('1');entry.setMaximumWidth(80);self.segment_number=Value(entry);nav.addWidget(entry);nav.addWidget(QLabel(f'/ {len(segments)}'));btn(nav,'Перейти',self.go_segment);btn(nav,'▶',lambda:self.step_segment(1));nav.addStretch();entry.returnPressed.connect(self.go_segment)
        body=QGridLayout();lay.addLayout(body,1);self.canvas=Canvas(self);self.vbar=Bar(Qt.Orientation.Vertical,self.scroll_y);self.hbar=Bar(Qt.Orientation.Horizontal,self.scroll_x);body.addWidget(self.canvas,0,0);body.addWidget(self.vbar,0,1);body.addWidget(self.hbar,1,0);body.setRowStretch(0,1);body.setColumnStretch(0,1)
        details=QLabel('Выберите сегмент на карте. Опоры VT предварительные.');details.setWordWrap(True);hover=QLabel();hover.setWordWrap(True);self.details=Value(details);self.hover=Value(hover);lay.addWidget(details);lay.addWidget(hover);hint=QLabel('Колесо — вертикально; Shift — горизонтально; Ctrl — масштаб X; Ctrl+Shift — масштаб Y; перетаскивание — обе оси.');hint.setWordWrap(True);lay.addWidget(hint)
    def paint(self,*a):self.canvas.update()
