"""Native Qt page layouts for the remaining report projections."""
from PySide6.QtCore import Qt,QTimer,QItemSelectionModel
from PySide6.QtWidgets import QWidget,QVBoxLayout,QHBoxLayout,QSplitter,QTabWidget
from app.ui.qt_dialogs import QMessageBox
from app.ui.qt_ui.components import label,button
from app.ui.qt_local_map import QtLocalMap
from app.ui.shared.local_alignment_chart import number
from app.ui.qt_report_extra_data import manual_boundary
from app.analysis.auto_location import persist_manual_overrides

class ExtraPage(QWidget):
    def __init__(self,page,saved,owner,table_cls,text_cls):
        super().__init__();self.page=page;self.saved=saved;self.owner=owner;self.chart=None;self.from_chart=False
        lay=QVBoxLayout(self);lay.setContentsMargins(0,0,0,0);lay.setSpacing(5)
        for text in page.labels:lay.addWidget(label(text,'muted',True))
        split=QSplitter(Qt.Orientation.Vertical);split.setChildrenCollapsible(False);lay.addWidget(split,1)
        if page.segments:
            self.chart=QtLocalMap(page.segments,self.pick_segment);split.addWidget(self.chart)
        self.top=table_cls(page.headers)
        for i,w in enumerate(page.widths):self.top.table.setColumnWidth(i,w)
        split.addWidget(self.top)
        self.bottom=None;self.detail=None;self.note=None
        if page.child_headers:
            self.bottom=table_cls(page.child_headers)
            for i,w in enumerate(page.child_widths):self.bottom.table.setColumnWidth(i,w)
            split.addWidget(self.bottom);self.note=label('Выбери функцию для просмотра кандидатов.','muted',True);lay.addWidget(self.note)
        else:
            self.detail=text_cls();self.detail.setLineWrapMode(text_cls.LineWrapMode.WidgetWidth if page.wrap else text_cls.LineWrapMode.NoWrap);split.addWidget(self.detail)
        for i in range(split.count()):split.setStretchFactor(i,3 if i==split.count()-1 else 2)
        if page.action:
            bar=QHBoxLayout();bar.addStretch();bar.addWidget(button('Подтвердить выбранный исходный RVA как INSIDE_FUNCTION',self.confirm));lay.addLayout(bar)
        self.timer=QTimer(self);self.timer.setSingleShot(True);self.timer.timeout.connect(self.selection)
        self.top.table.selectionModel().selectionChanged.connect(self.schedule);self.top.table.selectionModel().currentChanged.connect(self.schedule);self.top.model.modelReset.connect(self.schedule)
        self.top.set_rows([(r,r.values) for r in page.records])
        if page.initial is not None:
            for i,(r,_) in enumerate(self.top.model.rows):
                if r.key==page.initial:self.top.table.selectRow(i);break
        self.selection()
    def schedule(self,*_):self.timer.start(0)
    def selection(self):
        r=self.top.selected_record()
        if self.detail is not None:self.detail.setPlainText(r.details if r is not None else '')
        if self.bottom is not None:
            self.bottom.set_rows([(object(),x) for x in r.children] if r is not None else []);self.note.setText(r.note if r is not None else 'Выбери функцию для просмотра кандидатов.')
        if self.chart is not None and r is not None and not self.from_chart:
            try:self.chart.select_function(number(r.values[1]),number(r.values[3]))
            except (ValueError,TypeError,IndexError):self.chart.marker=None;self.chart.selected=None;self.chart.details.set('Для выбранной функции нет прогноза смещения.');self.chart.paint()
    def pick_segment(self,seg):
        choices=[]
        for i,(r,_) in enumerate(self.top.model.rows):
            try:a,d=number(r.values[1]),number(r.values[3])
            except (ValueError,TypeError,IndexError):continue
            if seg.start<=a<=seg.end and d==seg.delta:choices.append((abs(a-(seg.start+seg.end)/2),i))
        self.from_chart=True
        try:
            if choices:
                i=min(choices)[1];self.top.table.selectRow(i);idx=self.top.model.index(i,0);self.top.table.setCurrentIndex(idx);self.top.table.scrollTo(idx)
            else:self.top.table.clearSelection();self.chart.details.set(self.chart.describe(seg)+' | Нет подходящей видимой функции в таблице')
            self.timer.stop();self.selection()
        finally:self.from_chart=False
    def confirm(self):
        r=self.top.selected_record()
        if r is None:QMessageBox.information(self,'Выбери запись','Сначала выбери строку в таблице.');return
        if getattr(self.owner,'is_busy',lambda:False)():QMessageBox.warning(self,'Ручная проверка границы','Дождись завершения текущей операции.');return
        try:
            path,sha,refs,row=manual_boundary(self.saved.folder,r.key)
            if sha!=self.saved.documents[0].get('known_sha256') or (str(row['section']),str(row['name']),str(row['source_rva']))!=tuple(str(x) for x in r.values[:3]):raise ValueError('Отчёт изменился. Открой его заново.')
            msg=f"Ты действительно проверил, что {row['name']} ({row['source_rva']}) является адресом ВНУТРИ функции?\n\nРучная подсказка будет сохранена по SHA-256 исходной DLL и применится при следующем анализе.\nФайл: {path.resolve()}"
            if path.exists():msg+='\nФайл уже существует; уточнения будут обновлены.'
            if QMessageBox.question(self,'Ручная проверка границы',msg,QMessageBox.StandardButton.Yes|QMessageBox.StandardButton.No,QMessageBox.StandardButton.No)!=QMessageBox.StandardButton.Yes:return
            if getattr(self.owner,'is_busy',lambda:False)() or manual_boundary(self.saved.folder,r.key)!=(path,sha,refs,row):raise ValueError('Данные изменились или началась операция. Повтори проверку.')
            persist_manual_overrides(path,sha,refs,{row['section']:'INSIDE_FUNCTION'})
            QMessageBox.information(self,'Сохранено',f'Уточнение сохранено в {path.resolve()}.\nПовтори анализ для его применения.')
        except Exception as exc:QMessageBox.warning(self,'Ошибка записи',str(exc))

def add_pages(lay,projection,saved,owner,table_cls,text_cls):
    pages=[ExtraPage(p,saved,owner,table_cls,text_cls) for p in projection.pages]
    if len(pages)==1:lay.addWidget(pages[0],1)
    else:
        tabs=QTabWidget()
        for p in pages:tabs.addTab(p,p.page.title)
        lay.addWidget(tabs,1)
    return pages
