"""Qt results browser with staged native report viewers."""
from pathlib import Path
from queue import Queue, Empty
from threading import Thread
from PySide6.QtCore import QTimer, QEvent, Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QWidget, QGridLayout, QHBoxLayout, QSizePolicy, QFileDialog
from app.ui.qt_dialogs import QMessageBox
from app.ui.qt_ui.components import button, label, card, column, scroll_page, Disclosure
from app.ui.qt_paths import PathEdit
from app.ui.qt_results_tools import REPORT_GROUPS, SPECS, snapshot, report_name, report_tip, page_status, EMPTY_PAIR_TITLE, EMPTY_PAIR_SUMMARY
from app.ui.qt_report_data import SUPPORTED
from app.ui.qt_report_windows import ReportLoader


class ResultsPage(QWidget):
    def __init__(self, owner):
        super().__init__(owner); self.owner=owner
        self.loader=ReportLoader(owner)
        self.folder=None; self.data=None; self.pending=None; self.worker=None
        self.generation=0; self.events=Queue(); self.layout_key=None
        self.cards=[]; self.groups=[]; self.buttons=[]; self.indicators=[]; self.pair_tools=[]
        self.scroll,lay=scroll_page(0); outer=column(self,0,0); outer.addWidget(self.scroll)
        lay.addWidget(label('Результаты','title'))
        w,c=card('Папка результатов'); self.path=PathEdit('','dir',owner.base_dir);self.path.setReadOnly(True);self.path.setClearButtonEnabled(False);self.path.setPlaceholderText('Папка результатов не выбрана')
        c.addWidget(self.path)
        self.choose_button=button('Выбрать папку отчётов…',self.choose,icon='folder');self.open_button=button('Открыть выбранную папку',self.open_selected,icon='folder');self.refresh_button=button('Обновить отчёты',self.refresh,icon='refresh')
        # Two compact rows remain usable at the minimum window width.
        toolgrid=QGridLayout();toolgrid.addWidget(self.choose_button,0,0);toolgrid.addWidget(self.open_button,0,1);toolgrid.addWidget(self.refresh_button,1,0);toolgrid.setColumnStretch(2,1);c.addLayout(toolgrid)
        self.status=label(page_status(False,0),'muted',True);c.addWidget(self.status);lay.addWidget(w)
        self.host=QWidget();self.grid=QGridLayout(self.host);self.grid.setContentsMargins(0,0,0,0);self.grid.setSpacing(10);lay.addWidget(self.host);lay.addStretch()
        for index in range(2):
            frame,cl=card();frame.setSizePolicy(QSizePolicy.Policy.Expanding,QSizePolicy.Policy.Maximum)
            heading=label(EMPTY_PAIR_TITLE,'section',True);summary=label(EMPTY_PAIR_SUMMARY,'muted',True)
            cl.addWidget(heading);cl.addWidget(summary)
            pair_tool=button('Открыть папку пары',lambda checked=False,i=index:self.open_pair(i),icon='folder');cl.addWidget(pair_tool);self.pair_tools.append(pair_tool)
            self.groups.append([]);self.buttons.append([]);self.indicators.append([])
            for name,specs in REPORT_GROUPS:
                content=QWidget();inner=column(content,8,5)
                for spec in specs:
                    b=button(report_name(spec.files),lambda checked=False,i=index,sp=spec:self.open_report(i,sp),role='report');b.setEnabled(False);b.setSizePolicy(QSizePolicy.Policy.Ignored,QSizePolicy.Policy.Fixed);b.setMinimumWidth(140)
                    indicator=label('—','muted');indicator.setMinimumWidth(65)
                    item=QWidget();line=QHBoxLayout(item);line.setContentsMargins(0,0,0,0);line.addWidget(b,1);line.addWidget(indicator);inner.addWidget(item)
                    tip=report_name(spec.files)+'\n'+report_tip(spec.files)+'\n\nВыбери папку результатов.';item.setToolTip(tip);b.setToolTip(tip);indicator.setToolTip(tip)
                    self.buttons[index].append(b);self.indicators[index].append((indicator,item))
                disclosure=Disclosure(name,content,count=len(specs));cl.addWidget(disclosure);self.groups[index].append(disclosure)
            self.cards.append((frame,heading,summary))
        self.scroll.viewport().installEventFilter(self)
        self.timer=QTimer(self);self.timer.setInterval(50);self.timer.timeout.connect(self.poll)
        self.relayout();self.update_controls()

    def eventFilter(self,obj,event):
        if obj is self.scroll.viewport() and event.type()==QEvent.Type.Resize:self.relayout()
        return super().eventFilter(obj,event)

    def relayout(self):
        double=bool(self.data and self.data.double);wide=double and self.scroll.viewport().width()>=960
        key=(double,wide)
        if self.layout_key==key:return
        self.layout_key=key
        for frame,*_ in self.cards:self.grid.removeWidget(frame)
        self.grid.setColumnStretch(0,1);self.grid.setColumnStretch(1,1 if wide else 0)
        for i,(frame,*_) in enumerate(self.cards):
            visible=i==0 or double;frame.setVisible(visible);self.pair_tools[i].setVisible(double)
            if visible:self.grid.addWidget(frame,0 if wide else i,i if wide else 0,Qt.AlignmentFlag.AlignTop)

    def choose(self):
        if self.owner.is_busy():return
        start=str(self.folder or self.owner.fields['single_results_base'].absolute() or self.owner.base_dir)
        if not Path(start).is_dir():start=str(self.owner.base_dir)
        chosen=QFileDialog.getExistingDirectory(self,'Выбрать папку отчётов',start)
        if chosen:self.set_folder(chosen,interactive=True)

    def set_folder(self,folder,double=None,*,allocated=False,interactive=False):
        if not folder:return
        self.generation+=1;self.pending=(self.generation,folder,double,allocated,interactive)
        self.status.setText('Читаю сохранённые отчёты…');self.start_pending();self.update_controls()

    def start_pending(self):
        if self.worker is not None or self.pending is None:return
        gen,folder,double,allocated,interactive=self.pending;self.pending=None
        def work():
            try:self.events.put((gen,snapshot(folder,double,allocated=allocated),None,interactive))
            except Exception as exc:self.events.put((gen,None,str(exc),interactive))
        self.worker=Thread(target=work,name='DLL-Analyzer-results',daemon=True);self.worker.start();self.timer.start()

    def poll(self):
        try:gen,data,error,interactive=self.events.get_nowait()
        except Empty:return
        self.worker=None
        if gen==self.generation:
            if error:
                self.status.setText('Не удалось прочитать папку: '+error)
                if interactive:QMessageBox.warning(self,'Папка результатов',error)
            else:self.apply_snapshot(data)
        self.start_pending()
        if self.worker is None:self.timer.stop()
        self.update_controls()

    def apply_snapshot(self,data):
        was_single=self.data is not None and not self.data.double
        if was_single and data.double:
            for a,b in zip(*self.groups):b.header.setChecked(a.header.isChecked())
        self.data=data;self.folder=data.folder;self.path.setText(str(data.folder))
        self.status.setText(page_status(data.double,sum(ok for p in data.pairs for ok,_ in p.availability)))
        for i,pair in enumerate(data.pairs):
            _,heading,summary=self.cards[i];heading.setText(pair.title);summary.setText(pair.summary)
            for b,(indicator,item),(ok,reason),spec in zip(self.buttons[i],self.indicators[i],pair.availability,(s for _,specs in REPORT_GROUPS for s in specs)):
                indicator.setText('Есть файл' if ok else 'Нет файла')
                tip=report_name(spec.files)+'\n'+report_tip(spec.files)+'\n\n'+reason+('\nОкно отчёта ещё не перенесено в Qt.' if spec.files not in SUPPORTED else '')
                for widget in (b,indicator,item):widget.setToolTip(tip)
        self.relayout();self.update_controls()

    def refresh(self):
        if self.folder and not self.owner.is_busy():self.set_folder(self.folder)

    def update_controls(self):
        busy=self.owner.is_busy();loading=self.worker is not None
        self.choose_button.setEnabled(not busy);self.refresh_button.setEnabled(not busy and not loading and self.folder is not None)
        self.open_button.setEnabled(not busy and self.folder is not None)
        for i,buttons in enumerate(self.buttons):
            for b,spec,flag in zip(buttons,SPECS,self.data.pairs[i].availability if self.data and i<len(self.data.pairs) else [(False,'')]*len(SPECS)):
                b.setEnabled(not busy and not loading and flag[0] and spec.files in SUPPORTED)
        for i,b in enumerate(self.pair_tools):b.setEnabled(not busy and self.data is not None and i<len(self.data.pairs) and self.data.pairs[i].exists)

    def open_report(self,index,spec):
        if self.owner.is_busy() or self.worker is not None or not self.data or index>=len(self.data.pairs):return
        self.loader.open(self.data.pairs[index].path,spec)

    def open_path(self,path):
        if self.owner.is_busy():return
        if not path or not Path(path).is_dir():QMessageBox.warning(self,'Папка результатов','Папка не найдена');return
        if not QDesktopServices.openUrl(QUrl.fromLocalFile(str(path))):QMessageBox.warning(self,'Папка результатов','Не удалось открыть папку')

    def open_selected(self):self.open_path(self.folder)
    def open_pair(self,index):
        if self.data and index<len(self.data.pairs):self.open_path(self.data.pairs[index].path)
