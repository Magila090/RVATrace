"""Native diagnostic page, independent folder selection and worker-only preflight."""
from pathlib import Path
from queue import Queue,Empty
from threading import Thread
from time import monotonic
import sys
from PySide6.QtCore import Qt,QTimer,QEvent,QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (QWidget,QGridLayout,QHBoxLayout,QVBoxLayout,QSizePolicy,QFileDialog,QDialog,QRadioButton,QCheckBox,QButtonGroup,QProgressBar)
from app.ui.qt_dialogs import QMessageBox, exec_centered
from app.ui.qt_ui.components import button,label,card,column,scroll_page,Disclosure
from app.ui.qt_paths import PathEdit
from app.ui.qt_results_tools import page_status, EMPTY_PAIR_TITLE, EMPTY_PAIR_SUMMARY
from app.ui.qt_diagnostic_tools import GROUPS,COMBINED,scan,DiagnosticOperation,report_spec
from app.diagnostics.diagnostic_launch import mode_availability,overwrite_message
from app.ui.shared.display_text import display_log,display_stage,display_text
from app.ui.shared.ui_catalog import diagnostic_tip,diagnostic_name,report_name
from app.reports.report_layout import report_root
from app.ui.qt_manual_export import confirm_paths,open_manual

class DiagnosticsPage(QWidget):
    def __init__(self,owner):
        super().__init__(owner);self.owner=owner;self.folder=None;self.data=();self.generation=0;self.worker=None;self.pending=None;self.events=Queue();self.layout_key=None;self.operation=None;self.terminal=None;self.close_pending=False;self.started=0
        outer=column(self,0,0);self.scroll,lay=scroll_page(0);outer.addWidget(self.scroll);lay.addWidget(label('Диагностика','title'))
        w,c=card('Папка результатов');self.path=PathEdit('','dir',owner.base_dir);self.path.setReadOnly(True);self.path.setClearButtonEnabled(False);self.path.setPlaceholderText('Папка результатов не выбрана');c.addWidget(self.path)
        grid=QGridLayout();self.choose_button=button('Выбрать папку отчётов…',self.choose,icon='folder');self.open_button=button('Открыть выбранную папку',lambda:self.open_path(self.folder),icon='folder');self.refresh_button=button('Обновить диагностику',self.refresh,icon='refresh');grid.addWidget(self.choose_button,0,0);grid.addWidget(self.open_button,0,1);grid.addWidget(self.refresh_button,1,0);grid.setColumnStretch(2,1);c.addLayout(grid)
        self.status=label(page_status(False,0,diagnostics=True),'muted',True);c.addWidget(self.status);c.addWidget(label('Ручные проверки могут обновлять отчёты выбранной пары. Для важных результатов используй копию папки.','muted',True));lay.addWidget(w)
        self.operation_box,ol=card('Выполнение диагностики');self.operation_status=label('','section',True);self.operation_detail=label('','muted',True);ol.addWidget(self.operation_status);ol.addWidget(self.operation_detail);self.progress=QProgressBar();self.progress.setRange(0,0);self.progress.setTextVisible(False);ol.addWidget(self.progress)
        line=QHBoxLayout();self.stop_button=button('Остановить диагностику',self.stop,'danger','stop');line.addWidget(self.stop_button);line.addStretch();self.elapsed=label('','muted');line.addWidget(self.elapsed);ol.addLayout(line);lay.addWidget(self.operation_box);self.operation_box.hide()
        self.host=QWidget();self.grid=QGridLayout(self.host);self.grid.setContentsMargins(0,0,0,0);self.grid.setSpacing(10);lay.addWidget(self.host);lay.addStretch()
        self.cards=[];self.groups=[];self.buttons=[];self.notes=[];self.pair_tools=[]
        for i in range(2):
            frame,cl=card();frame.setSizePolicy(QSizePolicy.Policy.Expanding,QSizePolicy.Policy.Maximum);heading=label(EMPTY_PAIR_TITLE,'section',True);summary=label(EMPTY_PAIR_SUMMARY,'muted',True);cl.addWidget(heading);cl.addWidget(summary)
            tool=button('Открыть папку пары',lambda checked=False,i=i:self.open_pair(i),icon='folder');cl.addWidget(tool);self.pair_tools.append(tool);self.groups.append([]);self.buttons.append({})
            for name,actions in GROUPS:
                content=QWidget();inner=column(content,8,5)
                for key,title,_ in actions:
                    b=button(title,lambda checked=False,i=i,k=key:self.invoke(i,k),role='report');b.setEnabled(False);b.setMinimumWidth(140);b.setSizePolicy(QSizePolicy.Policy.Ignored,QSizePolicy.Policy.Fixed);inner.addWidget(b);self.buttons[i][key]=b;b.setToolTip(diagnostic_tip(key))
                    if key=='cache':note=label('Кэш ещё не проверен.','muted',True);inner.addWidget(note);self.notes.append(note)
                group=Disclosure(name,content,count=len(actions));cl.addWidget(group);self.groups[i].append(group)
            self.cards.append((frame,heading,summary))
        self.layout_timer=QTimer(self);self.layout_timer.setSingleShot(True);self.layout_timer.timeout.connect(self.relayout);self.scroll.viewport().installEventFilter(self)
        self.timer=QTimer(self);self.timer.setInterval(60);self.timer.timeout.connect(self.poll)
        self.refresh_delay=QTimer(self);self.refresh_delay.setSingleShot(True);self.refresh_delay.setInterval(180);self.refresh_delay.timeout.connect(self.refresh)
        self.relayout();self.update_controls()
    def inputs(self):
        settings=self.owner.snapshot();main=self.owner.main_snapshot();paths={}
        states=dict(self.owner.mode_states)
        states[self.owner.current_mode]={'folder':self.owner.output.text(),'historical':self.owner.historical,'snapshot':self.owner.run_snapshot}
        for mode,state in states.items():
            if not state.get('folder') or state.get('historical') or state.get('snapshot') is None:continue
            # Current-run extras are allowed only if the corresponding input snapshot still matches.
            old_settings,old_main=state['snapshot']
            if any(settings.get(k)!=v for k,v in old_settings.items()) or any(main.get(k)!=v for k,v in old_main.items()):continue
            root=Path(state['folder']);paths.update({s:str(root/s) for s in ('steamclient','steamui')} if mode else {'single':str(root)})
        return settings,main,self.owner.base_dir,paths,bool(self.owner.current_mode)
    def eventFilter(self,obj,event):
        if obj is self.scroll.viewport() and event.type()==QEvent.Type.Resize:self.layout_timer.start(0)
        return super().eventFilter(obj,event)
    def relayout(self):
        double=len(self.data)==2;wide=double and self.scroll.viewport().width()>=960;key=(double,wide)
        if key==self.layout_key:return
        self.layout_key=key
        for frame,*_ in self.cards:self.grid.removeWidget(frame)
        self.grid.setColumnStretch(0,1);self.grid.setColumnStretch(1,1 if wide else 0)
        for i,(frame,*_) in enumerate(self.cards):
            frame.setVisible(i==0 or double);self.pair_tools[i].setVisible(double)
            if i==0 or double:self.grid.addWidget(frame,0 if wide else i,i if wide else 0,Qt.AlignmentFlag.AlignTop)
    def choose(self):
        if self.owner.is_busy():return
        start=str(self.folder or self.owner.fields['single_results_base'].absolute() or self.owner.base_dir)
        chosen=QFileDialog.getExistingDirectory(self,'Выбрать папку диагностики',start)
        if chosen:self.set_folder(chosen,interactive=True)
    def set_folder(self,folder,double=None,*,allocated=False,interactive=False):
        self.generation+=1
        if allocated and self.owner.operation is not None:
            # A new folder is visible immediately, even before batch manifests exist.
            # No hashing or preflight while the analysis is still writing its outputs.
            self.pending=None;root=Path(folder).resolve();slots=('steamclient','steamui') if double else ('single',)
            self.apply_snapshot(root,tuple((slot,root/slot if double else root,slot if double else 'Одна пара DLL','Анализ выполняется…',{}) for slot in slots));self.status.setText('Анализ выполняется. Диагностика будет доступна после завершения.');return
        self.pending=(self.generation,folder,double,self.inputs(),allocated,interactive);self.status.setText('Проверяю требования инструментов…');self.start_pending();self.update_controls()
    def start_pending(self):
        if self.worker is not None or self.pending is None:return
        gen,folder,double,inputs,allocated,interactive=self.pending;self.pending=None
        def work():
            try:self.events.put((gen,scan(folder,double,inputs,allocated),None,interactive))
            except Exception as exc:self.events.put((gen,None,str(exc),interactive))
        self.worker=Thread(target=work,daemon=True,name='DLL-Analyzer-diagnostic-preflight');self.worker.start();self.timer.start()
    def refresh(self):
        if not self.owner.is_busy():self.set_folder(self.folder)
    def reset_notes(self,*_):
        if not self.owner.is_busy():
            for n in self.notes:n.setText('Кэш ещё не проверен для текущих параметров.')
            if self.owner.tabs.currentWidget() is self:self.refresh_delay.start()
    def activate(self,*_):
        if self.owner.tabs.currentWidget() is self and not self.owner.is_busy():self.refresh_delay.start()
    def apply_snapshot(self,root,data):
        if len(self.data)==1 and len(data)==2:
            for a,b in zip(*self.groups):b.header.setChecked(a.header.isChecked())
        if root!=self.folder or [p[:2] for p in self.data]!=[p[:2] for p in data]:
            for n in self.notes:n.setText('Кэш ещё не проверен для выбранной пары.')
        self.folder=root;self.data=data;self.path.setText(str(root or ''));self.status.setText(page_status(len(data)==2,sum(ok for _,_,_,_,checks in data for ok,_ in checks.values()),diagnostics=True))
        for i,(slot,path,title,summary,checks) in enumerate(data):
            _,head,cap=self.cards[i];head.setText(title);cap.setText(summary)
            for k,b in self.buttons[i].items():
                ok,reason=self.state(k,checks);b.setToolTip(diagnostic_tip(k)+'\n\n'+reason)
        self.relayout();self.update_controls()
    def state(self,key,checks):
        return mode_availability(COMBINED[key][1],checks) if key in COMBINED else checks.get(key,(False,'Требования не проверены.'))
    def update_controls(self):
        busy=self.owner.is_busy();loading=self.worker is not None or self.pending is not None
        self.choose_button.setEnabled(not busy);self.open_button.setEnabled(not busy and self.folder is not None);self.refresh_button.setEnabled(not busy and not loading)
        for i,buttons in enumerate(self.buttons):
            checks=self.data[i][4] if i<len(self.data) else {}
            for key,b in buttons.items():b.setEnabled(not busy and not loading and self.state(key,checks)[0])
            self.pair_tools[i].setEnabled(not busy and i<len(self.data) and self.data[i][1] is not None and self.data[i][1].is_dir())
    def open_path(self,path):
        if self.owner.is_busy():return
        if not path or not Path(path).is_dir():QMessageBox.warning(self,'Папка диагностики','Папка не найдена');return
        if not QDesktopServices.openUrl(QUrl.fromLocalFile(str(path))):QMessageBox.warning(self,'Папка диагностики','Не удалось открыть папку')
    def open_pair(self,i):
        if i<len(self.data):self.open_path(self.data[i][1])
    def choose_mode(self,key,path,checks):
        dialog=QDialog(self);dialog.setWindowTitle('Способ выполнения');dialog.resize(570,300);lay=QVBoxLayout(dialog);lay.addWidget(label(diagnostic_name(key),'title',True));lay.addWidget(label(str(path),'muted',True));description,modes=COMBINED[key];lay.addWidget(label(description,wrap=True));group=QButtonGroup(dialog);mapping={}
        for idx,(k,_,_) in enumerate(modes):
            ok,reason=checks.get(k,(False,'Требования не проверены.'));radio=QRadioButton('Использовать сохранённые данные (без Ghidra)' if idx==0 else 'Обновить данные через Ghidra');group.addButton(radio,idx);mapping[idx]=k;lay.addWidget(radio);radio.setEnabled(ok)
            if ok and group.checkedId()==-1:radio.setChecked(True)
            if not ok:lay.addWidget(label(reason,'muted',True))
        copy=QCheckBox('Выполнить на копии результатов');copy.setChecked(True);lay.addWidget(copy);lay.addWidget(label('Копируется только папка выбранной пары. Кэш Ghidra остаётся общим.','muted',True));line=QHBoxLayout();line.addStretch();line.addWidget(button('Отмена',dialog.reject));line.addWidget(button('Запустить проверку',dialog.accept,'primary'));lay.addLayout(line)
        if exec_centered(dialog)!=QDialog.DialogCode.Accepted or group.checkedId()==-1:return None
        return mapping[group.checkedId()],copy.isChecked()
    def invoke(self,i,key):
        if self.owner.is_busy() or self.worker is not None or i>=len(self.data):return
        slot,path,_,_,checks=self.data[i]
        if not self.state(key,checks)[0]:return
        copy=False;truth=''
        if key in COMBINED:
            selected=self.choose_mode(key,path,checks)
            if selected is None:return
            key,copy=selected
        if key=='quality':
            truth,_=QFileDialog.getOpenFileName(self,'Контрольные соответствия (только независимо проверенные)','','JSON (*.json);;Все файлы (*)')
            if not truth:return
        if key=='export':
            if not confirm_paths(self,[report_root(path)/'rva_export_review.json',report_root(path)/'rva_export_review.csv']):return
        elif key!='cache' and not copy:
            if QMessageBox.question(self,'Изменение отчётов',overwrite_message(path,key),QMessageBox.StandardButton.Yes|QMessageBox.StandardButton.No,QMessageBox.StandardButton.No)!=QMessageBox.StandardButton.Yes:return
        try:op=DiagnosticOperation(key,slot,path,self.inputs(),copy,truth);op.start()
        except Exception as exc:QMessageBox.critical(self,'Ошибка запуска диагностики',str(exc));return
        self.operation=op;self.operation_index=i;self.terminal=None;self.started=monotonic();self.owner.lock_ui(True);self.operation_box.show();self.operation_status.setText(diagnostic_name(key));self.operation_detail.setText('Проверка требований…');self.progress.setRange(0,0);self.stop_button.setEnabled(True);self.elapsed.setText('Прошло: 00:00:00');self.timer.start()
    def stop(self):
        if self.operation:self.operation.cancel();self.stop_button.setEnabled(False);self.operation_detail.setText('Запрошена остановка. Ожидание безопасной точки…');self.owner.add_log('Запрошена остановка диагностики.',True)
    def poll(self):
        while True:
            try:gen,data,error,interactive=self.events.get_nowait()
            except Empty:break
            self.worker=None
            if gen==self.generation:
                if error:
                    self.status.setText('Не удалось прочитать папку: '+error)
                    if interactive:QMessageBox.warning(self,'Папка диагностики',error)
                else:self.apply_snapshot(*data)
            self.start_pending();self.update_controls()
        op=self.operation
        if op is not None:
            for _ in range(150):
                try:kind,payload=op.events.get_nowait()
                except Empty:break
                if kind=='log':
                    self.owner.add_log(payload,True)
                    if not op.control.event.is_set():self.operation_detail.setText(display_log(payload).split('\n')[0][:500])
                elif kind=='progress' and not op.control.event.is_set():
                    done,total,slot,stage,detail=payload;self.operation_detail.setText(display_stage(stage)+' · '+display_log(str(detail or '')))
                    # Only explicit measured sub-stage ratios are displayed, never invented overall percentages.
                    if isinstance(detail,tuple) and isinstance(detail[1],(int,float)):self.progress.setRange(0,1000);self.progress.setValue(round(max(0,min(1,detail[1]))*1000))
                    else:self.progress.setRange(0,0)
                elif kind=='copy':self.operation_detail.setText('Копия: '+payload)
                elif kind=='finished':self.terminal=payload
            sec=int(monotonic()-self.started);elapsed=f'Прошло: {sec//3600:02}:{sec//60%60:02}:{sec%60:02}'
            if self.elapsed.text()!=elapsed:self.elapsed.setText(elapsed)
            if self.terminal is not None and not op.alive() and not self.owner._close_question:self.finish(op,self.terminal)
        if self.operation is None and self.worker is None and self.pending is None:self.timer.stop()
    def finish(self,op,data):
        self.operation=None;self.terminal=None;self.stop_button.setEnabled(False);self.progress.setRange(0,100);self.progress.setValue(100 if data['status']=='OK' else 0);self.owner.lock_ui(False)
        result=data['result'];status=data['status'];folder=data['folder']
        self.operation_detail.setText('Операция завершена.' if status=='OK' else 'Диагностика остановлена. Возможны частичные отчёты.' if status=='CANCELLED' else 'Ошибка диагностики: '+data['error'])
        if data['copy']:
            self.set_folder(data['copy'],False);self.owner.results_page.set_folder(data['copy'],False)
        else:self.refresh();self.owner.results_page.refresh()
        if self.close_pending:self.close_pending=False;self.owner.close();return
        if status!='OK':
            (QMessageBox.warning if status=='CANCELLED' else QMessageBox.critical)(self,'Диагностика',self.operation_detail.text());return
        if result.get('late_cancel'):self.operation_detail.setText('Запрос остановки не был обработан до завершения.')
        if op.key=='cache':self.notes[self.operation_index].setText(display_text(result['details']));return
        if op.key=='export':
            try:open_manual(self.owner,result['review'],result['values'])
            except Exception as exc:QMessageBox.critical(self,'Ручной экспорт',str(exc))
            self.refresh();self.owner.results_page.refresh();return
        filename=result.get('filename');path=report_root(result['folder'])/filename;doc=result.get('report_state');self.owner.add_log(result.get('details',''),True);self.owner.add_log('Отчёт: '+str(path),True)
        if doc is None:QMessageBox.warning(self,'Диагностика','Проверка завершилась, но отчёт недоступен:\n'+str(path));return
        state=str(result.get('status') or doc.get('status') or '').upper();warning=any(x in state for x in ('PARTIAL','ERROR','FAIL','CANCEL'))
        message=('Проверка завершена не полностью.' if warning else 'Проверка завершена.')+'\nОтчёт сохранён:\n'+str(path)+('\nСтатус: '+state if warning else '')
        if QMessageBox.report(self,report_name(filename,diagnostic_name(op.key)),message,path,warning):
            self.owner.results_page.loader.open(result['folder'],report_spec(filename),diagnostic=True)
