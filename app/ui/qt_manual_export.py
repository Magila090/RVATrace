"""Native modal manual RVA review. The legacy validation/export functions own writes."""
import json
from queue import Queue,Empty
from threading import Thread
from PySide6.QtCore import QTimer
from pathlib import Path
from PySide6.QtWidgets import QDialog,QVBoxLayout,QGridLayout,QFileDialog,QProgressDialog
from app.ui.qt_dialogs import QMessageBox, exec_centered
from app.ui.qt_ui.components import label,button
from app.ui.qt_report_windows import ReportTable,ReportText
from app.reports.report_layout import report_root
from app.reports.rva_export import make_review,write_preview,save_approvals,export_approved_toml,approval_document
from app.core.cache_manager import OperationGate

def run_write(parent,task):
    """Modal wait, but hashing and file operations never run in the Qt thread."""
    result=Queue();out=[]
    class Wait(QProgressDialog):
        def reject(self):pass
        def closeEvent(self,event):event.ignore()
    wait=Wait('Проверяю SHA-256 и сохраняю файлы…','',0,0,parent)
    wait.setWindowTitle('Экспорт RVA');wait.setCancelButton(None);wait.setMinimumDuration(0);wait.setAutoClose(False)
    def worker():
        try:result.put((task(),None))
        except BaseException as exc:result.put((None,exc))
    def poll():
        try:out.append(result.get_nowait())
        except Empty:return
        timer.stop();wait.done(QDialog.DialogCode.Accepted)
    timer=QTimer(wait);timer.timeout.connect(poll);thread=Thread(target=worker,daemon=False);thread.start();timer.start(50)
    # Even if an OS close dismisses the progress dialog, do not release the gate early.
    while not out:exec_centered(wait)
    thread.join();value,error=out[0]
    if error is not None:raise error
    return value

def confirm_paths(parent,paths):
    existing=[str(p.resolve()) for p in paths if p.exists()]
    return not existing or QMessageBox.question(parent,'Перезапись файлов','Файлы уже существуют:\n'+'\n'.join(existing)+'\n\nПерезаписать?',QMessageBox.StandardButton.Yes|QMessageBox.StandardButton.No,QMessageBox.StandardButton.No)==QMessageBox.StandardButton.Yes

class ManualExport(QDialog):
    def __init__(self,parent,review,values):
        super().__init__(parent);self.setWindowTitle('Экспорт RVA — проверка и ручное подтверждение');self.resize(1210,760);self.setMinimumSize(660,450)
        self.review=review;self.values=values;self.folder=report_root(values['out']);self.approval_path=self.folder/'rva_export_approvals.json';self.approved=set();self.by_section={r['section']:r for r in review['rows']};self.groups={}
        for r in review['rows']:self.groups.setdefault(r['old_rva'],set()).add(r['section'])
        try:
            saved=json.loads(self.approval_path.read_text(encoding='utf-8'));restored=approval_document(review,saved.get('approved_sections',[]))
            if all(saved.get(k)==restored.get(k) for k in ('schema','known_sha256','target_sha256','reference_toml_sha256','proposal_sha256','approved_sections')):self.approved.update(restored['approved_sections'])
        except (OSError,ValueError,KeyError):pass
        lay=QVBoxLayout(self);lay.addWidget(label('SHA-256 двух DLL проверен. Подтверждай только проверенные PE-адреса.','section',True));lay.addWidget(label(f"Предложено: {sum(bool(r['eligible']) for r in review['rows'])} / {len(review['rows'])}. Адреса не доказаны автоматически.",'muted',True))
        self.table=ReportTable(('Подтверждено','Секция','Функция','Было','Стало','Статус','Сигнатура','Предупреждения'));lay.addWidget(self.table,1)
        self.detail=ReportText();self.detail.setMaximumHeight(120);lay.addWidget(self.detail);self.status=label('','muted',True);lay.addWidget(self.status)
        actions=QGridLayout();lay.addLayout(actions)
        for i,(title,fn) in enumerate((('Выделить все',self.select_all),('Подтвердить выделенные',lambda:self.apply(True)),('Снять подтверждение',lambda:self.apply(False)),('Сохранить CSV / выбор',self.save),('Экспортировать новый TOML',self.export),('Закрыть',self.close))):actions.addWidget(button(title,fn),i//3,i%3)
        self.table.table.selectionModel().selectionChanged.connect(self.show_detail);self.refresh()
    def refresh(self):
        self.table.set_rows([(r,('Да' if r['section'] in self.approved else 'Нет',r['section'],r['name'],r['old_rva'],r['new_rva'] or '—',r['decision'],'Уникальна' if r['target_signature_uniqueness']=='UNIQUE' else r['target_signature_uniqueness'],', '.join(r['warnings']))) for r in self.review['rows']])
    def select_all(self):self.table.search.clear();self.table.table.selectAll()
    def show_detail(self,*_):
        r=self.table.selected_record()
        self.detail.setPlainText('' if r is None else f"{r['section']} — {r['name']}\nИсходная сигнатура: {r['reference_signature']}\nНовая сигнатура: {r['target_signature'] or 'нет'}\nПроверка: {'PE/байты OK' if r['eligible'] else 'ОШИБКА'}, уникальность: {r['target_signature_uniqueness']}; изменено фиксированных байт: {r['signature_changed_fixed_bytes']}\nПредупреждения: {', '.join(r['warnings']) or 'нет'}")
    def apply(self,value):
        chosen={self.table.model.rows[i.row()][0]['section'] for i in self.table.table.selectionModel().selectedRows()}
        if not chosen:self.status.setText('Выдели строки.');return
        for s in list(chosen):chosen.update(self.groups[self.by_section[s]['old_rva']])
        if value:
            unsafe=[s for s in chosen if not self.by_section[s]['eligible']]
            if unsafe:QMessageBox.critical(self,'Проверка RVA','Записи не прошли PE-проверку: '+', '.join(unsafe));return
            self.approved.update(chosen)
        else:self.approved.difference_update(chosen)
        self.refresh()
    def save_paths(self):return [self.approval_path,self.folder/'rva_export_review.json',self.folder/'rva_export_review.csv']
    def revalidate(self):
        current=make_review(self.values['toml'],self.values['known'],self.values['target'],self.folder)
        if current['proposal_sha256']!=self.review['proposal_sha256']:raise ValueError('Данные изменились после предпросмотра. Открой экспорт заново.')
    def save(self):
        if not confirm_paths(self,self.save_paths()):return
        def work():self.revalidate();save_approvals(self.review,self.approved,self.approval_path);write_preview(self.review,self.folder,self.approved)
        try:run_write(self,work);self.status.setText(f'Сохранено {len(self.approved)} записей.\nCSV: {self.folder / "rva_export_review.csv"}\nВыбор: {self.approval_path}')
        except Exception as exc:QMessageBox.critical(self,'Сохранение',str(exc))
    def export(self):
        if len(self.approved)!=len(self.review['rows']):QMessageBox.warning(self,'Не все записи подтверждены','Подтверди все записи, чтобы не смешивать RVA двух DLL.');return
        output,_=QFileDialog.getSaveFileName(self,'Новый TOML исследуемой DLL',str(self.folder/(self.review['target_sha256']+'.toml')),'TOML (*.toml)')
        if not output:return
        dest=Path(output).resolve()
        if dest.suffix.lower()!='.toml':dest=dest.with_suffix('.toml')
        if dest.exists() or dest.with_suffix('.export.json').exists():QMessageBox.warning(self,'Экспорт TOML','Файлы уже существуют. Выбери другое имя.');return
        if not confirm_paths(self,self.save_paths()):return
        def work():
            self.revalidate();approval=save_approvals(self.review,self.approved,self.approval_path);write_preview(self.review,self.folder,self.approved);return export_approved_toml(self.review,approval,self.values['toml'],str(dest))
        try:
            out=run_write(self,work);self.status.setText('Экспорт завершён: '+out['toml']+'\nЖурнал: '+out['audit']+'\nИсходный TOML не изменён.');self.parent().add_log('Экспорт TOML: '+out['toml'],True)
        except Exception as exc:QMessageBox.critical(self,'Экспорт TOML',str(exc))

def open_manual(parent,review,values):
    gate=OperationGate();gate.acquire()
    parent._manual_active=True
    try:exec_centered(ManualExport(parent,review,values))
    finally:
        parent._manual_active=False;gate.release()
