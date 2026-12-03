"""Native Qt saved report windows; workers prepare immutable report snapshots."""
from app.ui.qt_widgets import LocalLineEdit
import json
from queue import Queue, Empty
from threading import Thread
from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt, QTimer, QItemSelectionModel
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import (QApplication, QDialog, QTableView, QHeaderView, QAbstractItemView,
    QWidget, QHBoxLayout, QVBoxLayout, QLineEdit, QComboBox, QSplitter, QMenu, QSizePolicy)
from app.ui.qt_dialogs import QMessageBox, center_window
from app.ui.qt_ui.components import label, button
from app.ui.qt_widgets import ReadOnlyText
from app.ui.qt_report_data import RAW, SUPPORTED, load_saved, project
from app.ui.qt_report_extra_data import EXTRA, project_extra
from app.ui.qt_report_capture import ReportPages
from app.ui.qt_report_extra_windows import add_pages
from app.ui.qt_report_text_data import TEXT_REPORTS, TextDashboard, project_text
from app.ui.shared.report_table_tools import sort_key, tsv
from app.ui.shared.ui_catalog import report_name
from app.ui.shared.display_text import display_text

class ReportModel(QAbstractTableModel):
    def __init__(self,headers,parent=None):
        super().__init__(parent);self.headers=tuple(map(display_text,headers));self.all_rows=[];self.rows=[];self.query='';self.order=None
    def rowCount(self,parent=QModelIndex()):return 0 if parent.isValid() else len(self.rows)
    def columnCount(self,parent=QModelIndex()):return 0 if parent.isValid() else len(self.headers)
    def data(self,index,role=Qt.ItemDataRole.DisplayRole):
        if index.isValid() and role in (Qt.ItemDataRole.DisplayRole,Qt.ItemDataRole.ToolTipRole):
            return str(self.rows[index.row()][1][index.column()]) if self.rows[index.row()][1][index.column()] is not None else ''
        return None
    def headerData(self,section,orientation,role=Qt.ItemDataRole.DisplayRole):
        if role==Qt.ItemDataRole.DisplayRole and orientation==Qt.Orientation.Horizontal:return self.headers[section]
        return super().headerData(section,orientation,role)
    def set_rows(self,rows):self.all_rows=list(rows);self.rebuild()
    def rebuild(self):
        self.beginResetModel();q=self.query.strip().casefold().replace('−','-')
        rows=[r for r in self.all_rows if q in ' '.join(map(str,r[1])).casefold().replace('−','-')]
        if self.order:
            col,descending=self.order;key=lambda r:sort_key(r[1][col]);rows=sorted((r for r in rows if key(r)[0]!=2),key=key,reverse=descending)+[r for r in rows if key(r)[0]==2]
        self.rows=rows;self.endResetModel()
    def sort(self,col,order=Qt.SortOrder.AscendingOrder):
        if 0<=col<len(self.headers):self.order=(col,order==Qt.SortOrder.DescendingOrder);self.rebuild()
        elif col==-1:self.order=None;self.rebuild()

class ReportTable(QWidget):
    def __init__(self,headers,parent=None):
        super().__init__(parent);lay=QVBoxLayout(self);lay.setContentsMargins(0,0,0,0);lay.setSpacing(5)
        bar=QHBoxLayout();self.search=LocalLineEdit();self.search.setPlaceholderText('Поиск по всем столбцам');self.search.setClearButtonEnabled(True);self.count=label('0/0','muted');bar.addWidget(self.search,1);bar.addWidget(self.count);lay.addLayout(bar)
        self.model=ReportModel(headers,self);self.table=QTableView();self.table.setModel(self.model);self.table.setAlternatingRowColors(True);self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows);self.table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection);self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers);self.table.verticalHeader().hide();self.table.setWordWrap(False);self.table.verticalHeader().setDefaultSectionSize(28);self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive);self.table.horizontalHeader().setDefaultSectionSize(150);self.table.horizontalHeader().setStretchLastSection(False);self.table.horizontalHeader().setSortIndicator(-1,Qt.SortOrder.AscendingOrder);self.table.setSortingEnabled(True);lay.addWidget(self.table,1)
        self.search.textChanged.connect(self.filter);self.model.modelAboutToBeReset.connect(self.capture_selection);self.model.modelReset.connect(self.restore_selection);self.model.modelReset.connect(self.update_count)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu);self.table.customContextMenuRequested.connect(self.menu)
        self.shortcuts=[]
        for key,callback,widget in [('Ctrl+C',self.copy_selected,self.table),('Ctrl+A',self.table.selectAll,self.table),('Ctrl+F',self.focus_search,self.table),('Esc',self.clear_search,self.search)]:
            shortcut=QShortcut(QKeySequence(key),widget);shortcut.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut);shortcut.activated.connect(callback);self.shortcuts.append(shortcut)
    def capture_selection(self):
        self.saved_selection={id(self.model.rows[x.row()][0]) for x in self.table.selectionModel().selectedRows() if 0<=x.row()<len(self.model.rows)}
        idx=self.table.currentIndex();self.saved_current=id(self.model.rows[idx.row()][0]) if idx.isValid() and idx.row()<len(self.model.rows) else None
    def restore_selection(self):
        selection=self.table.selectionModel()
        for i,(record,_) in enumerate(self.model.rows):
            if id(record) in self.saved_selection:selection.select(self.model.index(i,0),QItemSelectionModel.SelectionFlag.Select|QItemSelectionModel.SelectionFlag.Rows)
            if id(record)==self.saved_current and id(record) in self.saved_selection:selection.setCurrentIndex(self.model.index(i,0),QItemSelectionModel.SelectionFlag.NoUpdate)
    def filter(self,text):self.model.query=text;self.model.rebuild()
    def update_count(self):self.count.setText(f'{len(self.model.rows)}/{len(self.model.all_rows)}')
    def focus_search(self):self.search.setFocus();self.search.selectAll()
    def clear_search(self):self.search.clear();self.table.setFocus()
    def set_rows(self,rows):self.model.set_rows(rows)
    def selected_record(self):
        indexes=self.table.selectionModel().selectedRows();idx=self.table.currentIndex()
        if not indexes:return None
        n=idx.row() if idx.isValid() and any(i.row()==idx.row() for i in indexes) else indexes[0].row()
        return self.model.rows[n][0] if 0<=n<len(self.model.rows) else None
    def copy_rows(self,rows):
        if rows:QApplication.clipboard().setText(tsv([self.model.headers]+[tuple('' if v is None else v for v in r[1]) for r in rows]))
    def copy_selected(self):self.copy_rows([self.model.rows[i] for i in sorted({x.row() for x in self.table.selectionModel().selectedRows()})])
    def menu(self,pos):
        index=self.table.indexAt(pos);menu=QMenu(self.table)
        if index.isValid() and not self.table.selectionModel().isSelected(index):self.table.selectRow(index.row());self.table.setCurrentIndex(index)
        a=menu.addAction('Копировать ячейку',lambda:QApplication.clipboard().setText(str(self.model.data(index) or '')));a.setEnabled(index.isValid())
        a=menu.addAction('Копировать выбранные строки\tCtrl+C',self.copy_selected);a.setEnabled(bool(self.table.selectionModel().selectedRows()))
        menu.addAction('Копировать видимую таблицу',lambda:self.copy_rows(self.model.rows));menu.addAction('Копировать всю таблицу',lambda:self.copy_rows(self.model.all_rows));menu.addAction('Выделить все видимые строки\tCtrl+A',self.table.selectAll);menu.addSeparator();menu.addAction('Найти\tCtrl+F',self.focus_search)
        try:menu.exec(self.table.viewport().mapToGlobal(pos))
        finally:menu.deleteLater()

class ReportText(ReadOnlyText):
    def create_readonly_menu(self):
        menu=super().create_readonly_menu();a=menu.addAction('Копировать весь текст',lambda:QApplication.clipboard().setText(self.toPlainText()));a.setEnabled(not self.document().isEmpty());return menu

DIAGNOSTIC_TITLES={
    'toml_audit.json':'Проверка BSim JSON',
    'vt_review/evidence_report.json':'Сверка с Version Tracking',
    'quality_review/quality_metrics.json':'Оценка контрольного набора',
    'owner_flow_recheck_review.json':'Пересчёт оценок владельцев',
}

class ReportWindow(QDialog):
    def __init__(self,parent,name,saved,projection=None,raw=None):
        super().__init__(None);self.setWindowFlags(Qt.WindowType.Window);self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose);title=report_name(name,DIAGNOSTIC_TITLES.get(name,'Отчёт'));self.setWindowTitle(title+' — '+saved.folder.name);self.resize(1150,760);self.setMinimumSize(620,400)
        lay=QVBoxLayout(self);lay.setContentsMargins(14,12,14,12);lay.setSpacing(8)
        lay.addWidget(label(title,'title',True));lay.addWidget(label(saved.caption,'muted',True));lay.addWidget(label(str(saved.paths[0]),'muted',True))
        if saved.metrics:lay.addWidget(label(saved.metrics,'section',True))
        if isinstance(projection,ReportPages):
            self.pages=add_pages(lay,projection,saved,parent,ReportTable,ReportText)
        elif projection is None:
            if saved.fallback:lay.addWidget(label('Неполная или неподтверждённая сводка этапа. Показан исходный отчёт, а не подтверждение результата.','muted',True))
            self.text=ReportText();self.text.setLineWrapMode(ReadOnlyText.LineWrapMode.NoWrap);self.text.setPlainText(raw if raw is not None else json.dumps(saved.documents[0],ensure_ascii=False,indent=2));lay.addWidget(self.text,1)
        elif isinstance(projection,TextDashboard):
            self.projection=projection
            lay.addWidget(label(projection.summary,'section',True));lay.addWidget(label(projection.warning,'muted',True))
            split=QSplitter(Qt.Orientation.Vertical);self.top=ReportTable(projection.headers);self.detail=ReportText()
            self.detail.setLineWrapMode(ReadOnlyText.LineWrapMode.WidgetWidth if projection.wrap else ReadOnlyText.LineWrapMode.NoWrap)
            for i,width in enumerate(projection.widths):self.top.table.setColumnWidth(i,width)
            split.addWidget(self.top);split.addWidget(self.detail);split.setStretchFactor(0,2);split.setStretchFactor(1,3);split.setChildrenCollapsible(False);lay.addWidget(split,1)
            self.top.table.selectionModel().selectionChanged.connect(self.schedule_selection);self.top.table.selectionModel().currentChanged.connect(self.schedule_selection);self.top.model.modelReset.connect(self.schedule_selection)
            self.top.set_rows([(item,row) for item,row,_ in projection.rows])
            if projection.first_selection and projection.rows:self.top.table.selectRow(0)
            self.selection()
        else:
            self.projection=projection;lay.addWidget(label(projection.warning,'muted',True))
            filters=QHBoxLayout();self.query=LocalLineEdit();self.query.setPlaceholderText('Поиск функции / RVA');self.query.setClearButtonEnabled(True);filters.addWidget(self.query,1);self.filter=QComboBox();self.filter.addItems(projection.filters);self.filter.setVisible(len(projection.filters)>1);filters.addWidget(self.filter);lay.addLayout(filters)
            split=QSplitter(Qt.Orientation.Vertical);self.top=ReportTable(projection.headers);self.bottom=ReportTable(projection.child_headers);split.addWidget(self.top);split.addWidget(self.bottom);split.setStretchFactor(0,2);split.setStretchFactor(1,3);split.setChildrenCollapsible(False);lay.addWidget(split,1)
            self.note=label('Выбери функцию для просмотра кандидатов.','muted',True);lay.addWidget(self.note)
            self.top.table.selectionModel().selectionChanged.connect(self.schedule_selection);self.top.table.selectionModel().currentChanged.connect(self.schedule_selection);self.top.model.modelReset.connect(self.schedule_selection)
            self.query.textChanged.connect(self.refresh);self.filter.currentTextChanged.connect(self.refresh);self.refresh()
        footer=QHBoxLayout();footer.addStretch();footer.addWidget(button('Закрыть',self.close));lay.addLayout(footer)
    def refresh(self,*_):self.top.set_rows(self.projection.visible(self.query.text(),self.filter.currentText()));self.selection()
    def schedule_selection(self,*_):
        if not hasattr(self,'selection_timer'):
            self.selection_timer=QTimer(self);self.selection_timer.setSingleShot(True);self.selection_timer.timeout.connect(self.selection)
        self.selection_timer.start(0)
    def selection(self,*_):
        record=self.top.selected_record()
        if isinstance(self.projection,TextDashboard):
            text=self.projection.detail(record) if record is not None else ''
            self.detail.setPlainText(text);return
        if record is None: self.bottom.set_rows([]);self.note.setText('Выбери функцию для просмотра кандидатов.');return
        rows,note=self.projection.details(record);self.bottom.set_rows([(object(),r) for r in rows]);self.note.setText(note)

class ReportLoader:
    """One worker per requested report; all Qt work stays in GUI thread."""
    def __init__(self,parent):
        self.parent=parent;self.events=Queue();self.pending=set();self.windows={};self.closed=False;self.timer=QTimer(parent);self.timer.setInterval(60);self.timer.timeout.connect(self.poll)
    def open(self,folder,spec,*,diagnostic=False):
        name=spec.files
        if self.closed or (name not in SUPPORTED and not diagnostic):return
        key=(str(folder),name)
        if key in self.windows:self.windows[key].raise_();self.windows[key].activateWindow()
        if key in self.pending:return
        self.pending.add(key);self.timer.start()
        def work():
            try:
                saved=load_saved(folder,spec);proj=None if saved.fallback or name in RAW or (name not in SUPPORTED and name!='owner_flow_recheck_review.json') else project_text(name,saved.documents[0]) if name in TEXT_REPORTS else project_extra(name,folder) if name in EXTRA or name=='owner_flow_recheck_review.json' else project(name,saved.documents[0]);raw=("\n\n".join(str(p)+"\n"+json.dumps(d,ensure_ascii=False,indent=2) for p,d in zip(saved.paths,saved.documents)) if len(saved.documents)>1 else json.dumps(saved.documents[0],ensure_ascii=False,indent=2)) if proj is None else None
                self.events.put((key,saved,proj,raw,None))
            except Exception as exc:self.events.put((key,None,None,None,str(exc)))
        Thread(target=work,name='DLL-Analyzer-report',daemon=True).start()
    def forget(self,key,window):
        if self.windows.get(key) is window:self.windows.pop(key,None)
    @staticmethod
    def restore_view(old,new):
        """Preserve filters and exact matching rows where the refreshed schema permits."""
        if hasattr(old,'query') and hasattr(new,'query'):new.query.setText(old.query.text())
        if hasattr(old,'filter') and hasattr(new,'filter'):
            i=new.filter.findText(old.filter.currentText())
            if i>=0:new.filter.setCurrentIndex(i)
        for a,b in zip([old,*getattr(old,'pages',[])],[new,*getattr(new,'pages',[])]):
            for name in ('top','bottom'):
                x,y=getattr(a,name,None),getattr(b,name,None)
                if not isinstance(x,ReportTable) or not isinstance(y,ReportTable) or x.model.headers!=y.model.headers:continue
                selected={tuple(map(str,x.model.rows[i.row()][1])) for i in x.table.selectionModel().selectedRows() if i.row()<len(x.model.rows)}
                y.search.setText(x.search.text())
                for col in range(len(y.model.headers)):y.table.setColumnWidth(col,x.table.columnWidth(col))
                if x.model.order:
                    col,desc=x.model.order;y.table.sortByColumn(col,Qt.SortOrder.DescendingOrder if desc else Qt.SortOrder.AscendingOrder)
                if selected:
                    y.table.clearSelection();selection=y.table.selectionModel()
                    for i,(_,row) in enumerate(y.model.rows):
                        if tuple(map(str,row)) in selected:selection.select(y.model.index(i,0),QItemSelectionModel.SelectionFlag.Select|QItemSelectionModel.SelectionFlag.Rows)
    def shutdown(self):
        """Called only when the main window has accepted closing."""
        self.closed=True;self.timer.stop();self.pending.clear()
        for win in list(self.windows.values()):win.close()
        self.windows.clear()
    def poll(self):
        if self.closed:return
        while True:
            try:key,saved,proj,raw,error=self.events.get_nowait()
            except Empty:break
            self.pending.discard(key)
            if error:
                if key in self.windows:
                    old=self.windows[key];title=old.windowTitle()
                    if not title.endswith(' — не обновлён'):old.setWindowTitle(title+' — не обновлён')
                QMessageBox.warning(self.parent,'Ошибка отчёта',error);continue
            try:
                old=self.windows.get(key)
                win=ReportWindow(self.parent,key[1],saved,proj,raw)
                if old is not None:
                    self.restore_view(old,win)
                    # Replace only this report. Its destroyed signal must not remove the new window.
                    win.setGeometry(old.normalGeometry() if old.isMaximized() else old.geometry())
                    if old.isMaximized():win.setWindowState(Qt.WindowState.WindowMaximized)
                self.windows[key]=win;win.destroyed.connect(lambda *_args,k=key,w=win:self.forget(k,w));win.show()
                if old is None:center_window(win,self.parent,screen_only=True)
                else:old.close()
                win.raise_();win.activateWindow()
            except Exception as exc:QMessageBox.warning(self.parent,'Ошибка отчёта',str(exc))
        if not self.pending:self.timer.stop()
