"""Qt cache page, with background inventory and shared operation lock."""
from app.ui.qt_widgets import LocalLineEdit
from app.ui.qt_theme import color
import threading,queue
from pathlib import Path
from PySide6.QtCore import Qt,QAbstractTableModel,QModelIndex,QTimer,QItemSelectionModel,QItemSelection,QUrl,QSignalBlocker
from PySide6.QtGui import QDesktopServices,QColor,QShortcut,QKeySequence
from PySide6.QtWidgets import QWidget,QTableView,QAbstractItemView,QLineEdit,QComboBox,QDialog,QHeaderView,QScrollArea,QFrame,QSizePolicy,QLayout,QListView
from app.ui.qt_dialogs import QMessageBox, exec_centered
from app.ui.qt_ui.components import column,row,button,label,card
from app.ui.qt_cache_tools import (human,date,KEYS,HEADERS,CATEGORIES,visible_entries,related_entries,validate_selection,delete_worker,details)
from app.core.cache_manager import inventory,OperationGate
from app.ui.qt_paths import PathEdit
from app.ui.qt_widgets import ReadOnlyText

class CacheModel(QAbstractTableModel):
    def __init__(self,parent=None):super().__init__(parent);self.rows=[]
    def replace(self,rows):
        self.beginResetModel();self.rows=rows;self.endResetModel()
    def rowCount(self,parent=QModelIndex()):return 0 if parent.isValid() else len(self.rows)
    def columnCount(self,parent=QModelIndex()):return 0 if parent.isValid() else len(KEYS)
    def headerData(self,section,orientation,role=Qt.ItemDataRole.DisplayRole):
        if role==Qt.ItemDataRole.DisplayRole and orientation==Qt.Orientation.Horizontal:return HEADERS[section]
    def data(self,index,role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():return None
        e=self.rows[index.row()]
        if role==Qt.ItemDataRole.DisplayRole:return (e.name,e.kind,' → '.join(h[:12] for h in e.hashes) or e.relative.split('/')[-1],human(e.size),date(e.modified),e.status)[index.column()]
        if role==Qt.ItemDataRole.ToolTipRole:return e.relative+'\n'+' → '.join(e.hashes)+'\n'+e.status
        if role==Qt.ItemDataRole.ForegroundRole and not e.deletable:return QColor(color('protected'))

class CachePage(QWidget):
    def __init__(self,owner):
        super().__init__();self.owner=owner;self.data=None;self.generation=0;self.scanning=False;self.deleting=False;self.invalid=True;self.events=queue.Queue();self.sort_key='size';self.reverse=True;self.last_delete='';self.raw='';self.rendering=False
        # The tab itself remains CachePage (activation and operation locking are unchanged).
        # Give the content its real minimum geometry; scroll instead of compressing controls.
        l=column(self,0,0);self.scroll=QScrollArea(self);self.scroll.setWidgetResizable(True);self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        l.addWidget(self.scroll,1)
        self.content=QWidget();self.content.setObjectName('page');self.content.setMinimumWidth(660)
        inner=column(self.content,0,0);inner.setSizeConstraint(QLayout.SizeConstraint.SetMinimumSize)
        w,c=card('Управление кэшем');self.cache_card=w;c.setSizeConstraint(QLayout.SizeConstraint.SetMinimumSize);inner.addWidget(w,1)
        self.scroll.setWidget(self.content)
        self.path=PathEdit('','dir',owner.base_dir);self.path.setReadOnly(True);self.path.setClearButtonEnabled(False);c.addWidget(self.path)
        self.summary=label('Открой вкладку для загрузки списка.','muted',True);c.addWidget(self.summary)
        self.refresh_button=button('Обновить список',self.refresh,icon='refresh');self.open_button=button('Открыть папку кэша',self.open_folder,icon='folder');c.addLayout(row(self.refresh_button,self.open_button,stretch=True))
        self.query=LocalLineEdit();self.query.setPlaceholderText('Поиск по имени, пути, типу или хешу');self.category=QComboBox();self.category.setObjectName('cacheCategory');self.category.setMinimumWidth(145);self.category.setSizePolicy(QSizePolicy.Policy.Preferred,QSizePolicy.Policy.Fixed);popup=QListView();popup.setObjectName('comboPopup');popup.setSpacing(2);self.category.setView(popup);self.category.addItems(list(CATEGORIES));c.addLayout(row(self.query,self.category))
        self.table=QTableView();self.model=CacheModel(self.table);self.table.setModel(self.model);self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows);self.table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection);self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers);self.table.setAlternatingRowColors(True);self.table.setMinimumHeight(180);self.table.setSizePolicy(QSizePolicy.Policy.Expanding,QSizePolicy.Policy.Expanding);self.table.setWordWrap(False)
        h=self.table.horizontalHeader();h.setSectionResizeMode(QHeaderView.ResizeMode.Interactive);h.setStretchLastSection(True);h.setSortIndicator(3,Qt.SortOrder.DescendingOrder);h.setSortIndicatorShown(True);h.setSectionsClickable(True);h.sectionClicked.connect(self.sort)
        for i,width in enumerate((170,120,190,90,145,180)):self.table.setColumnWidth(i,width)
        self.table.verticalHeader().hide();c.addWidget(self.table,1)
        self.all_button=button('Выбрать все видимые',self.select_all);self.clear_button=button('Снять выделение',self.clear);self.detail_button=button('Подробнее',self.show_details);self.related_button=button('Выбрать связанные',self.select_related);self.delete_button=button('Удалить выбранное',self.delete,'danger','trash')
        c.addLayout(row(self.all_button,self.clear_button,self.detail_button,stretch=True));c.addLayout(row(self.related_button,self.delete_button,stretch=True))
        self.selection=label('Выбрано: 0','muted');self.status=label('','muted',True);c.addWidget(self.selection);c.addWidget(self.status)
        c.addWidget(label('Ctrl/Shift — выбор нескольких строк. Связанные сопоставления не удаляются автоматически. Перед удалением закрой другие версии программы, CLI и Ghidra, работающие с этим кэшем. Неизвестные папки, ручные уточнения и записи с блокировками защищены.','muted',True))
        self.query.textChanged.connect(self.render);self.category.currentTextChanged.connect(self.render);self.table.selectionModel().selectionChanged.connect(self.update_buttons);self.table.doubleClicked.connect(lambda _:self.show_details());self.enter=QShortcut(QKeySequence('Return'),self.table);self.enter.setContext(Qt.ShortcutContext.WidgetShortcut);self.enter.activated.connect(self.show_details)
        self.timer=QTimer(self);self.timer.setInterval(80);self.timer.timeout.connect(self.poll);self.set_path(owner.fields['cache'].absolute());self.update_buttons()
    def active(self):return self.owner.tabs.currentIndex()==1 and self.owner.settings_tabs.currentWidget() is self
    def busy(self):return self.owner.is_busy()
    def set_path(self,raw):
        if raw==self.raw:return
        self.raw=raw;self.path.setText(raw);self.invalidate()
    def invalidate(self):
        self.generation+=1;self.data=None;self.invalid=True;self.summary.setText('Список нужно обновить.');self.render(wanted=set())
    def activate(self,*_):
        if self.active() and self.invalid and not self.scanning and not self.busy():self.refresh()
    def operation_changed(self,busy):
        if busy and not self.deleting:self.invalidate()
        self.update_buttons()
        if not busy:QTimer.singleShot(0,self.activate)
    def refresh(self):
        if self.busy() or self.scanning:return
        if not self.raw:self.summary.setText('Укажи путь к кэшу.');return
        self.generation+=1;gen=self.generation;raw=self.raw;self.scanning=True;self.data=None;self.summary.setText('Подсчитываю размер кэша…');self.status.clear();self.render(wanted=set())
        def work():
            try:self.events.put(('scan',gen,inventory(raw),None))
            except Exception as exc:self.events.put(('scan',gen,None,str(exc)))
        try:self.timer.start();threading.Thread(target=work,daemon=True).start()
        except Exception as exc:self.scanning=False;self.summary.setText('Не удалось начать проверку кэша: '+str(exc));self.update_buttons();self.timer.stop()
    def poll(self):
        while True:
            try:kind,gen,data,error=self.events.get_nowait()
            except queue.Empty:break
            if kind=='scan':
                self.scanning=False
                if gen!=self.generation:self.update_buttons();self.activate();continue
                self.invalid=False;self.data=data
                if error:self.summary.setText('Не удалось прочитать кэш: '+error)
                else:
                    self.summary.setText(f'Размер: {human(data.size)}  |  Библиотек: {data.libraries}  |  Записей: {len(data.entries)}  |  Свободно: {human(data.free)}')
                    self.status.setText((self.last_delete+'\n' if self.last_delete else '')+'Размер — сумма размеров файлов; фактически освобождённое место может отличаться. Дата — изменение файлов, не последнее использование.');self.last_delete=''
                self.render(wanted=set())
            else:
                self.deleting=False;self.invalidate();self.owner.lock_ui(False)
                if error:QMessageBox.critical(self,'Кэш не удалён',error)
                else:
                    removed,errors=data;self.last_delete=f'Удалено записей: {len(removed)}.';self.status.setText(self.last_delete)
                    if errors:QMessageBox.warning(self,'Удаление остановлено',self.last_delete+'\n'+'\n'.join(errors)+'\nПроверь оставшиеся файлы.')
                self.activate()
        if not self.scanning and not self.deleting:self.timer.stop()
    def current(self):return [self.model.rows[i.row()] for i in self.table.selectionModel().selectedRows() if 0<=i.row()<len(self.model.rows)]
    def render(self,*_,wanted=None):
        if wanted is None:wanted={e.relative for e in self.current()}
        self.rendering=True
        try:
            self.model.replace(visible_entries(self.data,self.query.text(),self.category.currentText(),self.sort_key,self.reverse));self.select_ids(wanted)
        finally:self.rendering=False
        self.update_buttons()
    def select_ids(self,wanted):
        sm=self.table.selectionModel();selection=QItemSelection();start=None
        for i in range(len(self.model.rows)+1):
            match=i<len(self.model.rows) and self.model.rows[i].relative in wanted
            if match and start is None:start=i
            elif not match and start is not None:
                selection.select(self.model.index(start,0),self.model.index(i-1,len(KEYS)-1));start=None
        sm.select(selection,QItemSelectionModel.SelectionFlag.ClearAndSelect|QItemSelectionModel.SelectionFlag.Rows)
    def sort(self,i):
        key=KEYS[i];self.reverse=not self.reverse if self.sort_key==key else key in ('size','modified');self.sort_key=key
        self.table.horizontalHeader().setSortIndicator(i,Qt.SortOrder.DescendingOrder if self.reverse else Qt.SortOrder.AscendingOrder);self.render()
    def select_all(self):self.select_ids({e.relative for e in self.model.rows if e.deletable});self.update_buttons()
    def clear(self):self.table.clearSelection();self.update_buttons()
    def select_related(self):
        if not self.data or self.busy():return
        wanted=related_entries(self.data,self.current());a=QSignalBlocker(self.query);b=QSignalBlocker(self.category);self.query.clear();self.category.setCurrentIndex(0);del a,b;self.render(wanted=wanted)
    def update_buttons(self,*_):
        if self.rendering:return
        selected=self.current();busy=self.busy();ready=not busy and not self.scanning
        self.selection.setText(f'Выбрано: {len(selected)}  |  Размер: {human(sum(e.size for e in selected))}')
        self.refresh_button.setEnabled(ready);self.open_button.setEnabled(not busy and bool(self.raw));self.all_button.setEnabled(ready and bool(self.model.rows));self.clear_button.setEnabled(ready and bool(selected));self.detail_button.setEnabled(ready and len(selected)==1);self.related_button.setEnabled(ready and any(e.category=='dll' and e.hashes for e in selected));self.delete_button.setEnabled(ready and bool(selected) and all(e.deletable for e in selected))
    def open_folder(self):
        if not self.raw or not Path(self.raw).is_dir():QMessageBox.warning(self,'Кэш','Папка пока не существует.');return
        if not QDesktopServices.openUrl(QUrl.fromLocalFile(self.raw)):QMessageBox.warning(self,'Кэш','Не удалось открыть папку.')
    def show_details(self):
        selected=self.current()
        if self.busy() or not self.data or len(selected)!=1:return
        d=QDialog(self);d.setWindowTitle('Подробности кэша');d.resize(700,420);l=column(d,16,10);t=ReadOnlyText(d);t.setPlainText(details(self.data,selected[0]));l.addWidget(t,1);l.addLayout(row(button('Закрыть',d.accept),stretch=True));exec_centered(d)
    def delete(self):
        if self.busy() or self.scanning:return
        selected=self.current();snapshot=self.data;protected=self.owner.cache_protected_paths()
        try:validate_selection(snapshot,selected,self.raw,protected)
        except (OSError,ValueError) as exc:QMessageBox.warning(self,'Удаление запрещено',str(exc));return
        preview='\n'.join(e.relative+' — '+human(e.size) for e in selected[:12]);preview+=f'\n… ещё {len(selected)-12} записей' if len(selected)>12 else ''
        msg=f'Безвозвратно удалить {len(selected)} записей ({human(sum(e.size for e in selected))})?\n\n{preview}\n\nПовторный анализ может занять больше времени. Закрой другие версии, CLI и Ghidra. Связанные записи не удаляются автоматически.'
        if QMessageBox.question(self,'Удалить кэш?',msg,QMessageBox.StandardButton.Yes|QMessageBox.StandardButton.No,QMessageBox.StandardButton.No)!=QMessageBox.StandardButton.Yes:return
        if self.busy() or self.data is not snapshot:return
        gate=OperationGate()
        try:
            protected=self.owner.cache_protected_paths();validate_selection(snapshot,selected,self.raw,protected);gate.acquire()
        except (OSError,ValueError,RuntimeError) as exc:QMessageBox.warning(self,'Удаление запрещено',str(exc));return
        self.deleting=True;self.owner.lock_ui(True);self.status.setText('Проверяю выбранные папки перед удалением…')
        def work():
            try:self.events.put(('delete',0,delete_worker(snapshot,[e.relative for e in selected],protected,gate),None))
            except Exception as exc:self.events.put(('delete',0,None,str(exc)))
        try:self.timer.start();threading.Thread(target=work,daemon=False).start()
        except Exception as exc:gate.release();self.deleting=False;self.owner.lock_ui(False);QMessageBox.critical(self,'Удаление',str(exc))
