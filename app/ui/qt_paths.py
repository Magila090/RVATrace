"""Reusable path entry; validation and normalization use the legacy helpers."""
import os,sys,subprocess
from pathlib import Path
from PySide6.QtCore import QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QLineEdit,QApplication,QMenu
from app.ui.qt_dialogs import QMessageBox
from app.ui.shared.path_validation import clean_path,resolve_path,validate_drop
from app.ui.qt_widgets import read_only_menu

class PathEdit(QLineEdit):
    def __init__(self,value,kind,base):
        super().__init__(value);self.kind=kind;self.base=base;self.setAcceptDrops(True);self.setClearButtonEnabled(True)
        self.editingFinished.connect(self.normalize);self.textChanged.connect(self.update_tip);self.update_tip()
    def absolute(self):return resolve_path(self.text(),self.base)
    def normalize(self):
        value=clean_path(self.text().replace('\r','').replace('\n',''))
        if value!=self.text():self.setText(value)
    def update_tip(self,*_):self.setToolTip(self.absolute())
    def paste_clean(self):
        value=clean_path(QApplication.clipboard().text().replace('\r','').replace('\n',''))
        self.insert(value)
    def dragEnterEvent(self,event):
        if event.mimeData().hasUrls() and not self.isReadOnly():event.acceptProposedAction()
        else:super().dragEnterEvent(event)
    def dropEvent(self,event):
        if not event.mimeData().hasUrls():return super().dropEvent(event)
        if self.isReadOnly():event.ignore();return
        urls=event.mimeData().urls()
        try:
            if not all(u.isLocalFile() for u in urls):raise ValueError('Нужен локальный файл или папка.')
            value=validate_drop([u.toLocalFile() for u in urls],self.kind)
        except ValueError as exc:QMessageBox.warning(self,'Путь',str(exc));event.ignore();return
        self.setText(value);event.acceptProposedAction()
    def reveal(self):
        p=self.absolute()
        try:
            if not p or not Path(p).exists():raise ValueError('Путь не найден')
            if sys.platform=='win32' and Path(p).is_file():subprocess.Popen(['explorer.exe','/select,'+p])
            elif not QDesktopServices.openUrl(QUrl.fromLocalFile(p if Path(p).is_dir() else str(Path(p).parent))):raise OSError('Не удалось открыть папку')
        except (ValueError,OSError) as exc:QMessageBox.warning(self,'Путь',str(exc))
    def create_path_menu(self):
        enabled=not self.isReadOnly();selection=self.hasSelectedText()
        if not enabled:
            m=read_only_menu(self,selection,bool(self.text()))
        else:
            m=QMenu(self)
            actions=[('Копировать\tCtrl+C',self.copy,selection),('Выделить всё\tCtrl+A',self.selectAll,bool(self.text()))]
            actions=[('Вырезать\tCtrl+X',self.cut,selection),actions[0],('Вставить\tCtrl+V',self.paste_clean,bool(QApplication.clipboard().text())),('Удалить\tDel',lambda:self.insert(''),selection),actions[1],('Отменить\tCtrl+Z',self.undo,self.isUndoAvailable()),('Повторить\tCtrl+Y',self.redo,self.isRedoAvailable())]
            for text,fn,ok in actions:
                a=m.addAction(text,fn);a.setEnabled(ok and self.isEnabled())
        m.addSeparator();a=m.addAction('Копировать абсолютный путь',lambda:QApplication.clipboard().setText(self.absolute()));a.setEnabled(bool(self.text()) and self.isEnabled());a=m.addAction('Показать в Проводнике',self.reveal);a.setEnabled(bool(self.text()) and self.isEnabled());return m
    def contextMenuEvent(self,event):
        m=self.create_path_menu();m.exec(event.globalPos());m.deleteLater()
