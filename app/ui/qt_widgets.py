"""Shared Qt presentation widgets. No analysis or storage logic."""
from PySide6.QtWidgets import (QWidget, QVBoxLayout, QSizePolicy, QMenu,
                               QPlainTextEdit, QLayout)


class VisiblePageStack(QWidget):
    """Only the visible page contributes to layout size (unlike QStackedLayout)."""
    def __init__(self, parent=None):
        super().__init__(parent)
        self._pages = []
        self._index = -1
        self._layout = QVBoxLayout(self)
        self._layout.setContentsMargins(0, 0, 0, 0)
        self._layout.setSpacing(0)
        self._layout.setSizeConstraint(QLayout.SizeConstraint.SetMinimumSize)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Maximum)

    def addWidget(self, page):
        index = len(self._pages)
        self._pages.append(page)
        self._layout.addWidget(page)
        page.setVisible(index == self._index)
        if self._index == -1:
            self.setCurrentIndex(0)
        return index

    def currentIndex(self):
        return self._index

    def currentWidget(self):
        return self._pages[self._index] if self._index >= 0 else None

    def widget(self, index):
        return self._pages[index]

    def setCurrentIndex(self, index):
        if index == self._index or not 0 <= index < len(self._pages):
            return
        if self._index >= 0:
            self._pages[self._index].hide()
        self._index = index
        self._pages[index].show()
        self._layout.invalidate()
        self._layout.activate()
        self.updateGeometry()


def read_only_menu(widget, has_selection, has_text):
    """Same Russian copy/select menu for readonly paths and report text."""
    menu = QMenu(widget)
    action = menu.addAction('Копировать\tCtrl+C', widget.copy)
    action.setEnabled(bool(has_selection) and widget.isEnabled())
    action = menu.addAction('Выделить всё\tCtrl+A', widget.selectAll)
    action.setEnabled(bool(has_text) and widget.isEnabled())
    return menu


class ReadOnlyText(QPlainTextEdit):
    """Selectable report/details text with a shared, localised context menu."""
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName('readOnlyText')
        self.setReadOnly(True)

    def create_readonly_menu(self):
        return read_only_menu(self, self.textCursor().hasSelection(), not self.document().isEmpty())

    def contextMenuEvent(self, event):
        menu = self.create_readonly_menu()
        try:
            menu.exec(event.globalPos())
        finally:
            menu.deleteLater()


from PySide6.QtWidgets import QLineEdit, QApplication

class LocalLineEdit(QLineEdit):
    """Russian, consistently styled menu for ordinary search and numeric fields."""
    def create_local_menu(self):
        if self.isReadOnly():return read_only_menu(self,self.hasSelectedText(),bool(self.text()))
        menu=QMenu(self);selected=self.hasSelectedText()
        for text,fn,enabled in (
            ('Вырезать\tCtrl+X',self.cut,selected),('Копировать\tCtrl+C',self.copy,selected),
            ('Вставить\tCtrl+V',self.paste,bool(QApplication.clipboard().text())),('Удалить\tDel',lambda:self.insert(''),selected),
            ('Выделить всё\tCtrl+A',self.selectAll,bool(self.text())),('Отменить\tCtrl+Z',self.undo,self.isUndoAvailable()),('Повторить\tCtrl+Y',self.redo,self.isRedoAvailable())):
            menu.addAction(text,fn).setEnabled(enabled and self.isEnabled())
        return menu

    def contextMenuEvent(self,event):
        menu=self.create_local_menu()
        try:menu.exec(event.globalPos())
        finally:menu.deleteLater()
