from PySide6.QtCore import Qt
from PySide6.QtGui import QTextCursor,QTextDocument,QShortcut,QKeySequence
from PySide6.QtWidgets import QPlainTextEdit,QApplication,QMenu

class LogView(QPlainTextEdit):
    def __init__(self, parent=None):
        super().__init__(parent);self.setReadOnly(True);self.setUndoRedoEnabled(False)
        self.open_search=lambda:None
        self._find_shortcut=QShortcut(QKeySequence.StandardKey.Find,self);self._find_shortcut.activated.connect(lambda:self.open_search())
    def append_lines(self,lines):
        if not lines:return
        bar=self.verticalScrollBar();h=self.horizontalScrollBar();follow=bar.value()>=bar.maximum()-1 and not self.textCursor().hasSelection()
        y,x=bar.value(),h.value();old=self.textCursor()
        cursor=QTextCursor(self.document());cursor.movePosition(QTextCursor.MoveOperation.End)
        cursor.insertText(('\n' if not self.document().isEmpty() else '')+'\n'.join(lines))
        if follow:
            self.setTextCursor(cursor);bar.setValue(bar.maximum())
        else:
            self.setTextCursor(old);bar.setValue(y);h.setValue(x)
    def jump(self,end):
        c=self.textCursor();c.movePosition(QTextCursor.MoveOperation.End if end else QTextCursor.MoveOperation.Start);self.setTextCursor(c);self.ensureCursorVisible()
    def find_text(self,text,back=False):
        if not text:return False
        flags=QTextDocument.FindFlag.FindBackward if back else QTextDocument.FindFlag(0)
        if self.find(text,flags):return True
        old=self.textCursor();self.jump(back)
        if self.find(text,flags):return True
        self.setTextCursor(old);return False
    def contextMenuEvent(self,event):
        m=QMenu(self);a=m.addAction('Копировать',self.copy);a.setEnabled(self.textCursor().hasSelection());m.addAction('Выделить всё',self.selectAll)
        m.addAction('Копировать весь журнал',lambda:QApplication.clipboard().setText(self.toPlainText()));m.addAction('Найти',self.open_search);m.addSeparator();m.addAction('В начало журнала',lambda:self.jump(False));m.addAction('В конец журнала',lambda:self.jump(True));m.exec(event.globalPos())
