"""Shared Qt notifications. Explicit Russian actions, plain selectable text and safe defaults."""
import sys
from PySide6.QtCore import Qt, QTranslator, QLibraryInfo
from PySide6.QtGui import QTextOption, QTextDocument, QFontMetrics, QKeySequence
from PySide6.QtWidgets import (QApplication, QDialog, QHBoxLayout, QVBoxLayout,
    QLabel, QTextEdit, QPushButton, QStyle, QFrame, QMessageBox as NativeMessageBox)
from app.ui.qt_widgets import read_only_menu


def center_window(window, parent=None, *, screen_only=False):
    owner=parent.window() if parent is not None else None
    screen=(owner.screen() if owner is not None else window.screen()) or QApplication.primaryScreen()
    if screen is None:return
    area=screen.availableGeometry()
    target=owner.frameGeometry().center() if owner is not None and not owner.isMinimized() and not screen_only else area.center()
    frame=window.frameGeometry();frame.moveCenter(target)
    x=max(area.left(),min(frame.left(),area.right()-frame.width()+1))
    y=max(area.top(),min(frame.top(),area.bottom()-frame.height()+1))
    window.move(x,y)


def exec_centered(dialog):
    dialog.ensurePolished();dialog.layout().activate() if dialog.layout() else None
    center_window(dialog,dialog.parentWidget());return dialog.exec()


def install_translations(app):
    """Native file dialogs follow the OS; Qt's shipped Russian catalog when available."""
    directory=QLibraryInfo.path(QLibraryInfo.LibraryPath.TranslationsPath)
    translators=[]
    for name in ('qtbase_ru','qt_ru'):
        tr=QTranslator(app)
        if tr.load(name,directory):app.installTranslator(tr);translators.append(tr)
    app._dll_translators=translators


def notify_sound(kind):
    if sys.platform=='win32':
        try:
            import winsound
            winsound.MessageBeep({'info':winsound.MB_ICONASTERISK,'warning':winsound.MB_ICONEXCLAMATION,'error':winsound.MB_ICONHAND,'question':winsound.MB_ICONQUESTION}[kind])
        except (ImportError,RuntimeError,OSError):pass
    else:QApplication.beep()


class MessageText(QTextEdit):
    def __init__(self,text,parent=None,path=None):
        super().__init__(parent);self.setObjectName('messageText');self.setReadOnly(True);self.setAcceptRichText(False);self.setFrameShape(QFrame.Shape.NoFrame);self.setWordWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere);self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff);self.setPlainText(str(text));self.path=path

    def create_readonly_menu(self):
        menu=read_only_menu(self,self.textCursor().hasSelection(),not self.document().isEmpty())
        menu.addSeparator();menu.addAction('Копировать сообщение',lambda:QApplication.clipboard().setText(self.toPlainText()))
        if self.path:menu.addAction('Копировать путь',lambda:QApplication.clipboard().setText(self.path))
        return menu

    def keyPressEvent(self,event):
        if event.matches(QKeySequence.StandardKey.Copy) and not self.textCursor().hasSelection():
            QApplication.clipboard().setText(self.toPlainText());event.accept();return
        super().keyPressEvent(event)

    def contextMenuEvent(self,event):
        menu=self.create_readonly_menu()
        try:menu.exec(event.globalPos())
        finally:menu.deleteLater()


class QMessageBox(QDialog):
    """Subset used by DLL Analyzer. Preserve standard result enums and call signatures.

    No affirmative action on Esc, window close or a default Enter in a question.
    Diagnostic success uses the same body and icon with Open report / Close.
    """
    StandardButton=NativeMessageBox.StandardButton
    Icon=NativeMessageBox.Icon
    ButtonRole=NativeMessageBox.ButtonRole
    def __init__(self,parent=None,*,title='',text='',kind='info',path=None):
        super().__init__(parent.window() if parent is not None else None);self.setWindowTitle(title);self.setObjectName('notificationDialog');self.setWindowModality(Qt.WindowModality.WindowModal if parent is not None else Qt.WindowModality.ApplicationModal)
        self.kind=kind;self._chosen=None;self._default=None;self._sounded=False;self._buttons=[]
        outer=QVBoxLayout(self);outer.setContentsMargins(18,16,18,14);outer.setSpacing(14)
        body=QHBoxLayout();body.setSpacing(14);outer.addLayout(body,1)
        icon=QLabel();standard={'info':QStyle.StandardPixmap.SP_MessageBoxInformation,'warning':QStyle.StandardPixmap.SP_MessageBoxWarning,'error':QStyle.StandardPixmap.SP_MessageBoxCritical,'question':QStyle.StandardPixmap.SP_MessageBoxQuestion}[kind]
        icon.setPixmap(self.style().standardIcon(standard).pixmap(36,36));icon.setFixedSize(38,38);body.addWidget(icon,0,Qt.AlignmentFlag.AlignTop)
        self.message=MessageText(text,self,path);body.addWidget(self.message,1)
        buttons=QHBoxLayout();buttons.setSpacing(8);buttons.addStretch();outer.addLayout(buttons);self.button_layout=buttons
        screen=(parent.screen() if parent is not None else self.screen()) or QApplication.primaryScreen()
        area=screen.availableGeometry();desired=max(340,min(720,max((QFontMetrics(self.message.font()).horizontalAdvance(line) for line in str(text).splitlines()),default=0)+110))
        width=max(240,min(desired,area.width()-48));inner=max(120,width-110)
        measure=QTextDocument();measure.setDefaultFont(self.message.font());opt=measure.defaultTextOption();opt.setWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere);measure.setDefaultTextOption(opt);measure.setPlainText(str(text));measure.setTextWidth(inner)
        height=max(48,min(int(measure.size().height())+16,max(48,area.height()-175)))
        self.message.setMinimumHeight(min(height,48));self.resize(width,height+100)

    def add_choice(self,text,result,*,default=False):
        btn=QPushButton(text,self);btn.setMinimumWidth(98);btn.setAutoDefault(False);btn.clicked.connect(lambda _=False,r=result:self.choose(r));self.button_layout.addWidget(btn);self._buttons.append(btn)
        if default:self._default=btn;btn.setDefault(True)
        return btn

    def choose(self,result):self._chosen=result;self.accept()

    def showEvent(self,event):
        super().showEvent(event)
        if self._default:self._default.setFocus(Qt.FocusReason.OtherFocusReason)

    def run(self,fallback):
        if not self._sounded:
            self._sounded=True;notify_sound(self.kind)
            owner=self.parentWidget()
            if owner is not None and (owner.isMinimized() or QApplication.applicationState()!=Qt.ApplicationState.ApplicationActive):
                QApplication.alert(owner,0)
        exec_centered(self)
        return self._chosen if self._chosen is not None else fallback

    @classmethod
    def _standard(cls,parent,title,text,kind,buttons=None,defaultButton=None):
        yes,no,ok,cancel=(cls.StandardButton.Yes,cls.StandardButton.No,cls.StandardButton.Ok,cls.StandardButton.Cancel)
        if buttons is None:buttons=(yes|no) if kind=='question' else ok
        # For a confirmation, the non-destructive action wins unless a caller explicitly requests otherwise.
        default=defaultButton if defaultButton and defaultButton!=cls.StandardButton.NoButton else next((v for v in (no,cancel,ok,yes) if buttons&v),None)
        fallback=next((v for v in (no,cancel,ok) if buttons&v),cls.StandardButton.NoButton)
        dialog=cls(parent,title=title,text=text,kind=kind)
        try:
            for value,name in ((yes,'Да'),(no,'Нет'),(ok,'ОК'),(cancel,'Отмена')):
                if buttons&value:dialog.add_choice(name,value,default=value==default)
            return dialog.run(fallback)
        finally:dialog.deleteLater()

    @classmethod
    def information(cls,parent,title,text,buttons=None,defaultButton=None):return cls._standard(parent,title,text,'info',buttons,defaultButton)
    @classmethod
    def warning(cls,parent,title,text,buttons=None,defaultButton=None):return cls._standard(parent,title,text,'warning',buttons,defaultButton)
    @classmethod
    def critical(cls,parent,title,text,buttons=None,defaultButton=None):return cls._standard(parent,title,text,'error',buttons,defaultButton)
    @classmethod
    def question(cls,parent,title,text,buttons=None,defaultButton=None):return cls._standard(parent,title,text,'question',buttons,defaultButton)

    @classmethod
    def report(cls,parent,title,text,path,warning=False):
        dialog=cls(parent,title=title,text=text,kind='warning' if warning else 'info',path=str(path))
        try:
            dialog.add_choice('Открыть отчёт',True);dialog.add_choice('Закрыть',False,default=True)
            return dialog.run(False)
        finally:dialog.deleteLater()
