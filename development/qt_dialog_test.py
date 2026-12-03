"""Run in actual Qt; temporary settings and no Ghidra or user cache."""
import sys,tempfile,time
from pathlib import Path
from unittest.mock import patch
from PySide6.QtWidgets import QApplication,QWidget,QPushButton
from PySide6.QtCore import QTimer,Qt
from PySide6.QtGui import QCloseEvent
from app.ui.qt_dialogs import QMessageBox,MessageText,install_translations
from app.ui.qt_widgets import LocalLineEdit
import app.ui.qt_main as ui


def names(menu):return [a.text().split('\t')[0] for a in menu.actions() if not a.isSeparator()]

def main():
    app=QApplication(sys.argv);app.setStyle('Fusion');install_translations(app)
    app.setStyleSheet((ui.BASE/'style.qss').read_text(encoding='utf-8').replace('@ICONS@',(ui.BASE/'icons').as_posix()))
    parent=QWidget();parent.resize(800,600);parent.show();app.processEvents()
    path='C:\\results\\'+('very_long_directory_name_'*15)+'\\отчёт.json';message='Сохранено:\n'+path+'\nСтатус: OK'
    errors=[]
    def choose(text=None,check=None):
        def action():
            dialogs=[d for d in app.topLevelWidgets() if isinstance(d,QMessageBox) and d.isVisible()]
            assert len(dialogs)==1
            d=dialogs[0]
            try:
                if check:check(d)
            except BaseException as exc:errors.append(exc)
            finally:
                if text is None:d.reject()
                else:next(b for b in d.findChildren(QPushButton) if b.text()==text).click()
        QTimer.singleShot(50,action)
    def check_question(d):
        assert [b.text() for b in d._buttons]==['Да','Нет']
        assert d._default.text()=='Нет' and d.message.toPlainText()==message
        menu=d.message.create_readonly_menu();assert names(menu)==['Копировать','Выделить всё','Копировать сообщение']
        next(a for a in menu.actions() if a.text()=='Копировать сообщение').trigger();assert app.clipboard().text()==message;menu.deleteLater()
        d.message.selectAll();menu=d.message.create_readonly_menu();assert menu.actions()[0].isEnabled();menu.deleteLater()
    with patch('app.ui.qt_dialogs.notify_sound') as sound:
        choose(check=check_question);assert QMessageBox.question(parent,'Изменение отчётов',message)==QMessageBox.StandardButton.No
        choose('Да');assert QMessageBox.question(parent,'Изменение отчётов',message)==QMessageBox.StandardButton.Yes
        choose('ОК');assert QMessageBox.warning(parent,'Предупреждение',message)==QMessageBox.StandardButton.Ok
        choose('ОК');assert QMessageBox.critical(parent,'Ошибка',message)==QMessageBox.StandardButton.Ok
        choose('ОК');assert QMessageBox.information(parent,'Информация',message)==QMessageBox.StandardButton.Ok
        def check_report(d):
            assert d._default.text()=='Закрыть';menu=d.message.create_readonly_menu();assert 'Копировать путь' in names(menu)
            next(a for a in menu.actions() if a.text()=='Копировать путь').trigger();assert app.clipboard().text()==path;menu.deleteLater()
        choose('Открыть отчёт',check_report);assert QMessageBox.report(parent,'Диагностика',message,path)
        choose(check=check_report);assert not QMessageBox.report(parent,'Диагностика',message,path,True)
        assert [c.args[0] for c in sound.call_args_list]==['question','question','warning','error','info','info','warning']
    assert not errors,errors
    edit=LocalLineEdit('проверка');edit.selectAll();menu=edit.create_local_menu();assert names(menu)==['Вырезать','Копировать','Вставить','Удалить','Выделить всё','Отменить','Повторить'];menu.deleteLater()
    edit.setReadOnly(True);menu=edit.create_local_menu();assert names(menu)==['Копировать','Выделить всё'];menu.deleteLater()
    with tempfile.TemporaryDirectory() as tmp,patch.object(ui,'SETTINGS',Path(tmp)/'qt_settings.json'),patch.object(ui,'app_dir',lambda:Path(tmp)):
        w=ui.MainWindow();w.show();app.processEvents()
        class Fake:
            def __init__(self,alive=True):self.running=alive;self.cancelled=False
            def alive(self):return self.running
            def cancel(self):self.cancelled=True
        for diagnostic in (False,True):
            target=w.diagnostics_page if diagnostic else w
            op=Fake();target.operation=op;event=QCloseEvent()
            def ask_no(*_):assert w._close_question;return QMessageBox.StandardButton.No
            with patch.object(QMessageBox,'question',side_effect=ask_no):w.closeEvent(event)
            assert not event.isAccepted() and not op.cancelled and not target.close_pending and not w._close_question
            def ask_finished(*_):
                assert w._close_question;op.running=False;return QMessageBox.StandardButton.Yes
            event=QCloseEvent()
            with patch.object(QMessageBox,'question',side_effect=ask_finished):w.closeEvent(event)
            assert not event.isAccepted() and target.close_pending and not op.cancelled
            target.operation=None;target.close_pending=False
        w._manual_active=True;event=QCloseEvent();w.closeEvent(event);assert not event.isAccepted();w._manual_active=False
        w.close();app.processEvents()
    parent.close();print('Qt dialog test: OK')
if __name__=='__main__':main()
