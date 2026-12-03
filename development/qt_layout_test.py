"""Qt geometry/menu regression. Temporary settings; no Ghidra or cache deletion."""
import sys,tempfile
from pathlib import Path
from unittest.mock import patch
from PySide6.QtCore import QPoint
from PySide6.QtGui import QFont
from PySide6.QtWidgets import QApplication,QPushButton,QFrame
import app.ui.qt_main as ui
from app.ui.qt_widgets import ReadOnlyText


def main():
    app=QApplication(sys.argv);app.setStyle('Fusion')
    if sys.platform=='win32':app.setFont(QFont('Segoe UI',10))
    app.setStyleSheet((ui.BASE/'style.qss').read_text(encoding='utf8').replace('@ICONS@',(ui.BASE/'icons').as_posix()))
    with tempfile.TemporaryDirectory() as folder:
        base=Path(folder)
        with patch.object(ui,'SETTINGS',base/'qt_settings.json'),patch.object(ui,'app_dir',lambda:base):
            w=ui.MainWindow();w.show();w.tabs.setCurrentIndex(1);w.settings_tabs.setCurrentIndex(1);w.resize(900,650)
            def settle():
                for _ in range(5):app.processEvents()
            settle()
            assert ui.VERSION=='0.24.0.1'
            assert [b.text() for b in w.settings_footer.findChildren(QPushButton)]==['Сбросить настройки']
            assert not any(x.objectName()=='status' for x in w.findChildren(QFrame))
            assert w.settings_status.parentWidget() is w.reset_button.parentWidget()
            assert abs(w.settings_status.geometry().center().y()-w.reset_button.geometry().center().y())<=2
            assert str(ui.SETTINGS) in w.settings_status.toolTip()
            assert w.save_settings() and ui.SETTINGS.is_file()
            stack=w.settings_pairs
            def check_gap():
                assert stack.currentWidget().isVisible() and stack.widget(1-stack.currentIndex()).isHidden()
                gap=stack.y()-(w.settings_picker.y()+w.settings_picker.height())
                assert 0<=gap<=20,f'Unexpected space after mode selector: {gap}'
                assert stack.currentWidget().y()<=2
            check_gap();single=stack.height()
            w.settings_group.button(1).click();settle();check_gap();double=stack.height();assert double>single,(single,double)
            w.settings_group.button(0).click();settle();check_gap();assert abs(stack.height()-single)<=4,(single,stack.height())
            assert w.current_mode==1 and w.main_group.checkedId()==1
            page=w.cache_page;page.invalid=False
            page.summary.setText('Размер: 12 ГиБ | Библиотек: 42 | Записей: 105 | Свободно: 144 ГиБ')
            page.status.setText('Размер — сумма размеров файлов; фактически освобождённое место может отличаться. Дата — изменение файлов, не последнее использование.')
            w.settings_tabs.setCurrentIndex(3)
            def y(widget):return widget.mapTo(page.cache_card,QPoint(0,0)).y()
            def ordered(a,b):assert y(a)+a.height()<=y(b),(a.objectName(),b.objectName(),y(a),a.height(),y(b))
            for width,height in ((1100,820),(820,650),(720,480),(1000,850),(720,480)):
                w.resize(width,height);settle();assert page.table.height()>=page.table.minimumHeight()
                widgets=(page.path,page.summary,page.refresh_button,page.query,page.table,page.all_button,page.related_button,page.selection,page.status)
                for a,b in zip(widgets,widgets[1:]):ordered(a,b)
                for widget in (page.path,page.query,page.category,page.refresh_button,page.delete_button):
                    assert widget.height()>=widget.minimumSizeHint().height(),(widget.objectName(),widget.height())
                if height==480:assert page.scroll.verticalScrollBar().maximum()>0
            page.scroll.verticalScrollBar().setValue(page.scroll.verticalScrollBar().maximum());settle()
            assert page.category.view().objectName()=='comboPopup' and page.category.count()==4
            for i in range(page.category.count()):page.category.setCurrentIndex(i);settle()
            text=ReadOnlyText(w);text.setPlainText('Путь: '+str(base));m=text.create_readonly_menu();acts=m.actions()
            assert [a.text().split('\t')[0] for a in acts]==['Копировать','Выделить всё']
            assert not acts[0].isEnabled() and acts[1].isEnabled();acts[1].trigger();m.deleteLater()
            m=text.create_readonly_menu();assert m.actions()[0].isEnabled();m.actions()[0].trigger();assert app.clipboard().text()==text.toPlainText();m.deleteLater()
            text.deleteLater();w.close();settle()
    print('Qt layout test: OK (footer, modes, compact cache, filter, readonly menu)')

if __name__=='__main__':main()
