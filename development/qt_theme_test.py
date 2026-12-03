"""Run with actual Qt (test_qt.bat). No Ghidra, real settings, cache or results."""
import sys,tempfile
from pathlib import Path
from unittest.mock import patch
from PySide6.QtGui import QPalette
from PySide6.QtWidgets import QApplication,QDialog,QVBoxLayout
import app.ui.qt_main as ui
from app.ui.qt_theme import current_theme
from app.ui.qt_theme_data import PALETTES
from app.ui.qt_report_windows import ReportTable,ReportText
from app.ui.qt_dialogs import QMessageBox
from app.ui.qt_local_map import QtLocalMap
from app.ui.shared.local_alignment_chart import Segment
from app.ui.shared.preferences import save_preferences,load_preferences
from app.ui.qt_backend import DEFAULTS


def main():
    app=QApplication(sys.argv);app.setStyle('Fusion')
    def settle():
        for _ in range(5):app.processEvents()
    with tempfile.TemporaryDirectory() as folder:
        base=Path(folder);settings=base/'qt_settings.json'
        save_preferences(settings,{**DEFAULTS,'theme':'light','single_results_base':'./one','batch_results_base':'./two'})
        with patch.object(ui,'SETTINGS',settings),patch.object(ui,'app_dir',lambda:base):
            w=ui.MainWindow();w.show();settle();assert current_theme()=='light'
            assert [w.theme_select.itemText(i) for i in range(3)]==['Светлая','Тёмная','Системная']
            w.tabs.setCurrentIndex(1);w.settings_tabs.setCurrentIndex(0);settle()
            before=w.analysis_inputs();exports=w.export_snapshot();paths={k:e.text() for k,e in w.fields.items()}
            w.log.setPlainText('alpha beta');w.log.selectAll();icon=w.start_button.icon().cacheKey()
            dialog=QDialog();dialog.resize(700,600);layout=QVBoxLayout(dialog)
            table=ReportTable(('RVA','Значение'));table.set_rows([(1,('0x10','alpha')),(2,('0x20','beta'))]);layout.addWidget(table)
            text=ReportText();text.setPlainText('Проверка текста отчёта');layout.addWidget(text)
            chart=QtLocalMap([Segment(0x10,0x20,-16,2,1,0),Segment(0x30,0x40,32,3,2,1)]);layout.addWidget(chart)
            dialog.show();settle();table.table.selectRow(1);settle();selected=table.selected_record()
            msg=QMessageBox(w,title='Проверка',text='Путь: C:/sample/test',kind='info');msg.add_choice('ОК',True,default=True)
            for mode in ('dark','light','dark'):
                w.theme_select.setCurrentIndex(w.theme_select.findData(mode));settle()
                p=PALETTES[mode];assert current_theme()==mode
                assert app.palette().color(QPalette.ColorRole.Window).name()==p['window']
                assert app.palette().color(QPalette.ColorRole.Base).name()==p['field']
                assert app.palette().color(QPalette.ColorRole.Text).name()==p['text']
                assert table.model.rowCount()==2 and table.selected_record()==selected
                assert w.log.toPlainText()=='alpha beta' and w.log.textCursor().hasSelection()
                assert w.analysis_inputs()==before and w.export_snapshot()==exports
                assert {k:e.text() for k,e in w.fields.items()}==paths
                assert msg.message.toPlainText()=='Путь: C:/sample/test'
                assert text.toPlainText()=='Проверка текста отчёта'
                assert not chart.canvas.grab().isNull()
            assert w.start_button.icon().cacheKey()!=icon and not w.start_button.icon().isNull()
            with patch('app.ui.qt_theme.system_is_dark',return_value=False):
                w.theme_select.setCurrentIndex(w.theme_select.findData('system'));settle();assert current_theme()=='light'
            with patch('app.ui.qt_theme.system_is_dark',return_value=True):
                w.theme_manager.refresh_system();settle();assert current_theme()=='dark'
            assert w.theme_manager.timer.isActive()
            w.theme_select.setCurrentIndex(w.theme_select.findData('dark'));assert not w.theme_manager.timer.isActive()
            w.save_settings(explicit=True);assert load_preferences(settings,DEFAULTS)[0]['theme']=='dark'
            msg.deleteLater();dialog.close();w.close();settle()
            w=ui.MainWindow();w.show();settle();assert current_theme()=='dark' and w.theme_select.currentData()=='dark'
            assert w.fields['single_results_base'].text()=='./one' and w.fields['batch_results_base'].text()=='./two'
            w.close();settle()
    print('Qt theme test: OK (live switch, system mode, palette, icons, graph, saved paths and settings)')

if __name__=='__main__':main()
