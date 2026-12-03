"""Qt results browser integration and resize test on temporary reports only."""
import sys,time,tempfile,json
from pathlib import Path
from unittest.mock import patch
from PySide6.QtWidgets import QApplication
from app.ui.qt_dialogs import QMessageBox
import app.ui.qt_main as ui
from app.reports.report_layout import initialize_layout
from app.ui.qt_results_tools import SPECS


def main():
    app=QApplication(sys.argv);app.setStyle('Fusion')
    app.setStyleSheet((ui.BASE/'style.qss').read_text(encoding='utf8').replace('@ICONS@',(ui.BASE/'icons').as_posix()))
    with tempfile.TemporaryDirectory() as folder:
        base=Path(folder);a=base/'single';a.mkdir();r=initialize_layout(a);(r/'analysis_summary.json').write_text(json.dumps({'target':{'name':'demo.dll'}}));(r/'matching_review.json').write_text('{}')
        b=base/'batch';b.mkdir();initialize_layout(b,batch=True);pair=b/'steamclient';pair.mkdir();r=initialize_layout(pair);(r/'pipeline_status.json').write_text('{"status":"CANCELLED"}');(r/'matching_review.json').write_text('{}')
        with patch.object(ui,'SETTINGS',base/'qt_settings.json'),patch.object(ui,'app_dir',lambda:base),patch.object(QMessageBox,'warning',lambda *a:None):
            w=ui.MainWindow();w.show();w.tabs.setCurrentIndex(2);p=w.results_page
            def settle():
                for _ in range(8):app.processEvents()
            def wait():
                end=time.monotonic()+8
                while (w.history_loading or p.worker is not None or p.pending is not None) and time.monotonic()<end:app.processEvents();time.sleep(.01)
                assert not w.history_loading and p.worker is None and p.pending is None;settle()
            assert len(p.buttons[0])==len(p.buttons[1])==40 and len(p.groups[0])==6
            assert not any(g.header.isChecked() for group in p.groups for g in group)
            assert not p.open_button.isEnabled() and not p.refresh_button.isEnabled()
            assert p.status.text()=='Одна пара DLL · Доступно отчётов: 0'
            assert p.cards[0][1].text()=='Одна пара DLL' and p.cards[0][2].text()=='Папка отчётов не выбрана.'
            assert len(p.cards[0])==3
            w.main_group.button(0).click();w.load_results(a);wait();assert p.folder==a and w.output.text()==str(a)
            assert p.data.double is False and p.cards[1][0].isHidden()
            assert p.cards[0][1].text()=='demo.dll'
            assert p.status.text().startswith('Одна пара DLL · Доступно отчётов: ')
            assert p.cards[0][2].text()==p.data.pairs[0].summary
            ix=next(i for i,s in enumerate(SPECS) if s.files=='matching_review.json');assert p.indicators[0][ix][0].text()=='Есть файл'
            assert p.buttons[0][ix].isEnabled() and 'не перенесено' not in p.buttons[0][ix].toolTip()
            p.groups[0][1].header.setChecked(True);p.set_folder(b,interactive=True);wait()
            assert p.folder==b and p.data.double and w.output.text()==str(a) and w.current_mode==0
            assert p.groups[0][1].header.isChecked() and p.groups[1][1].header.isChecked()
            assert p.pair_tools[0].isEnabled() and not p.pair_tools[1].isEnabled()
            assert 'Остановлен' in p.cards[0][2].text()
            w.resize(1250,820);settle();assert p.layout_key==(True,True)
            assert p.grid.getItemPosition(p.grid.indexOf(p.cards[1][0]))[:2]==(0,1)
            w.resize(760,500);settle();assert p.layout_key==(True,False)
            assert p.grid.getItemPosition(p.grid.indexOf(p.cards[1][0]))[:2]==(1,0)
            p.groups[1][1].header.setChecked(False);p.refresh();wait();assert p.groups[0][1].header.isChecked() and not p.groups[1][1].header.isChecked()
            (r/'matching_review.json').unlink();p.refresh();wait();assert p.indicators[0][ix][0].text()=='Нет файла'
            p.set_folder(base/'invalid',interactive=True);wait();assert p.folder==b and 'Не удалось' in p.status.text()
            p.set_folder(a);p.set_folder(b);wait();assert p.folder==b
            with patch.object(w,'is_busy',lambda:True):p.update_controls();assert not p.choose_button.isEnabled() and not p.refresh_button.isEnabled()
            p.update_controls();assert p.choose_button.isEnabled()
            w.close();settle()
    print('Qt results test: OK (selection, main sync, independence, layouts, refresh, disabled viewers)')

if __name__=='__main__':main()
