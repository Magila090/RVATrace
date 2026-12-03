"""Qt integration tests; temporary results, no Ghidra, no actual user cache."""
import sys,time,tempfile,json
from pathlib import Path
from unittest.mock import patch
from PySide6.QtWidgets import QApplication
from app.ui.qt_dialogs import QMessageBox
from PySide6.QtCore import QTimer
import app.ui.qt_main as ui
from app.reports.report_layout import initialize_layout,report_root
from app.ui.qt_manual_export import ManualExport,run_write
from app.ui.qt_diagnostic_tools import report_spec

def main():
    app=QApplication(sys.argv);app.setStyle('Fusion')
    with tempfile.TemporaryDirectory() as tmp:
        base=Path(tmp);single=base/'single';single.mkdir();root=initialize_layout(single);(root/'analysis_summary.json').write_text('{"target":{"name":"demo.dll"}}');(root/'table_family_review.json').write_text('{}')
        batch=base/'batch';batch.mkdir();initialize_layout(batch,batch=True);pair=batch/'steamclient';pair.mkdir();pr=initialize_layout(pair);(pr/'pipeline_status.json').write_text('{"status":"CANCELLED"}');(pr/'table_family_review.json').write_text('{}')
        with patch.object(ui,'SETTINGS',base/'qt_settings.json'),patch.object(ui,'app_dir',lambda:base),patch.object(QMessageBox,'warning',lambda *a:None):
            w=ui.MainWindow();w.show();w.tabs.setCurrentIndex(3);p=w.diagnostics_page
            def wait(predicate):
                end=time.monotonic()+10
                while predicate() and time.monotonic()<end:app.processEvents();time.sleep(.01)
                assert not predicate()
                for _ in range(8):app.processEvents()
            idle=lambda:w.history_loading or p.worker is not None or p.pending is not None or p.refresh_delay.isActive()
            wait(idle);assert all(len(bs)==29 for bs in p.buttons);assert p.folder is None
            assert p.status.text().startswith('Одна пара DLL · Доступно действий: ')
            assert p.cards[0][1].text()=='Одна пара DLL' and p.cards[0][2].text()=='Папка отчётов не выбрана.'
            w.load_results(single);wait(idle);assert p.folder==single and p.buttons[0]['positional'].isEnabled() and not p.buttons[0]['references'].isEnabled()
            assert not p.cards[0][0].isHidden() and p.cards[1][0].isHidden()
            p.groups[0][0].header.setChecked(True);p.set_folder(batch,interactive=True);wait(idle);assert len(p.data)==2 and p.folder==batch and w.output.text()==str(single)
            assert p.groups[1][0].header.isChecked() and p.buttons[0]['positional'].isEnabled() and not p.buttons[1]['positional'].isEnabled()
            w.resize(1250,820);wait(lambda:p.layout_timer.isActive());assert p.layout_key==(True,True)
            w.resize(760,500);wait(lambda:p.layout_timer.isActive());assert p.layout_key==(True,False)
            p.set_folder(single);wait(idle)
            # No writes on declined original changes.
            with patch.object(QMessageBox,'question',return_value=QMessageBox.StandardButton.No):p.invoke(0,'positional');assert p.operation is None
            # Real page lifecycle with a fake computation and a real temporary file, no Ghidra.
            def runner(key,values,post,truth):
                from app.reports.report_layout import report_root
                root=report_root(values['out']);(root/'positional_review.json').write_text('{"status":"OK"}');return {'folder':values['out'],'filename':'positional_review.json','details':'test'}
            # Auto-close the native completion dialog, selecting Close.
            def close_dialog():
                for widget in app.topLevelWidgets():
                    if isinstance(widget,QMessageBox) and widget.isVisible():widget.reject()
            timer=QTimer();timer.timeout.connect(close_dialog);timer.start(20)
            with patch.object(QMessageBox,'question',return_value=QMessageBox.StandardButton.Yes),patch('app.ui.qt_diagnostic_runners.run_action',runner):
                p.invoke(0,'positional');assert w.is_busy();wait(lambda:p.operation is not None or idle());assert not w.is_busy()
            timer.stop();assert (root/'positional_review.json').is_file()
            # Diagnostic-specific raw viewer not part of the 40 saved-report buttons.
            name='vt_review/evidence_report.json';(root/name).parent.mkdir(parents=True,exist_ok=True);(root/name).write_text('{"test":"vt"}')
            loader=w.results_page.loader;loader.open(single,report_spec(name),diagnostic=True);wait(lambda:bool(loader.pending));assert 'Сверка' in loader.windows[(str(single),name)].windowTitle()
            # Manual confirmation: grouped aliases and rejection of unsafe rows.
            rows=[]
            for section,rva,ok in [('a','0x10',True),('b','0x10',True),('c','0x20',False)]:
                rows.append(dict(section=section,name=section,old_rva=rva,new_rva='0x30',decision='REVIEW',target_signature_uniqueness='UNIQUE',warnings=[],eligible=ok,reference_signature='AA',target_signature='AA',signature_changed_fixed_bytes=0))
            review={'rows':rows,'known_sha256':'a','target_sha256':'b','reference_toml_sha256':'c','proposal_sha256':'d'}
            dlg=ManualExport(w,review,{'out':str(single)});dlg.table.table.selectRow(0);dlg.apply(True);assert dlg.approved=={'a','b'}
            dlg.table.table.selectRow(2)
            with patch.object(QMessageBox,'critical',lambda *a:None):dlg.apply(True);assert 'c' not in dlg.approved
            assert run_write(dlg,lambda:42)==42
            dlg.close();w.close();app.processEvents()
    print('Qt diagnostics test: OK')
if __name__=='__main__':main()
