"""Run after installing Qt, using temporary inputs and a fake pair runner.
This exercises the UI/adapter integration without invoking Ghidra or using user data.
"""
import os, tempfile, time, sys, json
from pathlib import Path
from unittest.mock import patch
import importlib.abc

class NoLegacyToolkit(importlib.abc.MetaPathFinder):
    def find_spec(self,fullname,path=None,target=None):
        if fullname.split('.')[0] in ('tkinter','tkinterdnd2','_tkinter'):
            raise AssertionError('Removed toolkit imported: '+fullname)

sys.meta_path.insert(0,NoLegacyToolkit())
from PySide6.QtWidgets import QApplication
from app.version import APP_VERSION
from app.ui.qt_dialogs import QMessageBox
from app.ui.shared.preferences import load_preferences
from app.ui.qt_paths import PathEdit
from app.core.cache_manager import OperationGate
import app.ui.qt_main as ui
import app.ui.qt_backend as backend
from app.reports.report_layout import initialize_layout
from app.core.analysis_control import phase, PHASES


def main():
    app=QApplication(sys.argv);app.setStyle('Fusion')
    from app.ui.qt_branding import configure_application
    icon=configure_application(app);assert not icon.isNull() and app.applicationName()=='RVATrace'
    assert app.applicationVersion()==APP_VERSION
    app.setStyleSheet((ui.BASE/'style.qss').read_text(encoding='utf8').replace('@ICONS@',(ui.BASE/'icons').as_posix()))
    with tempfile.TemporaryDirectory() as folder:
        base=Path(folder);calls=[]
        def fake(*args,progress,**kwargs):
            calls.append(args);root=initialize_layout(args[-1]);phase(PHASES[0]);progress('smoke test');return {'result_dir':str(root),'pipeline':{'status':'OK'}}
        class TestOperation(backend.AnalysisOperation):
            def __init__(self,req):
                from app.core.cache_manager import OperationGate
                super().__init__(req,fake,OperationGate(base/'gate.lock'))
        with patch.object(ui,'SETTINGS',base/'qt_settings.json'),patch.object(ui,'app_dir',lambda:base),patch.object(ui,'AnalysisOperation',TestOperation),patch.object(backend,'path_issues',lambda *a:[]),patch.object(QMessageBox,'information',lambda *a:None),patch.object(QMessageBox,'warning',lambda *a:None),patch.object(QMessageBox,'critical',lambda *a:None),patch.object(QMessageBox,'question',lambda *a:QMessageBox.StandardButton.Yes):
            w=ui.MainWindow();w.show();app.processEvents();assert w.windowTitle()=='RVATrace v'+APP_VERSION and not w.windowIcon().isNull()
            assert w.tabs.count()==4 and len(w.checks)==25 and len(w.export_checks)==6
            assert not w.export_button.isEnabled()
            assert w.current_mode==w.main_group.checkedId()==w.pairs.currentIndex()==w.export_stack.currentIndex()==1
            assert not w.full_log and w.logmode.text()=='Обычный журнал'
            assert w.theme_select.currentData()=='dark'
            w.add_log('phase example',True);w.add_log('verbose example')
            assert 'phase example' in w.log.toPlainText() and 'verbose example' not in w.log.toPlainText()
            w.toggle_log_mode();assert 'verbose example' in w.log.toPlainText()
            assert w.log.maximumBlockCount()==0
            for key,edit in w.main_fields.items():
                path=base/(key+'.dll');path.write_bytes(key.encode());edit.setText(str(path))
            for slot in backend.SLOTS:
                path=base/(slot+'.known.dll');path.write_bytes(slot.encode());w.fields[slot+'.known'].setText(str(path))
            w.fields['single_results_base'].setText(str(base/'single'));w.fields['batch_results_base'].setText(str(base/'batch'))
            folders=[]
            for mode in (0,1):
                w.main_group.button(mode).click();app.processEvents();w.start_button.click()
                deadline=time.monotonic()+10
                while w.operation is not None and time.monotonic()<deadline:app.processEvents();time.sleep(.01)
                assert w.operation is None and w.percent.text()=='100%' and Path(w.output.text()).is_dir()
                assert w.start_button.isEnabled() and not w.stop_button.isEnabled()
                folders.append(w.output.text());assert 'smoke test' in w.log.toPlainText()
                w.toggle_log_mode();assert 'Подготовка' in w.log.toPlainText() and 'smoke test' not in w.log.toPlainText()
                w.toggle_log_mode();assert 'smoke test' in w.log.toPlainText()
            assert len(calls)==3
            w.main_group.button(0).click();assert w.output.text()==folders[0]
            w.load_results(folders[0]);deadline=time.monotonic()+8
            while w.history_loading and time.monotonic()<deadline:app.processEvents();time.sleep(.01)
            assert w.historical and not w.history_loading
            w.main_group.button(1).click();assert w.output.text()==folders[1] and not w.historical
            w.main_group.button(0).click();assert w.historical and w.output.text()==folders[0]
            w.log.setPlainText('alpha beta alpha');w.log.jump(False);w.log_search.setText('alpha');w.find_log();assert w.log.textCursor().selectedText()=='alpha'
            w.find_log();assert w.log.textCursor().selectionStart()==11
            w.find_log();assert w.log.textCursor().selectionStart()==0
            w.log.setPlainText('\n'.join(str(i) for i in range(4500)));assert w.log.blockCount()==4500
            w.log.selectAll();w.log.append_lines(['last']);assert w.log.textCursor().hasSelection()
            def wait(predicate):
                end=time.monotonic()+8
                while not predicate() and time.monotonic()<end:app.processEvents();time.sleep(.01)
                assert predicate()
            assert isinstance(w.output,PathEdit) and w.output.isReadOnly()
            m=w.output.create_path_menu();assert [a.text().split('\t')[0] for a in m.actions() if not a.isSeparator()]==['Копировать','Выделить всё','Копировать абсолютный путь','Показать в Проводнике'];m.deleteLater()
            w.fields['ghidra'].setText('./Ghidra');w.checks['auto_vt'].setChecked(False)
            w.fields['steamclient.vt'].setText('client.csv');w.main_group.button(1).click();app.processEvents()
            assert 'steamui' in w.algorithm_notice.text()
            assert any('steamui' in t.text() for t in w.algorithm_states.values())
            wait(lambda:ui.SETTINGS.is_file() and load_preferences(ui.SETTINGS,backend.DEFAULTS)[0]['ghidra']=='./Ghidra')
            persisted=json.loads(ui.SETTINGS.read_text())['settings'];assert set(persisted)==set(backend.DEFAULTS)
            assert not persisted['auto_vt'] and 'single.target' not in persisted
            w.set_checks(None);assert w.checks['auto_vt'].isChecked() and not w.checks['interior_alignment'].isChecked()
            root=base/'test_cache';h='a'*64;project=root/h/('ghidra_'+'1'*12);project.mkdir(parents=True)
            (project/'analysis_ok.json').write_text(json.dumps({'dll_sha256':h,'dll_name':'sample.dll'}));(project/'DLLAnalysis.gpr').write_bytes(b'project');(project/'DLLAnalysis.rep').mkdir();(project/'DLLAnalysis.rep'/'db').write_bytes(b'12345')
            unknown=root/'unknown';unknown.mkdir();(unknown/'keep').write_text('protected')
            w.fields['cache'].setText(str(root));w.tabs.setCurrentIndex(1);w.settings_tabs.setCurrentIndex(3)
            page=w.cache_page;wait(lambda:page.data is not None and not page.scanning)
            assert page.model.rowCount()==2
            page.query.setText('sample.dll');assert page.model.rowCount()==1;page.query.clear();page.select_all()
            assert len(page.current())==1 and page.delete_button.isEnabled()
            with patch.object(QMessageBox,'question',lambda *a:QMessageBox.StandardButton.No):page.delete()
            assert project.exists() and not page.deleting
            with patch('app.ui.qt_cache_page.OperationGate',lambda:OperationGate(base/'gate.lock')):
                page.delete();assert page.deleting and not w.start_button.isEnabled();wait(lambda:not page.deleting and page.data is not None and not page.scanning)
            assert not project.exists() and (unknown/'keep').exists() and page.model.rowCount()==1
            w.fields['cache'].setText(str(base/'missing'));wait(lambda:page.data is not None and page.data.root==base/'missing')
            assert not (base/'missing').exists()
            w.tabs.setCurrentIndex(0);w.resize(900,650);app.processEvents();w.track_window();w.save_settings(explicit=True)
            geometry=w.persisted_snapshot()['window_geometry'];w.reset_settings();assert w.persisted_snapshot()['window_geometry']==geometry
            assert w.fields['cache'].text()==backend.DEFAULTS['cache'] and (unknown/'keep').exists()
            assert w.main_fields['single.target'].text() and w.output.text()
            w.close();w2=ui.MainWindow();w2.show();app.processEvents();assert w2.fields['cache'].text()==backend.DEFAULTS['cache'];assert not w2.main_fields['single.target'].text();assert not w2.output.text();assert w2.current_mode==w2.main_group.checkedId()==w2.pairs.currentIndex()==w2.export_stack.currentIndex()==1;assert not w2.full_log and w2.logmode.text()=='Обычный журнал';w2.close()
    print('Qt smoke test: OK (mock engine, single and batch, settings and real temporary cache)')
if __name__=='__main__':main()
