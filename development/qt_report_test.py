"""Native Qt integration checks: run via test_qt.bat on Windows."""
import sys,tempfile,time,json
from pathlib import Path
from PySide6.QtWidgets import QApplication,QWidget
from app.ui.qt_dialogs import QMessageBox
from PySide6.QtCore import Qt
from unittest.mock import patch
from app.ui.shared.saved_results import ReportSpec
from app.ui.qt_report_windows import ReportLoader, ReportModel
from app.ui.qt_report_data import SUPPORTED
from app.reports.report_layout import initialize_layout

def main():
    app=QApplication(sys.argv);parent=QWidget();parent.show()
    loader=ReportLoader(parent)
    errors=[]
    def wait():
        end=time.monotonic()+8
        while loader.pending and time.monotonic()<end:app.processEvents();time.sleep(.01)
        assert not loader.pending;app.processEvents()
    with tempfile.TemporaryDirectory() as tmp,patch.object(QMessageBox,'warning',lambda *a:errors.append(a[-1])):
        folder=Path(tmp);root=initialize_layout(folder)
        name='evidence_report.json';path=root/name
        items=[{'name':'B','reference_rva':'0x20','candidates':[{'target_function_rva':'0x99'}]},{'name':'A','reference_rva':'0x10','candidates':[{'target_function_rva':'0x88'}]}]
        path.write_text(json.dumps({'items':items}));original=path.read_bytes()
        spec=ReportSpec(name,'base_analysis');loader.open(folder,spec);wait();assert not errors
        key=(str(folder),name);win=loader.windows[key];assert win.top.model.rowCount()==2
        assert win.parentWidget() is None and win.isWindow() and not win.isModal()
        assert not win.windowFlags() & Qt.WindowType.WindowStaysOnTopHint
        assert win.windowHandle().transientParent() is None
        parent.raise_();parent.activateWindow();app.processEvents()
        win.top.table.selectRow(0);app.processEvents();assert win.bottom.model.rowCount()==1
        record=win.top.selected_record();expected=record['candidates'][0]['target_function_rva'];assert win.bottom.model.rows[0][1][1]==expected
        win.top.model.sort(1,Qt.SortOrder.AscendingOrder);app.processEvents();assert win.top.selected_record() is record
        assert win.bottom.model.rows[0][1][1]==expected
        win.top.copy_selected();assert record['reference_rva'] in app.clipboard().text()
        win.query.setText('does-not-exist');app.processEvents();assert win.top.model.rowCount()==0 and win.bottom.model.rowCount()==0
        win.query.clear();app.processEvents();assert win.top.model.rowCount()==2
        win.resize(650,420);app.processEvents();assert win.top.isVisible() and win.bottom.isVisible()
        assert path.read_bytes()==original
        items.append({'name':'C','reference_rva':'0x30','candidates':[]});path.write_text(json.dumps({'items':items}));loader.open(folder,spec);wait()
        refreshed=loader.windows[key];assert refreshed.top.model.rowCount()==3 and refreshed.size().width()==650 and refreshed.size().height()==420
        raw='analysis_summary.json';(root/raw).write_text('{"target":{"name":"demo.dll"}}');loader.open(folder,ReportSpec(raw));wait();assert 'demo.dll' in loader.windows[(str(folder),raw)].text.toPlainText()
        bad='deep_review.json';(root/bad).write_text('{');loader.open(folder,ReportSpec(bad));wait();assert errors and (str(folder),bad) not in loader.windows
        textname='positional_review.json'
        (root/textname).write_text(json.dumps({'schema':1,'summary':{'groups':1,'candidates':0,'review_leads':0},'items':[{'names':['Alpha'],'source_rva':'0x10','status':'REVIEW','leader_for_review':None,'candidate_count':0,'best_pair':None,'best_observed_candidate':None,'candidate_run_missing':0,'train_margin_to_second_candidate':None,'table_margin_to_second_observed_table':None,'leave_one_out_min_train_margin':None,'candidates':[]}],'pair_identity':{'known_sha256':'a','target_sha256':'b'}}))
        (root/raw).write_text(json.dumps({'known':{'sha256':'a'},'target':{'sha256':'b'}}))
        loader.open(folder,ReportSpec(textname));wait();tw=loader.windows[(str(folder),textname)]
        assert tw.top.model.rowCount()==1 and 'Alpha' in tw.detail.toPlainText()
        tw.top.search.setText('missing');app.processEvents();assert not tw.detail.toPlainText()
        tw.top.search.clear();tw.top.table.selectRow(0);app.processEvents();assert 'Alpha' in tw.detail.toPlainText()
        # Additional native Qt window families, including an interactive map and manual confirmation.
        from app.ui.qt_report_extra_data import ADAPTIVE, LOCAL
        from app.ui.qt_results_tools import SPECS
        import os
        sha='a'*64
        (root/'analysis_summary.json').write_text(json.dumps({'known':{'sha256':sha},'auto_location':{'status':'ok'},'adaptive_candidates':{'status':'ok'}}))
        (root/ADAPTIVE[0]).write_text(json.dumps({'known_sha256':sha,'items':[{'section':'s','name':'Alpha','source_rva':'0x10'}]}))
        (root/ADAPTIVE[1]).write_text(json.dumps({'items':[]}))
        loader.open(folder,next(s for s in SPECS if s.files==ADAPTIVE));wait()
        aw=loader.windows[(str(folder),ADAPTIVE)];assert len(aw.pages)==2 and aw.pages[0].page.action
        ap=aw.pages[0];ap.top.table.selectRow(0);app.processEvents();assert 'Источник' in ap.detail.toPlainText()
        with patch.dict(os.environ,{'DLL_ANALYZER_LOCATION_HOME':str(folder/'test_overrides')}),patch.object(QMessageBox,'question',return_value=QMessageBox.StandardButton.No):
            ap.confirm();assert not (folder/'test_overrides').exists()
        with patch.dict(os.environ,{'DLL_ANALYZER_LOCATION_HOME':str(folder/'test_overrides')}),patch.object(QMessageBox,'question',return_value=QMessageBox.StandardButton.Yes),patch.object(QMessageBox,'information',lambda *a:None):
            ap.confirm();assert (folder/'test_overrides'/sha/'location_overrides_v1.json').is_file()
        pred={'expected_rva':'0x8','mode_delta':'-0x8','support':1,'total':1,'left_anchors':1,'right_anchors':0}
        item={'name':'Alpha','reference_rva':'0x10','local_prediction':pred,'decision':'REVIEW','local_order':['0x8'],'candidates':[{'target_rva':'0x8','delta':'-0x8','distance_hex':'0x0','position_fit':'MATCH','sources':['VT']}]}
        (root/LOCAL).write_text(json.dumps({'schema':'dll_analyzer_local_rva_v1','items':[item]}))
        (root/'local_alignment_map.json').write_text(json.dumps({'schema':'dll_analyzer_local_rva_v1','segments':[{'first_source_rva':'0x10','last_source_rva':'0x20','delta':'-0x8','anchor_count':1}]}))
        loader.open(folder,next(s for s in SPECS if s.files==LOCAL));wait();lp=loader.windows[(str(folder),LOCAL)].pages[0]
        assert lp.chart is not None;lp.top.table.selectRow(0);app.processEvents();assert lp.bottom.model.rowCount()==1
        assert lp.chart.marker==(16,-8);lp.chart.zoom('x',.625);lp.chart.reset();lp.chart.go_segment();app.processEvents()
        assert lp.top.selected_record() is not None and not lp.chart.canvas.grab().isNull()
        suite='experimental_v155/suite_review.json';(root/suite).parent.mkdir(parents=True,exist_ok=True)
        (root/suite).write_text(json.dumps({'status':'OK','module_summary':[{'module':'fileexists','status':'OK','groups':1,'details':1,'warnings':0,'error':''}]}))
        (root/suite).with_name('fileexists.json').write_text('{"note":"sample report"}')
        loader.open(folder,next(s for s in SPECS if s.files==suite));wait();sp=loader.windows[(str(folder),suite)].pages[0];sp.top.table.selectRow(0);app.processEvents();assert 'sample report' in sp.detail.toPlainText()
        all_windows=list(loader.windows.values());loader.shutdown();assert not loader.windows and not loader.pending
        assert all(not w.isVisible() for w in all_windows)
        loader.open(folder,spec);assert not loader.pending
    parent.close();print('Qt report integration: OK')
if __name__=='__main__':main()
