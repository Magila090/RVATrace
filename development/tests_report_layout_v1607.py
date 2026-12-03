"""Grouped/flat report compatibility and exact export regression tests."""
import json
import shutil
from pathlib import Path
import pytest
from app.reports.report_layout import initialize_layout, report_root, group_for, MANIFEST, GROUPS
from app.reports.result_storage import historical_inputs, verify_history, verify_proposal, result_state
from app.reports.pattern_export import destination, save_pattern, output_files
from tests_v1592 import run_setup, install_stubs
from app.core.pipeline_control import OPTIONS


def grouped_copy(source, dest):
    dest.mkdir()
    root=initialize_layout(dest)
    for p in Path(source).iterdir():
        q=root/p.name
        if p.is_dir():shutil.copytree(p,q)
        else:shutil.copy2(p,q)
    return root


def test_paths_and_globs_and_legacy(tmp_path):
    legacy=tmp_path/'old';legacy.mkdir()
    assert report_root(legacy)/'matching_review.json'==legacy/'matching_review.json'
    new=tmp_path/'new';new.mkdir();root=initialize_layout(new)
    names=['reference_validation.csv','comparison_summary.json','matching_review.json',
           'local_alignment_review.json','deep_context_review.json','table_identity_review.json',
           'table_usage_review.json','table_review.json','vt_manual.csv','ghidra_import_known.log',
           'rva_final_v158_review.json','interface_v159_review.json','analysis_summary.json','pipeline_status.json']
    for i,name in enumerate(names):
        routed=root/name
        assert routed==new/group_for(name)/name if group_for(name) else routed==new/name
        routed.write_text(str(i))
        assert (report_root(new).resolve()/name).read_text()==str(i)
    nested=root/'experimental_v154_data';nested.mkdir();(nested/'feature.jsonl').write_text('{}')
    assert nested==new/'34_experimental'/'experimental_v154_data'
    assert list(report_root(new).glob('vt_*.csv'))==[new/'02_version_tracking'/'vt_manual.csv']
    assert not (new/'matching_review.json').exists()
    assert (new/MANIFEST).exists()
    moved=tmp_path/'renamed';new.rename(moved)
    assert (report_root(moved)/'matching_review.json').is_file()
    assert (report_root(moved)/'experimental_v154_data'/'feature.jsonl').is_file()
    # Cache/unmarked paths remain unchanged even if names resemble reports.
    cache=tmp_path/'cache';cache.mkdir()
    assert report_root(cache)/'vt_manual.csv'==cache/'vt_manual.csv'
    # Existing legacy reports may be opened without mutation.
    assert list(legacy.iterdir())==[]
    assert list(cache.iterdir())==[]


def test_actual_pipeline_flat_and_grouped(run_setup):
    run,out,root,vt,pair=run_setup
    old=run()
    new=run(grouped_results=True)
    newroot=Path(new['result_dir']);routed=report_root(newroot)
    assert old['pipeline']==new['pipeline']
    assert newroot!=out and (newroot/MANIFEST).is_file()
    for p in out.iterdir():
        if p.suffix=='.csv':
            assert (routed/p.name).read_bytes()==p.read_bytes(),p.name
    assert (newroot/'01_basic_analysis'/'reference_validation.csv').is_file()
    assert (newroot/'final'/'rva_final_v158_review.json').is_file()
    assert (newroot/'analysis_summary.json').is_file()
    assert result_state(newroot)[0]==result_state(out)[0]
    assert new['known']['cached_project'] and new['target']['cached_project']


def test_all_selected_stage_routes(run_setup,monkeypatch):
    import tests_v1592 as old_tests
    run,out,root,vt,pair=run_setup
    seen=[]
    # The integration stubs themselves should write through the new router.
    monkeypatch.setattr(old_tests,'Path',report_root)
    install_stubs(monkeypatch,pair,seen).append(vt)
    result=run(dict.fromkeys(OPTIONS,True),grouped_results=True)
    for key in old_tests.STUBS:
        assert result['pipeline']['stages'][key]['status']=='OK',result['pipeline']
    assert {'caller','fusion','dispatch'}<=set(seen)
    folder=Path(result['result_dir'])
    for _,_,name in old_tests.STUBS.values():
        assert (report_root(folder)/name).is_file(),name
        assert not (folder/name).exists(),name
    assert (folder/'02_version_tracking'/'vt_manual.csv').is_file()


@pytest.mark.parametrize('fmt',['functions','interfaces'])
def test_grouped_history_export_exact(tmp_path,fmt):
    if fmt=='functions':
        from tests_v158 import ExportTestsV158
        from app.reports.rva_final import build_plan,write_plan,save_full_toml as exporter
        f=ExportTestsV158();f.setUp();f.dispatch()
        args=(f.ref,f.k,f.t)
        oldplan=build_plan(*args,f.out)
        summary=json.loads((f.out/'analysis_summary.json').read_text())
        summary['known']['path']=str(f.k);summary['target']['path']=str(f.t)
        summary['toml_reference'].update(path=str(f.ref))
        summary['final_rva_v158']=oldplan['summary']
    else:
        from tests_v159 import InterfaceExportTests
        from app.analysis.interface_toml import build_plan,write_plan,save_toml as exporter
        f=InterfaceExportTests();f.setUp()
        args=(f.known,f.target,f.regular,f.template)
        oldplan=build_plan(*args,f.out,f.vt)
        summary=json.loads((f.out/'analysis_summary.json').read_text())
        summary['known']['path']=str(f.known);summary['target']['path']=str(f.target)
        summary['toml_reference']={'path':str(f.regular)}
        summary['interface_toml_v159']=oldplan['summary']
        summary['vt_results_copy']=str(f.vt)
    try:
        write_plan(oldplan)
        summary.update(version='0.16.6.1',pipeline={'status':'OK'})
        (f.out/'analysis_summary.json').write_text(json.dumps(summary))
        (f.out/'pipeline_status.json').write_text('{"status":"OK"}')
        flat_dest=tmp_path/'flat.toml';exporter(oldplan,flat_dest,approved=True)
        dest=tmp_path/'grouped';grouped_copy(f.out,dest)
        moved=tmp_path/'moved';dest.rename(moved)
        values=historical_inputs(moved,{})
        verify_history(moved,fmt,values)
        if fmt=='functions':newplan=build_plan(*args,moved)
        else:newplan=build_plan(*args,moved,values['vt'])
        verify_proposal(moved,fmt,newplan)
        path=destination(moved,'single',fmt,newplan['pair_identity']['target_sha256'])
        save_pattern(newplan,path,exporter)
        assert path.parent==(moved/'pattern' if fmt=='functions' else moved/'pattern'/'ipc')
        assert [p.read_bytes() for p in output_files(flat_dest)]==[p.read_bytes() for p in output_files(path)]
    finally:f.doCleanups()


def test_batch_root_and_pairs_are_independent(tmp_path):
    batch=tmp_path/'batch';batch.mkdir();root=initialize_layout(batch,batch=True)
    for slot in ('steamclient','steamui'):
        folder=batch/slot;folder.mkdir();pair=initialize_layout(folder)
        (pair/'matching_review.json').write_text(slot)
    assert (root/'steamclient').is_dir() and (root/'steamui').is_dir()
    assert (report_root(root/'steamclient')/'matching_review.json').read_text()=='steamclient'
    assert (report_root(root/'steamui')/'matching_review.json').read_text()=='steamui'
    assert root/'execution.log'==batch/'logs'/'execution.log'
