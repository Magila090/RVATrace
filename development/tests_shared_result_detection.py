import json
import pytest
from app.ui.shared.saved_results import detect_run,pair_description
from app.reports.report_layout import initialize_layout

def test_detect_flat_grouped_and_moved_batch(tmp_path):
    single=tmp_path/'old';put(single/'evidence_report.json',{})
    assert detect_run(single)[1]==[('single',single)]
    grouped=tmp_path/'new';grouped.mkdir();initialize_layout(grouped)
    assert detect_run(grouped)[1]==[('single',grouped)]
    batch=tmp_path/'moved';batch.mkdir();initialize_layout(batch,batch=True)
    pair=batch/'steamclient';pair.mkdir();initialize_layout(pair)
    put(pair/'analysis_summary.json',{'target':{'path':r'C:\old\sample.dll'},'pipeline':{'status':'OK'}})
    put(batch/'batch_summary.json',{'status':'CANCELLED','pairs':{'steamclient':{'status':'OK','result_dir':'X:/old/client'},'steamui':{'status':'NOT_STARTED'}}})
    root,pairs,summary=detect_run(batch)
    assert pairs==[('steamclient',pair),('steamui',batch/'steamui')]
    assert 'sample.dll' in pair_description(*pairs[0],summary)[0]
    assert 'Завершён' in pair_description(*pairs[0],summary)[1]
    assert 'Не запущен' in pair_description(*pairs[1],summary)[1]
    assert detect_run(pair)[1]==[('single',pair)]
    bad=tmp_path/'unrelated';bad.mkdir()
    with pytest.raises(ValueError):detect_run(bad)


def put(p,obj):
    p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(obj),encoding='utf-8')
