import pytest
from app.ui.shared.ui_catalog import ALGORITHMS, REPORTS, DIAGNOSTICS, algorithm_name, report_name, report_tip, diagnostic_name, diagnostic_tip
from app.core.pipeline_control import OPTIONS
from app.diagnostics.diagnostic_availability import RULES
from app.diagnostics.diagnostic_launch import MODES
from app.ui.shared.display_text import display_log, display_stage
from app.ui.shared.algorithm_settings import GROUPS

def test_catalog_complete():
    assert set(ALGORITHMS)==set(OPTIONS)
    assert len(REPORTS)==40
    assert set(DIAGNOSTICS)==set(RULES)|set(MODES)
    assert len({report_name(f) for f in REPORTS})==40
    assert len({diagnostic_name(k) for k in DIAGNOSTICS})==37
    assert {k for _,g in GROUPS for k,_,_ in g}==set(OPTIONS)
    for file,(_,keys,_) in REPORTS.items():
        assert set(keys)<=set(OPTIONS)
        assert report_name(file) in report_tip(file)
        for key in keys:assert algorithm_name(key) in report_tip(file)
    for k,(file,_,_) in DIAGNOSTICS.items():
        if file:
            assert file in REPORTS
            assert diagnostic_name(k).startswith(report_name(file))
            assert report_name(file) in diagnostic_tip(k)
        assert 'Ghidra:' in diagnostic_tip(k)


@pytest.mark.parametrize('key',list(OPTIONS))
def test_phase_names(key):
    name,en,_=ALGORITHMS[key]
    assert display_stage(key)==name
    assert display_stage(en)==name
    assert display_log('[12:34:56] steamclient: '+en)=='[12:34:56] steamclient: '+name


def test_logs_and_paths():
    assert display_log('[17:21:36] v153 interface owner export known (3)').startswith('[17:21:36] '+report_name('experimental_v153/experimental_v153_review.json'))
    assert display_log('v0.9.5: test')==algorithm_name('deep_cfg')+': test'
    raw='Сохранено: C:/foo/v0.15.1/experimental_v151.json'
    assert display_log(raw)==raw
    assert display_log('FileExists: 0x5BCA50')=='FileExists: 0x5BCA50'
