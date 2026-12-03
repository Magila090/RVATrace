import pytest
from app.ui.shared.algorithm_settings import GROUPS, blocked_options, reliability_warning
from app.ui.shared.ui_catalog import algorithm_name
from app.core.pipeline_control import OPTIONS

def test_configured_dependencies():
    assert len([k for _,g in GROUPS for k,_,_ in g]) == len(OPTIONS)==25
    selected=dict.fromkeys(OPTIONS,True)
    assert blocked_options(selected)=={}
    selected['auto_vt']=False
    blocked=blocked_options(selected)
    assert 'local_alignment' in blocked and 'owner_flow' in blocked and 'late_pipeline' in blocked
    assert 'auto_vt' not in blocked
    assert blocked_options(selected,manual_vt=True)=={}
    selected['joint_graph']=False
    blocked=blocked_options(selected,manual_vt=True)
    assert 'usage_context' in blocked and 'table_family' in blocked and 'late_pipeline' in blocked
    assert selected['table_family']
    assert blocked_options(dict.fromkeys(OPTIONS,False))=={}


def test_reliability():
    assert not reliability_warning({'stages':{'x':{'status':'NO_WORK'}}})
    assert 'может не требоваться' in reliability_warning({'stages':{'interior_alignment':{'status':'DISABLED'}}})
    assert 'снижена' in reliability_warning({'stages':{'owner_flow':{'status':'BLOCKED'}}})
    assert 'снижена' in reliability_warning({'stages':{'deep_cfg':{'status':'DISABLED'}}})
