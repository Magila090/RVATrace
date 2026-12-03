from pathlib import Path
import pytest
from app.diagnostics.diagnostic_launch import MODES, combine_actions, mode_availability, copy_pair
from app.diagnostics.diagnostic_availability import RULES

def test_groups_preserve_every_action():
    source=[('all',[(k,k,object()) for k in RULES])]
    visible,combined=combine_actions(source)
    assert len(visible[0][1])==29 and len(combined)==4
    old=dict((k,cb) for k,_,cb in source[0][1])
    actual={k:cb for k,_,cb in visible[0][1] if k not in combined}
    for _,modes in combined.values():
        actual.update((k,cb) for k,_,cb in modes)
    assert old==actual


@pytest.mark.parametrize('name',list(MODES))
def test_availability(name):
    _,_,offline,fresh=MODES[name]
    modes=[(offline,'offline',None),(fresh,'fresh',None)]
    assert not mode_availability(modes,{})[0]
    assert mode_availability(modes,{offline:(True,'ok')})[0]
    assert mode_availability(modes,{fresh:(True,'ok')})[0]
    ok,reason=mode_availability(modes,{offline:(False,'a'),fresh:(False,'b')})
    assert not ok and 'a' in reason and 'b' in reason


def test_copy(tmp_path):
    src=tmp_path/'pair';src.mkdir();(src/'report.json').write_text('old')
    (src/'reports').mkdir();(src/'reports'/'a.csv').write_text('a')
    a=copy_pair(src);b=copy_pair(src)
    assert a!=b and a.parent==src.parent
    assert (a/'reports'/'a.csv').read_text()=='a'
    (a/'report.json').write_text('new')
    assert (src/'report.json').read_text()=='old' and (b/'report.json').read_text()=='old'


def test_copy_rejects_links(tmp_path):
    src=tmp_path/'pair';src.mkdir();outside=tmp_path/'outside';outside.write_text('keep')
    try:(src/'link').symlink_to(outside)
    except OSError:pytest.skip('symlinks unavailable')
    with pytest.raises(ValueError):copy_pair(src)
    assert outside.read_text()=='keep' and not list(tmp_path.glob('diagnostic_*'))
