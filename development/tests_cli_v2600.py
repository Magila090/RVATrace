import json
import os
from pathlib import Path
import subprocess
import sys
import io
import pytest
from app.cli import make_parser, build_request, execute, ParameterError, InputError
from app.ui.qt_backend import DEFAULTS, AnalysisOperation, prepare_request
from app.core.cache_manager import OperationGate
from app.core.analysis_control import phase, PHASES
from app.reports.report_layout import initialize_layout, report_root

ROOT=Path(__file__).resolve().parent.parent
def fixtures(tmp_path):
    g=tmp_path/'ghidra'/'support';g.mkdir(parents=True)
    (g/'analyzeHeadless.bat').touch()
    from tests_v159 import mock_pe_with_vtables
    for n in ('old','new','old2','new2'):
        file=tmp_path/(n+'.dll');mock_pe_with_vtables(file,{}, {})
        with file.open('ab') as fp:fp.write(n.encode())
    (tmp_path/'ref.toml').write_text('["0x1"]\nname="test"\nrva="0x10"\nsig="90"\n')
    return tmp_path

def parse(*args):return make_parser().parse_args(args)

def single():return ['analyze','--known','old.dll','--target','new.dll','--reference','ref.toml','--ghidra','ghidra']

def batch():return ['batch','--client-known','old.dll','--client-target','new.dll','--client-reference','ref.toml','--ui-known','old2.dll','--ui-target','new2.dll','--ui-reference','ref.toml','--ghidra','ghidra']

@pytest.mark.parametrize('double',[False,True])
def test_same_request_as_gui(tmp_path,double):
    fixtures(tmp_path); req,_,log=build_request(parse(*(batch() if double else single())),tmp_path)
    settings=dict(DEFAULTS,ghidra='ghidra',toml='ref.toml')
    main={'single.known':'old.dll','single.target':'new.dll','steamclient.target':'new.dll','steamui.target':'new2.dll'}
    settings.update({'steamclient.known':'old.dll','steamui.known':'old2.dll','steamclient.toml':'ref.toml','steamui.toml':'ref.toml'})
    expected,errors,_=prepare_request(settings,main,double,tmp_path)
    assert not errors and req==expected and log=='normal'

@pytest.mark.parametrize('double',[False,True])
def test_actual_shared_worker(tmp_path,double):
    fixtures(tmp_path); req,_,_=build_request(parse(*(batch() if double else single())),tmp_path)
    calls=[];out=io.StringIO();err=io.StringIO()
    def runner(*args,progress,**kwargs):
        calls.append((args,kwargs));folder=initialize_layout(args[-1]);phase(PHASES[0]);progress('detail test')
        data={'result_dir':str(folder),'pipeline':{'status':'OK'},'final_rva_v158':{'mapped':1,'total':1}}
        (report_root(folder)/'analysis_summary.json').write_text(json.dumps(data));return data
    def factory(request):return AnalysisOperation(request,runner,OperationGate(tmp_path/'gate'))
    assert execute(req,'verbose',factory,out,err)==0
    assert len(calls)==len(req.jobs) and 'detail test' in err.getvalue() and 'Статус: OK' in out.getvalue()
    for call,job in zip(calls,req.jobs):assert call[0][:4]==job.values and call[1]==job.kwargs
    folders=list(Path(req.base).iterdir());assert len(folders)==1
    assert (report_root(folders[0])/'execution.log').is_file()


def test_config_paths_and_override(tmp_path):
    d=fixtures(tmp_path/'cfg'); cwd=tmp_path/'caller';cwd.mkdir();(cwd/'override.dll').write_bytes((d/'new.dll').read_bytes())
    path=d/'config.json';path.write_text(json.dumps(dict(command='analyze',known='old.dll',target='new.dll',reference='ref.toml',ghidra='ghidra',cache='cache',output='out',disable=['auto_bsim'],log='quiet')))
    req,_,log=build_request(parse('analyze','--config',str(path),'--target','override.dll','--enable','auto_bsim'),cwd)
    j=req.jobs[0];assert j.values[1]==str(d/'old.dll') and j.values[2]==str(cwd/'override.dll') and j.kwargs['auto_bsim'] is True
    assert j.kwargs['cache_dir']==str(d/'cache') and req.base==str(d/'out') and log=='quiet'

@pytest.mark.parametrize('cfg',[{'typo':'x'},{'enable':['bad']},{'command':'batch'},{'log':'bad'},{'enable':['auto_bsim'],'disable':['auto_bsim']},{'known':42}])
def test_invalid_config(tmp_path,cfg):
    p=tmp_path/'cfg.json';p.write_text(json.dumps(cfg))
    with pytest.raises(ParameterError):build_request(parse('analyze','--config',str(p)),tmp_path)


def test_invalid_inputs(tmp_path):
    fixtures(tmp_path)
    with pytest.raises(ParameterError):build_request(parse('analyze'),tmp_path)
    with pytest.raises(InputError):build_request(parse(*single(),'--interface-reference','notfound.toml'),tmp_path)
    with pytest.raises(InputError):build_request(parse(*single(),'--reference','notfound.toml'),tmp_path)
    with pytest.raises(ParameterError):build_request(parse(*single(),'--enable','auto_vt','--disable','auto_vt'),tmp_path)
    assert not (tmp_path/'results').exists()


def test_launcher_from_other_cwd_no_qt(tmp_path):
    script=ROOT/'rvatrace_cli.py'
    p=subprocess.run([sys.executable,str(script),'--version'],cwd=tmp_path,capture_output=True,text=True)
    assert p.returncode==0 and p.stdout.strip()=='RVATrace v1.0.0'
    p=subprocess.run([sys.executable,str(script),'analyze'],cwd=tmp_path,capture_output=True,text=True)
    assert p.returncode==2
    code='import sys;sys.path.insert(0,'+repr(str(ROOT))+');from app.cli import main;assert main(["analyze","--list-algorithms"])==0;assert not any(x.startswith("PySide6") for x in sys.modules)'
    assert subprocess.run([sys.executable,'-c',code],cwd=tmp_path,capture_output=True).returncode==0
