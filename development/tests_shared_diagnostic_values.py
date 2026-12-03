import json
from pathlib import Path
import pytest
from app.ui.shared.diagnostic_inputs import diagnostic_values,frozen_context
from app.reports.report_layout import initialize_layout
from app.core.cache_engine import sha256

def test_diagnostic_values_snapshot(tmp_path):
    known=tmp_path/'old.dll';known.write_bytes(b'old')
    target=tmp_path/'new.dll';target.write_bytes(b'new')
    ref=tmp_path/'ref.toml';ref.write_bytes(b'ref')
    folder=tmp_path/'moved'
    put(folder/'analysis_summary.json',{'known':{'path':str(known),'sha256':sha256(known)},'target':{'path':str(target),'sha256':sha256(target)}})
    put(folder/'rva_final_v158_review.json',{'source_toml_path':str(ref),'source_toml_sha256':sha256(ref)})
    configured={'out':'other','known':'wrong','target':'wrong','toml':'wrong','json':'other.json','db':'external','hints':'unrelated'}
    values=diagnostic_values(folder,configured,digest=sha256)
    assert values['known']==str(known) and values['target']==str(target) and values['toml']==str(ref)
    assert values['out']==str(folder) and not any(values[k] for k in ('json','db','hints'))
    assert configured['out']=='other' and configured['known']=='wrong'
    ctx=frozen_context(values);values['out']='changed';assert ctx['out'].get()==str(folder)
    target.write_bytes(b'wrong');assert diagnostic_values(folder,configured,digest=sha256)['target']==''


def put(p,data):
    p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(data),encoding='utf-8')
