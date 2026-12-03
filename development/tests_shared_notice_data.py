import sys
from types import SimpleNamespace
from pathlib import Path
import pytest
from app.ui.shared.notification_messages import export_completion_notice,play_notification_sound

def test_export_success_and_cancel(tmp_path):
    first=tmp_path/'pattern'/'a.toml'; second=tmp_path/'pattern'/'ipc'/'b.toml'
    paths=[str(first),str(first.with_suffix('.export.json'))]
    kind,title,message=export_completion_notice(['RVA + SIG: OK'],paths)
    assert (kind,title)==('info','Экспорт TOML')
    assert 'RVA + SIG: успешно' in message and str(first) in message
    assert '.export.json' not in message
    kind,_,message=export_completion_notice(['RVA + SIG: OK','Интерфейсы: OK'],paths+[str(second)])
    assert kind=='info' and 'Интерфейсы: успешно' in message
    assert message.endswith(str(first.parent))
    assert str(second) not in message
    assert export_completion_notice(['RVA + SIG: отменён'],[]) is None
    kind,_,message=export_completion_notice(['RVA + SIG: OK','Интерфейсы: отменён'],paths)
    assert kind=='warning' and 'частично' in message and 'отменён' in message and str(first) in message
    kind,_,message=export_completion_notice(['RVA + SIG: OK','Интерфейсы: ошибка: blocked'],paths)
    assert kind=='warning' and 'blocked' in message and str(first.with_suffix('.export.json')) in message


@pytest.mark.parametrize('kind,code',[('info',64),('warning',48),('error',16)])
def test_system_sound(kind,code,monkeypatch):
    calls=[]
    monkeypatch.setitem(sys.modules,'winsound',SimpleNamespace(MB_ICONASTERISK=64,MB_ICONEXCLAMATION=48,MB_ICONHAND=16,MessageBeep=calls.append))
    play_notification_sound(kind)
    assert calls==[code]


def test_unavailable_sound_is_nonfatal(monkeypatch):
    def fail(_):raise RuntimeError('sound unavailable')
    monkeypatch.setitem(sys.modules,'winsound',SimpleNamespace(MB_ICONASTERISK=64,MB_ICONEXCLAMATION=48,MB_ICONHAND=16,MessageBeep=fail))
    play_notification_sound('info')
