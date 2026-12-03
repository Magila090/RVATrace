"""Log classification shared by live and historical views."""
import re
from app.core.analysis_control import PHASES
from app.ui.shared.display_text import display_log

def important(line):
    text=re.sub(r'^\[\d\d:\d\d:\d\d\]\s*','',str(line))
    if any(text.endswith(': '+stage) for stage in (*PHASES,'Подготовка','Пара обработана')):return True
    return any(w in text.casefold() for w in ('ошиб','внимание','предупреж','останов','failed','error','traceback','запуска','заверш','статус анализа','начало анализа','экспорт toml','cancelled','partial'))

def historical_records(text):
    return [(display_log(line),important(line)) for line in text.splitlines()]
