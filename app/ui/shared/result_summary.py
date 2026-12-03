"""Presentation helpers only. Export validation remains in the original exporters."""
import json
from pathlib import Path
from app.reports.report_layout import report_root
from app.ui.shared.algorithm_settings import reliability_warning

FORMATS = {'functions': 'final_rva_v158', 'interfaces': 'interface_toml_v159'}
STATUS = {'OK':'Завершён', 'PARTIAL':'Частично завершён', 'FAILED':'Ошибка',
          'CANCELLED':'Остановлен', 'NOT_STARTED':'Не запущен', 'RUNNING':'Выполняется', 'PENDING':'Ожидает анализа'}

def read_summary(folder):
    if not folder:
        return None
    try:
        status_path=report_root(folder)/'pipeline_status.json'
        if status_path.is_file() and json.loads(status_path.read_text(encoding='utf-8')).get('status')=='CANCELLED':
            return None
        data = json.loads((report_root(folder)/'analysis_summary.json').read_text(encoding='utf-8'))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError, UnicodeError):
        return None

def export_availability(summary, fmt):
    if summary is None:
        return False, 'Нет отчёта анализа'
    info = summary.get(FORMATS[fmt]) or {}
    if info.get('status') == 'NEEDS_SOURCE_INTERFACE_TEMPLATE':
        return False, 'Нет шаблона интерфейсов'
    if info.get('status') == 'FAILED':
        return False, 'Ошибка подготовки формата'
    if info.get('safe_to_write') is False:
        return False, 'Есть нерешённые записи'
    return True, 'Готов к проверке экспорта' if info.get('safe_to_write') is True else 'Требуется проверка экспорта'

def summary_text(summary):
    summary = summary or {}
    final = summary.get('final_rva_v158') or {}
    intf = summary.get('interface_toml_v159') or {}
    def ratio(obj, a, b):
        return f"{obj.get(a,'—')}/{obj.get(b,'—')}"
    result = 'Предварительные RVA: '+ratio(final,'mapped','total')
    result += '   |   Таблицы: '+ratio(intf,'resolved_tables','interfaces')
    result += '   |   Методы: '+ratio(intf,'mapped_methods','methods')
    counts = (summary.get('pipeline') or {}).get('counts') or {}
    if 'nonunique_signatures' in final:result+=f"   |   Неуникальные SIG: {final['nonunique_signatures']}"
    if counts:
        result += '\nЭтапы: '+', '.join(f'{k}: {v}' for k,v in counts.items())
    warning=reliability_warning(summary.get('pipeline'))
    if warning:result+='\n'+warning
    return result
