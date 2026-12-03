"""Shared saved-result selection, metadata and availability."""
from pathlib import Path
from dataclasses import dataclass
import json
from app.reports.result_storage import read_object, result_state, SLOTS
from app.reports.report_layout import report_root, MANIFEST
from app.ui.shared.result_summary import STATUS, summary_text
from app.ui.shared.display_text import display_text
from app.ui.shared.ui_catalog import report_tip, report_name


def detect_run(folder, double=None):
    root = Path(folder).expanduser().resolve()
    if not root.is_dir():
        raise ValueError('Папка результатов не найдена')
    manifest = read_object(root/MANIFEST) or {}
    batch = read_object(root/'batch_summary.json') or {}
    if double is None:
        double = (manifest.get('kind') == 'batch' or (root/'batch_summary.json').is_file()
                  or any((root/s).is_dir() for s in SLOTS))
    if double:
        return root, [(s, root/s) for s in SLOTS], batch
    r = report_root(root)
    if not (manifest.get('kind') == 'pair' or any((r/name).is_file() for name in (
        'analysis_summary.json','pipeline_status.json','pipeline_failure.json','evidence_report.json',
        'rva_final_v158_review.json','matching_review.json'))):
        raise ValueError('Не найдены признаки папки результатов одной или двух пар')
    return root, [('single',root)], {}


def pair_description(slot, path, batch):
    state, summary = result_state(path)
    item = (batch.get('pairs') or {}).get(slot) or {}
    if state == 'NOT_STARTED' and item.get('status'):
        state = item['status']
    summary = summary or {}
    target = summary.get('target') or {}
    recorded = target.get('path') or target.get('name') or ''
    name = str(recorded).replace('\\','/').rsplit('/',1)[-1] if recorded else ''
    title = (name or ('Одна пара DLL' if slot=='single' else slot))
    if slot!='single' and name and slot.casefold() not in name.casefold(): title=slot+' — '+name
    text = STATUS.get(state, 'Состояние не установлено' if state=='UNKNOWN' else state)
    if summary: text+='\n'+summary_text(summary).replace('   |   ','\n')
    elif item.get('description'): text+='\n'+str(item['description'])
    return title, display_text(text)


@dataclass(frozen=True)
class ReportSpec:
    files: str | tuple
    stage: str = ''
    gate: str = ''  # Legacy viewer requires a successful summary entry.
    schema: int | None = None
    manual: bool = False

    def paths(self, folder):
        names = (self.files,) if isinstance(self.files, str) else self.files
        return tuple(report_root(folder)/name for name in names)


STAGE_REASON = {'DISABLED':'Этап отключён', 'BLOCKED':'Этап заблокирован (не выполнены зависимости)',
                'FAILED':'Ошибка этапа', 'NO_WORK':'Для этапа нет подходящих данных',
                'NOT_STARTED':'Этап не запускался', 'CANCELLED':'Анализ остановлен'}


def report_availability(folder, spec, summary=None, pipeline=None):
    """Check physical reports, not current settings. Existing partial files stay viewable."""
    if folder is None or not Path(folder).is_dir():
        return False, 'Папка результатов пары отсутствует.'
    if spec is None: return True, 'Открыть отчёт'
    paths = spec.paths(folder)
    if any(p.is_file() and p.stat().st_size > 0 for p in paths):
        return True, 'Сохранённый отчёт доступен.'
    if spec.manual:
        return False, 'Отчёт отсутствует. Запусти соответствующую дополнительную проверку в диагностике.'
    record = ((pipeline or {}).get('stages') or {}).get(spec.stage) or {}
    raw = (summary or {}).get(spec.gate or spec.stage) or {}
    state = str(record.get('status') or (raw.get('status') if isinstance(raw,dict) else '') or '').upper()
    reason = STAGE_REASON.get(state)
    if not reason and state.startswith('SKIPPED'): reason='Этап пропущен'
    if not reason and (pipeline or {}).get('status')=='CANCELLED': reason='Анализ остановлен'
    expected = ', '.join(p.name for p in paths)
    return False, (reason+'; ' if reason else '')+'Нет файла отчёта: '+expected
