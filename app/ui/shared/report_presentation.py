"""Pure report captions and metrics."""
from pathlib import Path
from app.ui.shared.display_text import display_text


def pair_caption(folder, summary, documents):
    summary = summary or {}
    identity = next((d['pair_identity'] for d in documents
                     if isinstance(d.get('pair_identity'), dict)), {})
    sides = []
    for side, label in (('known', 'Исходная'), ('target', 'Целевая')):
        info = summary.get(side) or {}
        if not isinstance(info, dict): info = {}
        raw = info.get('path') or info.get('name') or ''
        name = str(raw).replace('\\', '/').rsplit('/', 1)[-1] if raw else ''
        digest = info.get('sha256') or identity.get(side+'_sha256')
        if name or digest:
            sides.append(label + ': ' + ' · '.join(v for v in (name, str(digest)[:8]+'…' if digest else '') if v))
    return '   →   '.join(sides) if sides else 'Папка отчёта: '+Path(folder).name


def report_metrics(documents):
    """Use counts of actual saved collections, never infer acceptance from a count."""
    metrics = []
    for doc in documents:
        summary = doc.get('summary') or {}
        if not isinstance(summary, dict): summary = {}
        def number(key):
            value = summary.get(key)
            return value if type(value) is int else None
        def add(label, value):
            if value is not None: metrics.append(f'{label}: {value}')
        if number('mapped') is not None and number('total') is not None and isinstance(doc.get('rows'), list):
            add('Предварительные RVA', f"{number('mapped')}/{number('total')}")
            add('Неуникальные SIG', number('nonunique_signatures'))
        elif isinstance(doc.get('interfaces'), (dict, list)):
            for a,b,label in [('resolved_tables','interfaces','Таблицы'),('mapped_methods','methods','Методы')]:
                if number(a) is not None and number(b) is not None: add(label, f'{number(a)}/{number(b)}')
        elif isinstance(doc.get('stages'), dict):
            add('Этапов', len(doc['stages']))
            counts=doc.get('counts') or {}
            if isinstance(counts,dict):
                for key,label in [('OK','Выполнено'),('DISABLED','Отключено'),('FAILED','Ошибок'),('BLOCKED','Заблокировано')]:
                    if type(counts.get(key)) is int: add(label,counts[key])
        elif isinstance(doc.get('pipeline'), dict):
            final=doc.get('final_rva_v158') or {}
            if isinstance(final,dict) and type(final.get('mapped')) is int and type(final.get('total')) is int:
                add('Предварительные RVA', f"{final['mapped']}/{final['total']}")
            counts=doc['pipeline'].get('counts') or {}
            if isinstance(counts,dict) and type(counts.get('FAILED')) is int: add('Ошибок этапов',counts['FAILED'])
        else:
            # These are collection sizes, not claims about distinct functions or correctness.
            for key,label in [('items','Записей'),('groups','Групп'),('records','Записей экспорта'),('comparisons','Сравнений'),('comparison','Групп сравнения'),('method_reports','Отчётов методов'),('checks','Проверок'),('module_summary','Модулей'),('modules','Модулей')]:
                if isinstance(doc.get(key),(dict,list)): add(label,len(doc[key]))
    # Adaptive reports use several collections with overlapping groups: keep each
    # existing tab's own summary rather than adding misleading summed statistics.
    return '   |   '.join(metrics) if len(documents)==1 else ''
