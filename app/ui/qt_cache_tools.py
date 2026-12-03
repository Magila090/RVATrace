"""Pure cache presentation and worker functions; destructive operation uses legacy validation."""
from app.core.cache_manager import inventory,delete_entries,OperationGate,overlaps,protected_paths
import time
from pathlib import Path


def human(n):
    if n is None:return '—'
    value=float(n)
    for u in ('Б','КиБ','МиБ','ГиБ','ТиБ'):
        if value<1024 or u=='ТиБ':return (str(int(value)) if u=='Б' else f'{value:.2f}')+' '+u
        value/=1024


def date(t):return time.strftime('%d.%m.%Y %H:%M',time.localtime(t)) if t else '—'

KEYS=('name','kind','hash','size','modified','status')
HEADERS=('Библиотека / пара','Тип','SHA-256 / ID','Размер','Изменён','Состояние')
CATEGORIES={'Все':None,'Библиотеки':'dll','Сопоставления':'pair','Прочее':'other'}


def visible_entries(data,query='',category='Все',key='size',reverse=True):
    q=query.strip().casefold();cat=CATEGORIES[category]
    rows=[e for e in data.entries if (cat is None or e.category==cat) and q in ' '.join((e.name,e.relative,e.kind,*e.hashes)).casefold()] if data else []
    return sorted(rows,key=lambda e:(' → '.join(e.hashes) or e.relative) if key=='hash' else getattr(e,key),reverse=reverse)


def related_entries(data,selected):
    hashes={h for e in selected if e.category=='dll' for h in e.hashes}
    return {e.relative for e in selected if e.deletable}|{e.relative for e in data.entries if e.category=='pair' and e.deletable and hashes.intersection(e.hashes)}


def validate_selection(snapshot,selected,raw,protected):
    if not raw or snapshot is None or Path(raw).absolute()!=snapshot.root or not selected or not all(e.deletable for e in selected):
        raise ValueError('Выбранный кэш изменился или защищён. Обнови список.')
    if any(overlaps(snapshot.root/e.relative,p) for e in selected for p in protected_paths(protected)):
        raise ValueError('Выбранный кэш пересекается с настроенными путями к исходным файлам, Ghidra, настройкам или результатам.')


def delete_worker(snapshot,selected,protected,gate):
    """The caller acquired the shared lock before starting the worker."""
    try:return delete_entries(snapshot,selected,protected)
    finally:gate.release()


def details(data,e):
    lines=[e.name,e.kind,'Путь: '+str(data.root/e.relative),'SHA-256: '+(' → '.join(e.hashes) or 'Не установлен'),'Размер: '+human(e.size),f'Файлов: {e.files}','Создан: '+date(e.created),'Последнее изменение: '+date(e.modified),'Состояние: '+e.status,'Удаление: '+('Доступно после подтверждения' if e.deletable else 'Защищено')]
    if e.hashes:
        related=[x for x in data.entries if x.relative!=e.relative and x.category=='pair' and set(x.hashes)&set(e.hashes)]
        lines+=['','Связанные сопоставления (не удаляются автоматически):']+[f'{x.kind}: {x.name} — {human(x.size)}' for x in related]
    return '\n'.join(lines)
