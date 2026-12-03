"""Read-only native report projections, preserving legacy columns and filters.
No Qt dependency; projections and preflight can be regression tested headlessly.
"""
from dataclasses import dataclass
from pathlib import Path
from app.ui.shared.saved_results import report_availability
from app.reports.report_layout import report_root
from app.ui.shared.report_presentation import pair_caption, report_metrics
from app.reports.result_storage import read_object
from app.reports.review_dashboard import classify_item
from app.ui.qt_report_text_data import TEXT_REPORTS, project_text

RAW = frozenset(('rva_final_v158_review.json','interface_v159_review.json','analysis_summary.json','pipeline_status.json'))
DASHBOARDS = frozenset(('evidence_report.json','matching_review.json','deep_review.json','xref_review.json','data_review.json','interior_review.json'))
from app.ui.qt_report_extra_data import EXTRA
SUPPORTED = RAW | DASHBOARDS | TEXT_REPORTS | EXTRA

@dataclass(frozen=True)
class SavedReport:
    folder: Path
    paths: tuple
    documents: tuple
    caption: str
    metrics: str
    fallback: bool

def load_saved(folder,spec):
    folder=Path(folder); summary=read_object(report_root(folder)/'analysis_summary.json') or {}
    pipeline=read_object(report_root(folder)/'pipeline_status.json') or summary.get('pipeline') or {}
    ok,reason=report_availability(folder,spec,summary,pipeline)
    if not ok:raise ValueError(reason)
    paths=tuple(p for p in spec.paths(folder) if p.is_file() and p.stat().st_size>0)
    docs=[]
    for path in paths:
        doc=read_object(path)
        if doc is None:raise ValueError('Не удалось прочитать JSON: '+str(path))
        if spec.schema is not None and doc.get('schema')!=spec.schema:raise ValueError('Неподдерживаемая схема: '+str(path))
        pair=doc.get('pair_identity')
        expected={k+'_sha256':(summary.get(k) or {}).get('sha256') for k in ('known','target')}
        if isinstance(pair,dict) and all(expected.values()) and all(pair.get(k) for k in expected) and any(pair[k]!=v for k,v in expected.items()):
            raise ValueError('SHA-256 отчёта не совпадает со сводкой.')
        docs.append(doc)
    fallback=bool(spec.gate and (summary.get(spec.gate) or {}).get('status')!='ok')
    if isinstance(spec.files,tuple):
        keys=('auto_location','adaptive_candidates','structural_recovery')
        fallback=(not any(p in paths for p in spec.paths(folder)[:2]) or not any((summary.get(k) or {}).get('status')=='ok' and p in paths for k,p in zip(keys,spec.paths(folder))))
    # These legacy text dashboards verify the exact binary pair before rendering.
    # Positional supports an offline report with no summary; all other text views
    # need a matching summary. Preserve common raw fallback for unfinished gates.
    if spec.files in TEXT_REPORTS and not fallback:
        if spec.files != 'positional_review.json' or (report_root(folder)/'analysis_summary.json').is_file():
            expected={k+'_sha256':(summary.get(k) or {}).get('sha256') for k in ('known','target')}
            if not all(expected.values()) or docs[0].get('pair_identity') != expected:
                raise ValueError('SHA-256 отчёта не совпадает со сводкой или отсутствует.')
    return SavedReport(folder,paths,tuple(docs),pair_caption(folder,summary,docs),report_metrics(docs),fallback)

DASH='—'
def val(v):return DASH if v is None else v
def get(d,k):return val(d.get(k))
def ratio(a,b):return f'{a} / {b}'
def join(d,k,sep=', '):return sep.join(d.get(k) or [])
def common(i, key):return (i.get('name'),i.get('source_rva'),i.get('baseline_top') or DASH,i.get(key+'_top_rva') or DASH,i.get('comparable_candidates',0),get(i,key+'_margin'),i['decision'])
def search_fields(i):return ' '.join(str(i.get(k,'')) for k in ('name','section','reference_rva','source_rva')).casefold()

@dataclass(frozen=True)
class Dashboard:
    headers: tuple
    child_headers: tuple
    rows: tuple # (source record, displayed row)
    filters: tuple
    warning: str
    details: object
    filter_fn: object
    def visible(self,query='',choice='Все записи'):
        return tuple((i,r) for i,r in self.rows if query.strip().casefold() in search_fields(i) and self.filter_fn(i,choice))

def evidence_filter(i,f):
    p=classify_item(i)
    return {'Неоднозначные':i.get('candidate_count',len(i['candidates']))>1,'Расхождения VT/BSim':p in ('VT_DISAGREEMENT','BSIM_DISAGREEMENT','GLOBAL_CONFLICT'),'Внутренние адреса':p=='INTERIOR_REVIEW','Согласие VT и BSim':p=='MULTI_METHOD_AGREEMENT'}.get(f,True)
def evidence_details(i):
    rows=[(c.get('rank_position',n),c.get('target_function_rva',''),c.get('code_evidence',''),ratio(c.get('context_anchor_agreements') or 0,c.get('context_anchor_tested') or 0),get(c,'strings_shared'),join(c,'vt_methods','; '),get(c,'bsim_similarity'),get(c,'bsim_confidence')) for n,c in enumerate(i['candidates'],1)]
    return rows,'Различия: {}. {}'.format(join(i,'top_vs_runner_up','; ') or 'не установлены',i.get('warning') or '')
def matching_filter(i,f):
    return {'Изменился первый кандидат':bool(i['top_changed']),'Неоднозначные':i['union_candidate_count']>1,'Новые альтернативы':i['union_candidate_count']>i['original_candidate_count'],'Внутренние RVA':i['location_status']!='FUNCTION_START','Конфликты':bool(i.get('top_claim_conflicts'))}.get(f,True)
def matching_details(i):
    rows=[(c['matching_rank'],c['target_function_rva'],c.get('original_rank') or DASH,join(c,'sources'),c.get('diagnostic_score'),c.get('code_evidence') or DASH,f"{c.get('context_anchor_agreements') or 0}/{c.get('context_anchor_tested') or 0}",get(c.get('shape') or {},'similarity'),get(c,'bsim_similarity')) for c in i['matching_candidates']]
    top=next(iter(i['matching_candidates']),{});warn=join(top,'rank_warnings','; ')
    return rows,'Первый вариант: {}. {} {}'.format(i.get('matching_top_rva') or 'не найден',join(top,'rank_reasons','; '),'Ограничения: '+warn if warn else '')
def function_details(i,key):
    rows=[]
    for c in i['candidates']:
        rank=c.get('matching_rank') or DASH
        if key=='deep':
            d=c['deep'];m=d.get('metrics') or {};fmt=lambda k: DASH if m.get(k) is None else f'{m[k]:.3f}'
            rows.append((rank,c.get('deep_rank_among_exported') or DASH,c['target_rva'],get(d,'score'),fmt('ordered_tokens'),fmt('exact_block_bag'),fmt('degree_profile'),fmt('unique_block_edge_agreement'),d['status']))
        elif key=='xref':
            d=c['xref'];dirs=d.get('directions') or {};count=lambda side:ratio((dirs.get(side) or {}).get('hits',DASH),(dirs.get(side) or {}).get('misses',DASH))
            rows.append((rank,c['target_rva'],get(d,'score'),d.get('total_tested',DASH),d.get('total_hits',DASH),d.get('total_misses',DASH),count('incoming'),count('outgoing'),d['status']))
        else:
            d=c['data_xref'];fmt=lambda k:ratio((d.get(k) or {}).get('hits',DASH),(d.get(k) or {}).get('tested',DASH))
            rows.append((rank,c['target_rva'],get(d,'score'),d.get('total_tested',DASH),d.get('total_hits',DASH),d.get('total_misses',DASH),fmt('table'),fmt('strings'),ratio(d.get('pointer_slots_source',DASH),d.get('pointer_slots_target',DASH)),d['status']))
    return rows,'Исследовано {}/{} вариантов. {}. {}'.format(i['exported_candidates'],i['total_union_candidates'],i['decision'],i.get('selection_limit_warning' if key=='deep' else 'selection_warning') or '')
def interior_details(i):
    return [(r.get('rank'),r['target_instruction_rva'],r['requested_window'],r['contiguous_match'],f"{r['matched']}/{r['compared']}",r['distinctive_tokens'],r['match_fraction'],r.get('distance_to_local_prediction')) for r in i['matches']],''

def project(name,doc):
    if name not in DASHBOARDS:raise ValueError('Специализированное окно не перенесено')
    if not isinstance(doc.get('items'),list) or (name!='evidence_report.json' and doc.get('schema')!=1):raise ValueError('Неподдерживаемая схема или нет массива items: '+name)
    items=doc['items'];filters=('Все записи',);filt=lambda i,f:True
    if name=='evidence_report.json':
        h=('Функция','Исходный RVA','Кандидатов','Статус','VT','BSim','Проверить');ch=('№','Новый RVA','Код','Контекст','Строки','VT методы','BSim similarity','BSim confidence')
        rows=tuple((i,(i.get('name',''),i.get('reference_rva',''),i.get('candidate_count',len(i['candidates'])),i.get('status',''),i.get('vt_status',DASH),i.get('bsim_status',DASH),classify_item(i))) for i in items)
        filters+=('Неоднозначные','Расхождения VT/BSim','Внутренние адреса','Согласие VT и BSim');filt=evidence_filter;detail=evidence_details;warning='Кандидаты выбранной функции: позиция не означает проверку.'
    elif name=='matching_review.json':
        h=('Функция','Исходный RVA','Было','Всего','Текущий первый','Новый первый','Отрыв','Статус');ch=('#','RVA','Старый #','Методы','Очки*','Код','Якоря','Форма','BSim')
        rows=tuple((i,(i['name'],i['reference_rva'],i['original_candidate_count'],i['union_candidate_count'],i.get('original_top_rva') or DASH,i.get('matching_top_rva') or DASH,get(i,'score_margin'),i['decision'])) for i in items)
        filters+=('Изменился первый кандидат','Неоднозначные','Новые альтернативы','Внутренние RVA','Конфликты');filt=matching_filter;detail=matching_details;warning='Диагностическое ранжирование, не подтверждённые RVA. Score — относительный порядок, не вероятность. TOML не изменяется.'
    elif name=='interior_review.json':
        h=('Функция','Исходный RVA','Локальный прогноз','Вариант инструкции','Статус','Возможных совпадений');ch=('Ранг','RVA инструкции','Окно Ghidra','Непрерывно','Совпало','Различимые','Доля','До прогноза')
        rows=tuple((i,(i['name'],i['source_rva'],i.get('local_prediction') or DASH,i.get('preferred_rva') or DASH,i['decision'],i.get('eligible_starts'))) for i in items)
        detail=interior_details;warning='Результаты предварительные: совпадение инструкций не доказывает эквивалентность. При коротком коде возможен лишь предварительный выбор в проверенных окнах, не во всей DLL.'
    else:
        key=name.split('_')[0];h=('Функция','Исходный RVA','Первый ранее',{'deep':'Лучший среди выбранных','xref':'Лучший по XREF','data':'Лучший по данным'}[key],'Сопоставимых','Отрыв','Решение')
        ch={'deep':('Ранг ранее','Ранг CFG','RVA кандидата','Оценка','Порядок инструкций','Блоки','Переходы (профиль)','Рёбра якорей','Статус'),'xref':('Ранг ранее','Целевой RVA','Индекс','Связей','Совпало','Не совпало','Входящие +/−','Исходящие +/−','Статус'),'data':('Ранг','Целевой RVA','Индекс','Признаков','Совпало','Отличается','Таблица +/всего','Строки +/всего','Слоты исходн./цель','Статус')}[key]
        rows=tuple((i,common(i,key)) for i in items);detail=lambda i:function_details(i,key)
        warning={'deep':'Глубокая оценка — не вероятность. Выборка ограничена; другие кандидаты не исключены. TOML не изменяется.','xref':'Якоря VT не являются подтверждённой истиной; без проверяемых связей ранжирование невозможно. TOML не изменяется.','data':'Таблица указателей не обязательно является C++ vtable. Якоря VT не проверены независимо. TOML не изменяется.'}[key]
    # Validate child projections before showing any window, including malformed rows.
    for i,r in rows:
        children,_=detail(i)
        if len(r)!=len(h) or any(len(c)!=len(ch) for c in children):raise ValueError('Несовместимые столбцы отчёта')
    return Dashboard(h,ch,rows,filters,warning,detail,filt)
