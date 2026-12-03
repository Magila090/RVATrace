"""Presentation-only cleanup. Never use for report names or stored records."""
import re
_VERSION=r'v\d+(?:\.\d+)+(?:\s+(?:Hotfix\s*\d+|HF\d+))?'
_NAMES={'v0.9.4':'Сопоставление кандидатов','v0.9.5':'Deep CFG','v0.9.6':'Call XREF','v0.9.7':'Data XREF','v0.9.9':'Table Alignment','v0.10.0':'Local Alignment','v0.10.2':'Interior Alignment','v0.10.4':'Adaptive Candidates','v0.10.5':'Auto Location','v0.10.6':'Joint Graph','v0.10.7':'Global Consistency','v0.10.8':'Usage Context','v0.10.9 Hotfix 1':'Table Identity','v0.10.9 HF2':'Table Family','v0.10.10':'Positional Alignment','v0.10.11':'Crossvalidation','v0.10.12':'Deep Context','v0.10.13':'Table Usage','v0.10.14':'Owner Recovery','v0.10.15':'Owner Flow','v0.11.1':'Automatic Recovery','v0.12.0':'Evidence Resolution','v0.15.0':'Расширенные RVA','v0.15.1':'Provenance Analysis','v0.15.2':'Расширенный CFG','v0.15.3':'Проверка таблиц и аргументов','v0.15.4':'Расширенная проверка владельцев','v0.15.1.1':'Provenance Analysis','v0.15.5':'Независимые проверки RVA','v0.15.6':'Проверка декомпиляции','v0.15.7':'Проверка ABI и вызовов','v0.15.8':'Итоговая проверка RVA','v0.15.9':'Итоговая проверка интерфейсов'}

def display_text(value):
    if not isinstance(value,str):return value
    # Do not touch filesystem paths or version-like segments embedded in file names.
    value=re.sub(r'\b(?:'+_VERSION+r')[–—-](?:'+_VERSION+r')\b','',value)
    value=re.sub(r'(?<![\w./\\-])('+_VERSION+r')(?=\s*:)',lambda m:_NAMES.get(m[0],'Проверка'),value)
    value=re.sub(r'(?<![\w./\\-])'+_VERSION+r'(?![\w./\\-])(?:\s*[—–]\s*)?', '', value)
    value=re.sub(r'\(\s*,\s*','(',value)
    value=re.sub(r'\(\s*\)','',value)
    value=re.sub(r'\binventory v\d+\b','инвентаризация',value,flags=re.I)
    # Compact stage tags are presentation labels, not identifiers in filenames.
    value=re.sub(r'(?<![\w./\\-])v\d{3,4}(?![\w./\\-])(?:[ \t]*[—–][ \t]*|[ \t]+)?', '', value, flags=re.I)
    return value.strip()

# GUI-only translation of known stage labels. Keep original technical messages,
# paths and stored logs intact. Only translate known prefixes, never arbitrary
# occurrences in a path or error detail.
from app.ui.shared.ui_catalog import ALGORITHMS, algorithm_name, report_name
_STAGE_ALIASES = {k: algorithm_name(k) for k in ALGORITHMS}
_STAGE_ALIASES.update({en: name for name,en,_ in ALGORITHMS.values()})
_STAGE_ALIASES.update({'vt': 'Version Tracking', 'Cross Validation': algorithm_name('crossvalidation'),
    'Auto-location':algorithm_name('auto_location'),'Adaptive RVA':algorithm_name('adaptive_candidates'),
    'Local RVA':algorithm_name('local_alignment'),'base_analysis':'Основной отчёт сопоставления',
    'candidate_matching':'Сопоставление кандидатов','table_crossvalidation':algorithm_name('crossvalidation'),
    'caller_first_v158':'Caller First','strategy_fusion_v158':'Strategy Fusion',
    'final_rva_v158':'Итоговые результаты функций','interface_toml_v159':'Итоговые результаты интерфейсов',
    'dispatch_v158':algorithm_name('dispatch'),'Адресные этапы':algorithm_name('late_pipeline'), 'Кандидаты':'Сопоставление кандидатов', 'XREF':algorithm_name('call_xrefs'), 'Table':algorithm_name('table_alignment'), 'Usage':algorithm_name('usage_context'), 'P-code':algorithm_name('deep_context'), 'Table use':algorithm_name('table_usage'), 'Experimental Ghidra':report_name('experimental_v150/experimental_v150_review.json'), 'Instruction windows':'Экспорт окон инструкций'})
for _version,_en in _NAMES.items():
    _STAGE_ALIASES[_version]=_STAGE_ALIASES.get(_en,_en)
for _tag in range(150,158):
    _file=f'experimental_v{_tag}/'+(f'experimental_v{_tag}_review.json' if _tag<155 else 'suite_review.json')
    _STAGE_ALIASES[f'v0.15.{_tag-150}']=report_name(_file)
    _STAGE_ALIASES[f'v{_tag}']=report_name(_file)
_STAGE_ALIASES.update({'v0.13.0':'Caller First','v0.14.0':'Strategy Fusion',
                       'v0.15.1.1':report_name('experimental_v151/experimental_v151_review.json'),
                       'v0.10.15.1':algorithm_name('owner_flow'),'v0.10.9 HF1':algorithm_name('table_identity'),
                       'v0.12.5':algorithm_name('automatic_recovery'),
                       'v0.15.8':'Заключительные проверки',
                       'v0.15.9':report_name('interface_v159_review.json')})
_STAGE_FOLDED={k.casefold():v for k,v in _STAGE_ALIASES.items()}
_PREFIX=re.compile(r'^(?P<head>(?:\[\d\d:\d\d:\d\d\]\s*)?(?:(?:\[(?:steamclient|steamui|single)\]\s*|(?:DLL|single|steamclient|steamui|Внимание):\s*))*(?:Адресный этап\s+)?)(?P<stage>'+ '|'.join(re.escape(k) for k in sorted(_STAGE_ALIASES,key=len,reverse=True))+r')(?=$|\s*[:—–]|[ \t]+(?![/\\]))',re.I)


def display_stage(value):
    return _STAGE_FOLDED.get(str(value).casefold(), display_text(value))


# Known shared-tag messages are disambiguated before generic prefix replacement.
_LATE_MESSAGES = (
    ('автоматически проверяю оставшиеся спорные RVA по вызывающим функциям', 'Caller First'),
    ('Caller First', 'Caller First'),
    ('автоматически объединяю стратегии поиска RVA', 'Strategy Fusion'),
    ('Strategy Fusion', 'Strategy Fusion'),
    ('ищу точный RVA Dispatch', algorithm_name('dispatch')),
    ('Dispatch', algorithm_name('dispatch')),
    ('TOML-предпросмотр', report_name('rva_final_v158_review.json')),
    ('предпросмотр TOML', report_name('rva_final_v158_review.json')),
)
_LOG_HEAD=re.compile(r'^(?:\[\d\d:\d\d:\d\d\]\s*)?(?:(?:\[(?:steamclient|steamui|single)\]\s*|(?:DLL|single|steamclient|steamui|Внимание):\s*))*',re.I)

def _display_line(line):
    head=_LOG_HEAD.match(line).group();body=line[len(head):]
    # Translate only explicit stage prefixes; do not translate arbitrary error text or paths.
    if body.startswith('v0.15.8: '):
        rest=body[len('v0.15.8: '):]
        for prefix,name in _LATE_MESSAGES:
            if rest.startswith(prefix):
                return display_text(head+name+': '+rest)
    cache=re.match(r'^(Table|Usage) (usage|identity|family|crossvalidation)_(known|target):\s*',body,re.I)
    if cache:
        key={'usage':'usage_context','identity':'table_identity','family':'table_family','crossvalidation':'crossvalidation'}[cache[2].lower()]
        return display_text(head+algorithm_name(key)+' — '+('исходная DLL' if cache[3]=='known' else 'целевая DLL')+': '+body[cache.end():])
    generic=re.match(r'^(known|target):\s*',body)
    if generic:
        tail=body[generic.end():]
        tail=re.sub(r'^готовый inventory v\d+ из кэша', 'готовая инвентаризация из кэша',tail)
        return display_text(head+('Исходная DLL' if generic[1]=='known' else 'Целевая DLL')+': '+tail)
    match=_PREFIX.match(line)
    if not match:return display_text(line)
    name=display_stage(match['stage']);tail=line[match.end():]
    side=re.match(r'^(?: (targeted provenance|interface owner export))? (known|target)(?=[: (])',tail,re.I)
    if side:
        detail={'targeted provenance':'адресное извлечение контекста','interface owner export':'экспорт владельцев интерфейсов'}.get((side[1] or '').lower())
        tail=(' — '+detail if detail else '')+' — '+('исходная DLL' if side[2].lower()=='known' else 'целевая DLL')+tail[side.end():]
    return display_text(match['head']+name+tail)


def display_log(value):
    if not isinstance(value,str): return value
    return '\n'.join(_display_line(line) for line in value.split('\n'))
