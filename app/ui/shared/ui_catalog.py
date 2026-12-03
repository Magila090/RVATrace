"""Stable UI vocabulary. Keys are existing report paths and algorithm/action IDs; never rename stored data."""
ALGORITHMS = {'auto_location': ('Автоматическое уточнение границ',
                   'Auto Location',
                   'Автоматическое уточнение границ исходных RVA и сохранение ручных уточнений.'),
 'auto_vt': ('Version Tracking',
             'Version Tracking',
             'Автоматическое создание и кэширование сопоставлений VT. Можно указать готовый CSV.'),
 'auto_bsim': ('BSim', 'BSim', 'Автоматическое создание базы H2 и кэширование поиска. Можно указать готовые данные BSim.'),
 'deep_cfg': ('Глубокий анализ CFG', 'Deep CFG', 'Глубокое сравнение графов потока управления спорных функций.'),
 'call_xrefs': ('Анализ ссылок на вызовы', 'Call XREF', 'Сравнение контекста вызовов и перекрёстных ссылок.'),
 'data_xrefs': ('Анализ ссылок на данные', 'Data XREF', 'Анализ ссылок на данные и возможных таблиц указателей.'),
 'table_alignment': ('Сопоставление групп таблиц', 'Table Alignment', 'Сопоставление объединённых кандидатов и групп таблиц.'),
 'local_alignment': ('Локальные смещения', 'Local Alignment', 'Построение локальной карты смещений по VT-парам.'),
 'interior_alignment': ('Проверка внутренних RVA',
                        'Interior Alignment',
                        'Проверка инструкций внутри функций для внутренних RVA. Может не требоваться.'),
 'adaptive_candidates': ('Адаптивный поиск кандидатов',
                         'Adaptive Candidates',
                         'Поиск альтернатив при разрывах локальных смещений.'),
 'structural_recovery': ('Структурное восстановление кандидатов', 'Structural Recovery', 'Графовое восстановление кандидатов.'),
 'joint_graph': ('Совместный графовый анализ', 'Joint Graph', 'Совместный графовый анализ кандидатов.'),
 'global_consistency': ('Глобальное согласование RVA',
                        'Global Consistency',
                        'Проверка глобального согласования и взаимного расположения RVA.'),
 'usage_context': ('Анализ мест использования', 'Usage Context', 'Анализ мест использования функций и таблиц указателей.'),
 'deep_context': ('Глубокий анализ контекста', 'Deep Context', 'Целевой экспорт P-code и анализ использования таблиц.'),
 'table_identity': ('Проверка идентичности таблиц', 'Table Identity', 'Проверка идентичности таблиц и точных обращений.'),
 'table_family': ('Анализ семейств таблиц', 'Table Family', 'Анализ полных массивов указателей и причин отклонения ссылок.'),
 'positional_alignment': ('Позиционное сопоставление методов',
                          'Positional Alignment',
                          'Проверка позиций методов в соответствующих массивах.'),
 'crossvalidation': ('Перекрёстная проверка таблиц', 'Crossvalidation', 'Проверка по всем методам исходных таблиц.'),
 'table_usage': ('Использование таблиц', 'Table Usage', 'Контекст регистрации и использования таблиц, статические ссылки.'),
 'owner_recovery': ('Восстановление владельцев таблиц',
                    'Owner Recovery',
                    'Восстановление владельцев таблиц без обязательного VT в самом этапе.'),
 'owner_flow': ('Анализ контекста владельцев', 'Owner Flow', 'Адресный P-code и контекст владельцев таблиц.'),
 'automatic_recovery': ('Восстановление кандидатов',
                        'Automatic Recovery',
                        'Полный анализ конкурирующих кандидатов и проверка выбора RVA.'),
 'late_pipeline': ('Расширенные проверки RVA', 'Late Pipeline', 'Caller First, Strategy Fusion и расширенные адресные проверки.'),
 'dispatch': ('Проверка Dispatch', 'Dispatch', 'Проверка внутренних RVA Dispatch, если они присутствуют в шаблоне.')}

ALGORITHM_GROUPS = [('Основное сопоставление',
  ('auto_location', 'auto_vt', 'auto_bsim', 'adaptive_candidates', 'structural_recovery', 'joint_graph', 'global_consistency')),
 ('Анализ функций',
  ('deep_cfg', 'call_xrefs', 'data_xrefs', 'local_alignment', 'interior_alignment', 'usage_context', 'deep_context')),
 ('Анализ интерфейсов',
  ('table_alignment',
   'table_identity',
   'table_family',
   'positional_alignment',
   'crossvalidation',
   'table_usage',
   'owner_recovery',
   'owner_flow')),
 ('Дополнительные проверки', ('automatic_recovery', 'late_pipeline', 'dispatch'))]

REPORTS = {'rva_final_v158_review.json': ('Итоговые результаты функций', ('dispatch',), 'Итоговый список RVA и SIG функций; включает результат проверки Dispatch, если она выполнялась.'),
 'interface_v159_review.json': ('Итоговые результаты интерфейсов', (), 'Итоговые таблицы и методы интерфейсов.'),
 'evidence_report.json': ('Основной отчёт сопоставления', (), 'Базовые соответствия и сохранённые доказательства.'),
 'strategy_fusion_review.json': ('Strategy Fusion', ('late_pipeline',), 'Объединённая проверка RVA и конкурирующих кандидатов.'),
 'matching_review.json': ('Сопоставление кандидатов',
                          ('auto_vt', 'auto_bsim'),
                          'Кандидаты из доступных источников, включая VT и BSim.'),
 'auto_location_review.json': ('Границы RVA и восстановление кандидатов',
                               ('auto_location', 'adaptive_candidates', 'structural_recovery'),
                               'Общее окно уточнения границ, адаптивного поиска и структурного восстановления.'),
 'joint_graph_review.json': (None, ('joint_graph',), 'Совместный графовый анализ кандидатов.'),
 'global_consistency_review.json': (None,
                                    ('global_consistency',),
                                    'Проверка глобального согласования и взаимного расположения RVA.'),
 'deep_review.json': (None, ('deep_cfg',), 'Глубокое сравнение графов потока управления спорных функций.'),
 'xref_review.json': (None, ('call_xrefs',), 'Сравнение контекста вызовов и перекрёстных ссылок.'),
 'data_review.json': (None, ('data_xrefs',), 'Анализ ссылок на данные и возможных таблиц указателей.'),
 'local_alignment_review.json': (None, ('local_alignment',), 'Построение локальной карты смещений по VT-парам.'),
 'interior_review.json': (None,
                          ('interior_alignment',),
                          'Проверка инструкций внутри функций для внутренних RVA. Может не требоваться.'),
 'usage_context_review.json': (None, ('usage_context',), 'Анализ мест использования функций и таблиц указателей.'),
 'deep_context_review.json': (None, ('deep_context',), 'Целевой экспорт P-code и анализ использования таблиц.'),
 'table_review.json': (None, ('table_alignment',), 'Сопоставление объединённых кандидатов и групп таблиц.'),
 'table_identity_review.json': (None, ('table_identity',), 'Проверка идентичности таблиц и точных обращений.'),
 'table_family_review.json': (None, ('table_family',), 'Анализ полных массивов указателей и причин отклонения ссылок.'),
 'positional_review.json': (None, ('positional_alignment',), 'Проверка позиций методов в соответствующих массивах.'),
 'table_crossvalidation_review.json': (None, ('crossvalidation',), 'Проверка по всем методам исходных таблиц.'),
 'table_usage_review.json': (None, ('table_usage',), 'Контекст регистрации и использования таблиц, статические ссылки.'),
 'owner_recovery_review.json': (None,
                                ('owner_recovery',),
                                'Восстановление владельцев таблиц без обязательного VT в самом этапе.'),
 'owner_flow_review.json': (None, ('owner_flow',), 'Адресный P-code и контекст владельцев таблиц.'),
 'automatic_recovery_review.json': (None,
                                    ('automatic_recovery',),
                                    'Полный анализ конкурирующих кандидатов и проверка выбора RVA.'),
 'argument_flow_review.json': ('Поток аргументов и вызовов',
                               ('automatic_recovery',),
                               'Сохранённые данные о потоке аргументов и вызовах.'),
 'entry_argument_review.json': ('Входные аргументы переходников',
                                ('automatic_recovery',),
                                'Отчёт о входных аргументах переходников.'),
 'short_transfer_review.json': ('Переходники и операнды',
                                ('automatic_recovery',),
                                'Сохранённые данные переходов и изменений регистров.'),
 'short_wrapper_review.json': ('Короткие обёртки', ('automatic_recovery',), 'Отчёт о коротких функциях и переходниках.'),
 'short_call_review.json': ('Цели CALL', ('automatic_recovery',), 'Отчёт о целях вызовов коротких функций.'),
 'caller_first_review.json': ('Caller First', ('late_pipeline',), 'Сохранённые результаты проверки контекста вызовов.'),
 'experimental_v150/experimental_v150_review.json': ('Независимые методы сопоставления',
                                                     ('late_pipeline',),
                                                     'Отдельные методы проверки RVA.'),
 'experimental_v151/experimental_v151_review.json': ('Происхождение функций и аргументы',
                                                     ('late_pipeline',),
                                                     'Проверки происхождения и контекста функций.'),
 'experimental_v152/experimental_v152_review.json': ('Расширенный анализ CFG',
                                                     ('late_pipeline',),
                                                     'Дополнительные проверки CFG, вызовов и таблиц.'),
 'experimental_v153/experimental_v153_review.json': ('Проверка таблиц и аргументов',
                                                     ('late_pipeline',),
                                                     'Проверки слотов, конкурентов и аргументов.'),
 'experimental_v154/experimental_v154_review.json': ('Проверка расширенных ссылок',
                                                     ('late_pipeline',),
                                                     'Проверки функций, владельцев таблиц и конкурентов.'),
 'experimental_v155/suite_review.json': ('Независимые проверки',
                                         (),
                                         'Результаты отдельных ручных проверок сохранённых доказательств.'),
 'experimental_v156/suite_review.json': ('Проверка декомпиляции', (), 'Ручная проверка результатов декомпиляции.'),
 'experimental_v157/suite_review.json': ('Проверка ABI и вызовов', (), 'Ручная проверка ABI и контекста вызовов.'),
 'analysis_summary.json': ('Сводка анализа', (), 'Сохранённая сводка запуска и параметров.'),
 'pipeline_status.json': ('Статусы этапов', (), 'Сохранённые состояния этапов анализа.')}

DIAGNOSTICS = {'cache': (None, 'Проверка кэша', 'Проверяет наличие необходимых данных кэша; не запускает полный анализ.'),
 'bsim': (None, 'Проверка BSim JSON', 'Сверяет готовый BSim JSON с исходным шаблоном.'),
 'vt': (None, 'Сверка с Version Tracking', 'Сверяет сохранённый отчёт с VT CSV.'),
 'quality': (None, 'Оценка контрольного набора', 'Сравнивает сохранённые соответствия с выбранным контрольным JSON и записывает оценку.'),
 'export': (None, 'Ручное подтверждение RVA / TOML', 'Открывает инструмент ручного подтверждения и экспорта.'),
 'recovery': ('automatic_recovery_review.json', ' — пересчитать', 'Ручная операция по соответствующему отчёту.'),
 'focused': ('automatic_recovery_review.json', ' — дополнить данные', 'Ручная операция по соответствующему отчёту.'),
 'wrappers': ('short_wrapper_review.json', ' — проверить', 'Ручная операция по соответствующему отчёту.'),
 'calls': ('short_call_review.json', ' — проверить', 'Ручная операция по соответствующему отчёту.'),
 'transfers': ('short_transfer_review.json', ' — проверить', 'Ручная операция по соответствующему отчёту.'),
 'arguments': ('entry_argument_review.json', ' — проверить', 'Ручная операция по соответствующему отчёту.'),
 'flow': ('argument_flow_review.json', ' — проверить', 'Ручная операция по соответствующему отчёту.'),
 'caller': ('caller_first_review.json', ' — проверить', 'Ручная операция по соответствующему отчёту.'),
 'fusion': ('strategy_fusion_review.json', ' — пересчитать', 'Ручная операция по соответствующему отчёту.'),
 'positional': ('positional_review.json', ' — пересчитать', 'Ручная операция по соответствующему отчёту.'),
 'crossvalidation': ('table_crossvalidation_review.json', ' — перепроверить', 'Ручная операция по соответствующему отчёту.'),
 'deep_context': ('deep_context_review.json', ' — проверить', 'Ручная операция по соответствующему отчёту.'),
 'table_usage': ('table_usage_review.json', ' — проверить', 'Ручная операция по соответствующему отчёту.'),
 'owner_recovery': ('owner_recovery_review.json', ' — пересчитать', 'Ручная операция по соответствующему отчёту.'),
 'owner_flow': ('owner_flow_review.json', ' — проверить', 'Ручная операция по соответствующему отчёту.'),
 'owner_score': ('owner_flow_review.json', ' — пересчитать оценки', 'Ручная операция по соответствующему отчёту.'),
 'experimental': ('experimental_v150/experimental_v150_review.json', ' — проверить', 'Дополнительная ручная проверка.'),
 'provenance': ('experimental_v151/experimental_v151_review.json', ' — проверить', 'Дополнительная ручная проверка.'),
 'cfg': ('experimental_v152/experimental_v152_review.json', ' — проверить', 'Дополнительная ручная проверка.'),
 'owners': ('experimental_v153/experimental_v153_review.json', ' — проверить', 'Дополнительная ручная проверка.'),
 'independent': ('experimental_v155/suite_review.json', '', 'Выбор способа выполнения проверки.'),
 'independent_offline': ('experimental_v155/suite_review.json',
                         ' — сохранённые данные',
                         'Ручная проверка с выбранным способом получения данных.'),
 'independent_refresh': ('experimental_v155/suite_review.json',
                         ' — обновление через Ghidra',
                         'Ручная проверка с выбранным способом получения данных.'),
 'decompile': ('experimental_v156/suite_review.json', '', 'Выбор способа выполнения проверки.'),
 'decompile_offline': ('experimental_v156/suite_review.json',
                       ' — сохранённые данные',
                       'Ручная проверка с выбранным способом получения данных.'),
 'decompile_fresh': ('experimental_v156/suite_review.json',
                     ' — обновление через Ghidra',
                     'Ручная проверка с выбранным способом получения данных.'),
 'abi': ('experimental_v157/suite_review.json', '', 'Выбор способа выполнения проверки.'),
 'abi_offline': ('experimental_v157/suite_review.json',
                 ' — сохранённые данные',
                 'Ручная проверка с выбранным способом получения данных.'),
 'abi_fresh': ('experimental_v157/suite_review.json',
               ' — обновление через Ghidra',
               'Ручная проверка с выбранным способом получения данных.'),
 'references': ('experimental_v154/experimental_v154_review.json', '', 'Выбор способа выполнения проверки.'),
 'references_offline': ('experimental_v154/experimental_v154_review.json',
                        ' — сохранённые данные',
                        'Ручная проверка с выбранным способом получения данных.'),
 'references_fresh': ('experimental_v154/experimental_v154_review.json',
                      ' — обновление через Ghidra',
                      'Ручная проверка с выбранным способом получения данных.')}

def algorithm_name(key):
    return ALGORITHMS.get(key, (key, '', ''))[0]


def report_name(file, fallback='Отчёт'):
    if isinstance(file, tuple): file=file[0]
    if file not in REPORTS: return fallback
    name, keys, _ = REPORTS[file]
    return name or algorithm_name(keys[0])


def algorithm_reports(key):
    return tuple(report_name(file) for file,(_,keys,_) in REPORTS.items() if key in keys)


def report_tip(file):
    if isinstance(file, tuple): file=file[0]
    if file not in REPORTS: return ''
    _, keys, desc = REPORTS[file]
    result=report_name(file)+'\n'+desc+'\nКатегория: '+report_category(file)+'.'
    if keys: result+='\nСвязанные алгоритмы: '+', '.join(algorithm_name(k)+(f' ({ALGORITHMS[k][1]})' if ALGORITHMS[k][1]!=algorithm_name(k) else '') for k in keys)+'.'
    actions=[diagnostic_name(k) for k,(f,_,_) in DIAGNOSTICS.items() if f==file and not k.endswith(('_offline','_fresh','_refresh'))]
    if actions: result+='\nДиагностика: '+ '; '.join(actions)+'.'
    return result+'\nПросмотр сохранённых данных без повторного анализа.'


def diagnostic_name(key, fallback='Диагностика'):
    if key not in DIAGNOSTICS: return fallback
    file,suffix,_=DIAGNOSTICS[key]
    return report_name(file)+suffix if file else suffix


def diagnostic_tip(key):
    if key not in DIAGNOSTICS: return ''
    from app.diagnostics.diagnostic_availability import CACHE_GHIDRA, RECORDED_PROJECTS, OPTIONAL_GHIDRA
    file,_,desc=DIAGNOSTICS[key]
    text=diagnostic_name(key)+'\n'+desc
    if file:
        text+='\n'+REPORTS[file][2]
        text+='\nРезультаты → '+report_category(file)+' → '+report_name(file)+'.'
    if key in ('independent','decompile','abi','references'):
        return text+'\nGhidra: зависит от выбранного режима. Проверка может изменить отчёты.'
    if key in CACHE_GHIDRA or key in RECORDED_PROJECTS: ghidra='требуется'
    elif key in OPTIONAL_GHIDRA: ghidra='может использоваться при наличии настроек'
    elif key=='cache': ghidra='проверяется наличие установки, не полный анализ'
    else: ghidra='не требуется для этого режима'
    text+='\nGhidra: '+ghidra+'.'
    if key=='cache': text+=' Только проверка доступности кэша.'
    elif key=='export': text+=' Экспорт выполняется отдельным действием.'
    elif key in ('vt','quality'): text+=' Записывает отдельные отчёты проверки в выбранной папке.'
    else: text+=' Проверка может изменить или создать отчёты.'
    return text


# Category of each report is the source of truth for its linked diagnostics.
REPORT_GROUPS = {'Итоговые результаты': ['rva_final_v158_review.json', 'interface_v159_review.json', 'evidence_report.json'],
 'Основное сопоставление': ['matching_review.json',
                            'auto_location_review.json',
                            'joint_graph_review.json',
                            'global_consistency_review.json'],
 'Анализ функций': ['deep_review.json',
                    'xref_review.json',
                    'data_review.json',
                    'local_alignment_review.json',
                    'interior_review.json',
                    'usage_context_review.json',
                    'deep_context_review.json'],
 'Анализ интерфейсов': ['table_review.json',
                        'table_identity_review.json',
                        'table_family_review.json',
                        'positional_review.json',
                        'table_crossvalidation_review.json',
                        'table_usage_review.json',
                        'owner_recovery_review.json',
                        'owner_flow_review.json'],
 'Дополнительные проверки': ['automatic_recovery_review.json',
                             'argument_flow_review.json',
                             'entry_argument_review.json',
                             'short_transfer_review.json',
                             'short_wrapper_review.json',
                             'short_call_review.json',
                             'caller_first_review.json',
                             'strategy_fusion_review.json',
                             'experimental_v150/experimental_v150_review.json',
                             'experimental_v151/experimental_v151_review.json',
                             'experimental_v152/experimental_v152_review.json',
                             'experimental_v153/experimental_v153_review.json',
                             'experimental_v154/experimental_v154_review.json',
                             'experimental_v155/suite_review.json',
                             'experimental_v156/suite_review.json',
                             'experimental_v157/suite_review.json'],
 'Технические отчёты': ['analysis_summary.json', 'pipeline_status.json']}

REPORT_CATEGORIES = {file: category for category, files in REPORT_GROUPS.items() for file in files}

def report_category(file):
    if isinstance(file, tuple): file=file[0]
    return REPORT_CATEGORIES[file]


def diagnostic_category(key):
    file=DIAGNOSTICS[key][0]
    return report_category(file) if file else 'Служебные инструменты'


def categorize_reports(groups):
    actions={}
    for _, entries in groups:
        for entry in entries:
            spec=entry[2];file=spec.files[0] if isinstance(spec.files,tuple) else spec.files
            actions[file]=entry
    return [(category,[actions[file] for file in files if file in actions])
            for category,files in REPORT_GROUPS.items() if any(file in actions for file in files)]


def categorize_diagnostics(groups):
    # Keep the report order, with all modes of a linked action next to each other.
    actions=[entry for _,entries in groups for entry in entries]
    order={file:i for i,file in enumerate(file for files in REPORT_GROUPS.values() for file in files)}
    actions.sort(key=lambda entry:order.get(DIAGNOSTICS[entry[0]][0],-1))
    categories=['Служебные инструменты',*REPORT_GROUPS]
    return [(category,[entry for entry in actions if diagnostic_category(entry[0])==category])
            for category in categories if any(diagnostic_category(entry[0])==category for entry in actions)]
