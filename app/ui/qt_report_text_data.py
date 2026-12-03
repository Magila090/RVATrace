"""Read-only native Qt projections of the eight legacy table/text reports.
Each column, summary, caution and detail formatter follows its corresponding
legacy dashboard. No GUI objects or file mutations are used here.
"""
from dataclasses import dataclass
from app.ui.shared.display_text import display_text

@dataclass(frozen=True)
class TextDashboard:
    headers: tuple
    rows: tuple
    summary: str
    warning: str
    first_selection: bool
    wrap: bool
    widths: tuple
    def detail(self, record):
        return next((text for item, _, text in self.rows if item is record), '')


def family_detail(x):
    coverage = x['source_reference_coverage']
    lines = ['Функция: ' + ', '.join(x['names']), 'Исходный RVA: ' + x['source_rva'], 'Результат: ' + x['decision'], 'Лидер только для проверки: ' + (x.get('leader_for_review') or 'нет'), 'Найденных массивов: ' + str(x['source_run_count']), 'Исходные обращения: всего={}, внутри массива={}, вне={}'.format(coverage['total_usage_rows'], coverage['accepted_inside_run'], coverage['outside_run']), 'Вне массива: до={} после={} на расстоянии 1-4={} 5-32={} >32={}'.format(coverage['outside_before'], coverage['outside_after'], coverage['outside_1_to_4'], coverage['outside_5_to_32'], coverage['outside_over_32']), 'Уникальных владельцев вне: {}'.format(coverage['outside_unique_owners']), '']
    for rank, c in enumerate(x['candidates'], 1):
        lines.extend(['{}. {}  {}'.format(rank, c['target_rva'], c['status']), '   Точных владельцев={}  неповторяющихся соседних методов={}'.format(c['exact_owner_matches'], c['best_independent_neighbor_sources']), '   VT на исходном относительном месте={}  уникальный код={}  семантика={}'.format(c['best_vt_same_relative'], c['best_byte_same_relative'], c['best_semantic_same_relative']), '   Владельцы: совпавшее смещение инструкции={}  совпавший хеш байтов={}'.format(c['best_owner_site_offsets_equal'], c['best_owner_byte_hash_equal']), '   Целевые массивы={}  внутри={}  вне={}'.format(c['target_run_count'], c['target_reference_coverage']['accepted_inside_run'], c['target_reference_coverage']['outside_run'])])
        if c['source_run_errors'] or c['target_run_errors']:
            lines.append('   Ошибки массивов: ' + str(c['source_run_errors'] + c['target_run_errors']))
        p = c['best_run']
        if p:
            lines.extend(['   Массивы {} ({} указ.) → {} ({} указ.)'.format(p['source_run_start_rva'], p['source_slots'], p['target_run_start_rva'], p['target_slots']), '   Уникальных методов: {} → {}'.format(p['source_unique_methods'], p['target_unique_methods']), '   Опоры VT={}  совпавшая позиция={}  повторения не увеличивают счёт'.format(p['vt_matched_functions'], p['vt_same_relative_functions'])])
            for n in p['unique_match_details'][:12]:
                lines.append('      ' + n['source_rva'] + (' [КОНФЛИКТ]' if n['conflict'] else '') + ' ' + str(n['methods']))
        lines.append('')
    return '\n'.join(lines)


def family_project(report):
    overview = report['summary']
    cols = [('name', 'Функция', 305), ('source', 'Исходный RVA', 135), ('decision', 'Результат', 280), ('leader', 'Лидер для проверки', 145), ('n', 'Вариантов', 90)]
    items = report.get('items', [])
    summary_text = 'Групп: {}   Кандидатов: {}   Сопоставлений массивов: {}   |   table_family_run_pairs.csv'.format(overview['groups'], overview['candidates'], overview['run_pairs'])
    warning = 'Диагностика, не подтверждение C++-интерфейса. Похожие массивы и повторяющиеся указатели не доказывают равенство методов. RVA в TOML не меняются.'
    rows = tuple((entry, tuple(('; '.join(entry['names']), entry['source_rva'], entry['decision'], entry['leader_for_review'] or '—', entry['candidate_count'])), family_detail(entry)) for entry in items)
    return TextDashboard(tuple(display_text(c[1]) for c in cols),rows,summary_text,warning,True,False,tuple(c[2] for c in cols))


def global_detail(x):
    lines = ['Функция: ' + ', '.join(x['names']), 'Источник: ' + x['source_rva'], 'Глобальный сценарий: ' + (x.get('global_scenario_rva') or 'без назначения'), 'Отрыв от лучшей альтернативной глобальной расстановки: ' + str(x.get('global_margin')), 'Предупреждения: ' + (', '.join(x.get('warnings', [])) or 'нет'), 'Все изменения расположения являются диагностическими, а не доказанными.', '']
    for rank, c in enumerate(x.get('top_candidates', [])[:60], 1):
        lines.append('{}: {} | оценка={} (граф={} + локально={} + пара={}) | опор расположения {} (слева {}, справа {}) | структурных пар={}'.format(rank, c['rva'], c['global_score'], c.get('score'), c['layout_bonus'], c['pair_bonus'], c['anchor_votes'], c['anchor_left'], c['anchor_right'], len(c['pair_layout'])))
        if c['pair_layout']:
            for r in c['pair_layout'][:8]:
                lines.append('    ↳ {} → {} | разница расстояния {} байт | проверено сочетаний {}{}'.format(r['neighbor_source_rva'], r['neighbor_target_rva'], r['relative_distance_error'], r['pair_options'], ' | уникально' if r['pair_is_unique_among_retained'] else ' | НЕ уникально'))
        if c['baseline_target_collision']:
            lines.append('    ↳ RVA уже занят прежним предложением; в сценарии запрещён')
    return '\n'.join(lines)


def global_project(data):
    stats = data['summary']
    info = 'Прежних RVA не меняли | Нерешённых групп: {} | Лидеров для проверки: {} | Неоднозначных: {} | Пар с сохранённым расположением: {}'.format(stats['pending_groups'], stats['strong_context_leads'], stats['ambiguous'], stats['candidate_pairs_with_layout_agreement'])
    cols = [('names', 'Функция', 290), ('source_rva', 'Исходный RVA', 130), ('old_decision', 'Было v0.10.6', 210), ('decision', 'Статус v0.10.7', 260), ('global_scenario_rva', 'RVA сценария', 135), ('global_margin', 'Отрыв', 85), ('candidate_count', 'Вариантов', 90)]
    items = data['items']
    summary_text = info
    warning = '«Глобальный сценарий» — лишь один бесконфликтный набор кандидатов, НЕ готовый TOML и НЕ доказательство правильности RVA. Ничьи и неполные списки кандидатов обозначаются отдельно.'
    rows = tuple((x, tuple([', '.join(x.get(k, [])) if k == 'names' else x.get(k) if x.get(k) is not None else '—' for k, _, _ in cols]), global_detail(x)) for x in items)
    return TextDashboard(tuple(display_text(c[1]) for c in cols),rows,summary_text,warning,False,True,tuple(c[2] for c in cols))


def positional_detail(r):
    b = r['best_pair'] or {}
    lines = ['Функция: ' + ', '.join(r['names']), 'Исходный RVA: ' + r['source_rva'], 'Статус: ' + r['status'], 'Лидер для проверки: ' + (r['leader_for_review'] or 'нет'), 'Наблюдаемый лидер (не обязательно убедителен): ' + str(r['best_observed_candidate']), 'Неполных альтернатив: ' + str(r['candidate_run_missing']), 'Отрыв от 2-го кандидата (только обучение): ' + str(r['train_margin_to_second_candidate']), 'Отрыв от другой наблюдаемой таблицы: ' + str(r['table_margin_to_second_observed_table']), 'Мин. отрыв при исключении одной опоры: ' + str(r['leave_one_out_min_train_margin']), 'Обучающие методы: ' + str(b.get('train_methods', 0)) + ' / проверочные: ' + str(b.get('heldout_methods', 0)), 'VT: обучение ' + str(b.get('train_vt', 0)) + ' / проверка ' + str(b.get('heldout_vt', 0)), 'Семантические хеши: обучение ' + str(b.get('train_semantic', 0)) + ' / проверка ' + str(b.get('heldout_semantic', 0)), 'Исходный массив: ' + str(b.get('source_run_start_rva', 'нет')), 'Целевой массив: ' + str(b.get('target_run_start_rva', 'нет')), 'Совпадение индекса: ' + str(b.get('same_center_index', False)), 'Конфликтов метода: ' + str(b.get('conflicts', 0)), '', 'ВСЕ КАНДИДАТЫ:']
    for i, c in enumerate(r['candidates'], 1):
        x = c['best_pair'] or {}
        lines.append('{}) {}   train={}  holdout={}   VT={}/{} sem={}/{} index={}  conflicts={}'.format(i, c['target_rva'], x.get('train_methods', 0), x.get('heldout_methods', 0), x.get('train_vt', 0), x.get('heldout_vt', 0), x.get('train_semantic', 0), x.get('heldout_semantic', 0), x.get('same_center_index', False), x.get('conflicts', 0)))
    lines += ['', 'Отчёты: positional_summary.csv, positional_candidates.csv, positional_run_pairs.csv.', 'Критерий требует повторяемого позиционного совпадения на обучающей и проверочной части; этот разбор НЕ подтверждает поведение метода в программе.']
    return '\n'.join(lines)


def positional_project(data):
    s = data['summary']
    cols = [('name', 'Функция', 270), ('source', 'Исходный RVA', 135), ('status', 'Результат', 340), ('leader', 'Сильный кандидат', 150), ('count', 'Вариантов', 90)]
    rows = data['items']
    summary_text = 'Групп: {} · кандидатов: {} · структурных лидеров для проверки: {}'.format(s['groups'], s['candidates'], s['review_leads'])
    warning = 'Проверочные методы выбраны из тех же VT/хеш-признаков. Это НЕ независимая истина. Неполные альтернативы остаются возможными. RVA и TOML автоматически НЕ меняются.'
    rows = tuple((r, tuple(('; '.join(r['names']), r['source_rva'], r['status'], r['leader_for_review'] or '—', r['candidate_count'])), positional_detail(r)) for r in rows)
    return TextDashboard(tuple(display_text(c[1]) for c in cols),rows,summary_text,warning,True,False,tuple(c[2] for c in cols))


def identity_detail(item):
    lines = ['Функция: ' + ', '.join(item['names']), 'Исходный RVA: ' + item['source_rva'], 'Статус: ' + item['decision'], 'Лидер ТОЛЬКО для проверки: ' + (item.get('leader_for_review') or 'нет'), 'Полнота экспорта: ' + str(item.get('complete')), 'Подробная диагностика: table_identity_export_diagnostics.csv', '']
    for i, c in enumerate(item['candidates'], 1):
        lines.extend(['{}) {} | {} | владельцы={} | точный слот={} | соседний слот={} | пар массивов={}'.format(i, c['target_rva'], c['status'], c['matched_owner_count'], c['exact_slot_owners'], c['nearby_only_owners'], c['observed_run_pairs']), '   Опорные соседние методы: {} (на той же позиции: {})'.format(c['best_run_neighbor_anchors'], c['best_run_same_position_anchors'])])
        if c.get('export_errors'):
            lines.append('   ОШИБКИ экспорта: ' + ', '.join(c['export_errors']))
        if c.get('export_warnings'):
            lines.append('   ПРЕДУПРЕЖДЕНИЯ: ' + ', '.join(c['export_warnings']))
        if c.get('no_match_reason'):
            lines.append('   Почему совпадений нет: ' + c['no_match_reason'])
        for side in ('source', 'target'):
            stats = c.get(side + '_export_diagnostics', {}).get('stats', {})
            lines.append('   {}: сырых слотов={}, годных={}, ссылок={}, принятых={}, владельцев={}, отказов={}'.format('Исходная' if side == 'source' else 'Целевая', stats.get('raw_slot_locations'), stats.get('validated_slots'), stats.get('usage_slot_users'), stats.get('accepted_references'), stats.get('unique_owners'), stats.get('rejected_references')))
        for run in c['run_pairs'][:15]:
            lines.append('   Массив {} → {} | владельцев={} | точных={} | опорных соседей={}'.format(run['source_run_start_rva'], run['target_run_start_rva'], run['mapped_owners'], run['exact_slot_owners'], run['best_neighbor_anchors']))
        for d in c['owner_details'][:50]:
            lines.append('      {} → {} | код: {} → {} | слот {} → {} | {} | смещение {}'.format(d['source_owner_rva'], d['target_owner_rva'], d['source_call_site_rva'], d['target_call_site_rva'], d['source_slot_rva'], d['target_slot_rva'], 'ТОЧНО' if d['exact_slot'] else 'СОСЕДНИЙ', d['slot_offset']))
        if len(c['owner_details']) > 50:
            lines.append('      ... все остальные см. table_identity_owner_sites.csv')
        lines.append('')
    return '\n'.join(lines)


def identity_project(report):
    stats = report.get('summary', {})
    columns = [('function', 'Функция', 300), ('source', 'Исходный RVA', 125), ('decision', 'Результат', 290), ('leader', 'Кандидат', 125), ('n', 'Вариантов', 85)]
    groups = report.get('items', [])
    summary_text = 'Функций: {} | Кандидатов: {} | Отчёты: table_identity_owner_sites.csv'.format(stats.get('groups', 0), stats.get('candidates', 0))
    warning = 'Диагностика: массив указателей не обязательно является таблицей интерфейса. Повторные обращения к одному массиву не подтверждают независимость. Новый RVA автоматически не выбирается и TOML не меняется.'
    rows = tuple((item, tuple(('; '.join(item['names']), item['source_rva'], item['decision'], item.get('leader_for_review') or '—', item['candidate_count'])), identity_detail(item)) for item in groups)
    return TextDashboard(tuple(display_text(c[1]) for c in columns),rows,summary_text,warning,True,False,tuple(c[2] for c in columns))


def usage_detail(item):
    lines = ['Функция: ' + ', '.join(item['names']), 'Исходный RVA: ' + item['source_rva'], 'Статус: ' + item['decision'], 'Уникальный лидер для проверки: ' + (item.get('unique_leader_for_review') or 'нет'), 'Все варианты исследованы: ' + str(item['complete']), 'Сопоставления — предварительные VT-опоры (не независимый эталон)', '']
    for index, c in enumerate(item['candidates'], 1):
        lines.append('{}) {} | {} | опорных владельцев={} | прямых={} | табличных={}'.format(index, c['rva'], c['status'], c['unique_owner_matches'], c['direct_owner_matches'], c['table_owner_matches']))
        lines.append('   Вызовов/ссылок: исходная={}, новая={}; обращений к таблицам: исходная={}, новая={}'.format(c['source_call_sites'], c['target_call_sites'], c['source_slot_uses'], c['target_slot_uses']))
        if c['matched_owners']:
            lines.append('   Совпавшие исходные владельцы: ' + ', '.join(c['matched_owners']))
        if c.get('source_table_status') != 'OK' or c.get('target_table_status') != 'OK':
            lines.append('   Экспорт таблиц неполный: источник={}, цель={}'.format(c.get('source_table_status'), c.get('target_table_status')))
    return '\n'.join(lines)


def usage_project(result):
    stats = result.get('summary', {})
    columns = [('name', 'Функция', 280), ('source', 'Исходный RVA', 125), ('decision', 'Статус', 240), ('leader', 'Лидер', 120), ('matches', 'Совпавшие владельцы', 160), ('candidates', 'Кандидатов', 95)]
    items = result.get('items', [])
    summary_text = 'Нерешённых функций: {} | Кандидатов: {} | Лидеров для ручной проверки: {}'.format(stats.get('groups', 0), stats.get('candidates', 0), stats.get('leaders_for_review', 0))
    warning = 'Сопоставление ссылок основано на предварительных соответствиях VT. Указатели не обязательно являются vtable. Ни один новый RVA не подтверждён и не записан в TOML автоматически.'
    rows = tuple((x, tuple(['; '.join(x['names']), x['source_rva'], x['decision'], x.get('unique_leader_for_review') or '—', x.get('lead_score', 0), x['candidate_count']]), usage_detail(x)) for x in items)
    return TextDashboard(tuple(display_text(c[1]) for c in columns),rows,summary_text,warning,True,False,tuple(c[2] for c in columns))


def joint_detail(row):
    lines = ['ВЫБРАННЫЙ ИСХОДНЫЙ RVA: ' + row['source_rva'], 'Секции / псевдонимы: ' + ', '.join(row['sections']), 'Предыдущие предложения: ' + (', '.join(row['baseline_proposals']) or 'нет'), 'Статус: ' + row['decision'], 'Ранжирование только среди обнаруженных кандидатов; отсутствие других НЕ доказано.', '']
    for i, c in enumerate(row['ranked_candidates'][:60], 1):
        lines.append('{:>3}. {} | баллы={} | якоря={}/{} | совместные связи={} (однозначных={}) | редкие строки={} | CFG={}'.format(i, c['rva'], c['score'], c['anchor_matched'], c['anchor_tested'], c['joint_links'], c['joint_unique_links'], c['rare_strings'], c['cfg_shape']))
        if c['anchor_sources']:
            lines.append('     VT-опоры: ' + ', '.join(c['anchor_sources']))
        if c['collision_sources']:
            lines.append('     Возможный конфликт: ' + ', '.join(c['collision_sources']))
        if c['joint_link_details']:
            lines.append('     Совместные связи: ' + ', '.join((x['source_neighbor'] + ('→' + x['unique_target'] if x['unique_target'] else ' (вариантов: ' + str(x['compatible_target_count']) + ')') for x in c['joint_link_details'][:10])))
        lines.append('     Хеш кода: semantic={} normalized={} mnemonic={} | VT={} BSim={}'.format(c['semantic_match'], c['normalized_match'], c['mnemonic_match'], c['strong_vt'], c['strong_bsim']))
    return '\n'.join(lines)


def joint_project(data):
    stats = data['summary']
    header = 'Исходных групп: {}  |  Старые предложения сохранены: {}  |  Без предложения: {}  |  Новых графовых лидеров для проверки: {}  |  Dispatch исключён'.format(stats['source_groups'], stats['baseline_groups_preserved'], stats['pending_groups'], stats['new_joint_context_leads'])
    fields = [('sections', 'Секции TOML', 180), ('names', 'Функции', 310), ('source_rva', 'Исходный RVA', 120), ('decision', 'Результат', 235), ('best_rva', 'Лидер', 120), ('candidate_count', 'Кандидатов', 110), ('margin', 'Отрыв', 90)]
    entries = data['items']
    summary_text = header
    warning = 'Все результаты диагностические. Лидер НЕ означает подтверждённый RVA и не добавляется автоматически в TOML.'
    rows = tuple((row, tuple(['; '.join(row.get(k) or []) if k in ('sections', 'names') else row.get(k) if row.get(k) is not None else '' for k, _, _ in fields]), joint_detail(row)) for row in entries)
    return TextDashboard(tuple(display_text(c[1]) for c in fields),rows,summary_text,warning,False,True,tuple(c[2] for c in fields))


def crossvalidation_detail(g):
    t = g.get('heldout_result') or {}
    lines = ['Функция: ' + ', '.join(g['names']), 'Источник: ' + g['source_rva'], 'Статус: ' + g['status'], 'Лидер для проверки: ' + (g['leader_for_review'] or 'нет'), 'Лучший наблюдаемый кандидат: ' + (g['best_observed_candidate'] or 'нет'), 'Ранжирование выполнено ТОЛЬКО по обучению.', 'Обучающий отрыв: ' + str(g['train_margin_to_next']), 'Оставшиеся альтернативы без полной таблицы: ' + str(g['unresolved_alternative_count']), 'Отложенные методы: всего={}, с доступным соответствием={}, совпали={}, без соответствия={}, конфликты={}'.format(t.get('pool', 0), t.get('mapped', 0), t.get('match', 0), t.get('unmapped', 0), t.get('conflict', 0) + t.get('different_position', 0)), '', 'КАНДИДАТЫ:']
    for rank, c in enumerate(g['candidates'], 1):
        b = c.get('best_pair') or {}
        train = b.get('training') or {}
        held = b.get('heldout') or {}
        lines.append('{}. {} | {} | train={} test={} (пул={})'.format(rank, c['target_rva'], c['health']['status'], train.get('match', 0), held.get('match', 0), held.get('pool', 0)))
        if b:
            lines.append('   Таблицы {} → {}; индекс={} → {}; VT обучение={}'.format(b['source_run_start_rva'], b['target_run_start_rva'], b['source_center_index'], b['target_center_index'], train.get('vt_matches', 0)))
        else:
            lines.append('   Причины отсутствия полной таблицы: ' + ', '.join(c['health'].get('reasons', [])))
    lines.append('')
    lines.append('ПОДРОБНОСТИ: table_crossvalidation_holdout_checks.csv')
    lines.append('НЕПОЛНЫЕ АЛЬТЕРНАТИВЫ: table_crossvalidation_missing_alternatives.csv')
    return '\n'.join(lines)


def crossvalidation_project(report):
    summary = report['summary']
    cols = [('name', 'Функция', 275), ('src', 'Исходный', 115), ('status', 'Статус', 360), ('lead', 'Лучший кандидат', 125), ('missing', 'Неполных альтернатив', 135)]
    groups = report.get('items', [])
    summary_text = 'Групп {} | Кандидатов {} | Лидеров для проверки {} | Неполных альтернатив {}'.format(summary['groups'], summary['candidates'], summary['review_leads'], summary['candidate_missing_run'])
    warning = 'Проверочная часть выбрана заранее из ВСЕХ различных методов исходного массива. Это внутренняя проверка, НЕ независимый функциональный эталон. Без ручной проверки исходный TOML не меняется.'
    rows = tuple((g, tuple(('; '.join(g['names']), g['source_rva'], g['status'], g['best_observed_candidate'] or '—', g['unresolved_alternative_count'])), crossvalidation_detail(g)) for g in groups)
    return TextDashboard(tuple(display_text(c[1]) for c in cols),rows,summary_text,warning,True,False,tuple(c[2] for c in cols))


def table_usage_detail(item):
    evidence = item['winner_usage']
    lines = ['Функция: ' + ', '.join(item['names']), 'Исходный RVA: ' + item['source_rva'], 'Лидер: ' + item['leader_rva'], 'Пара таблиц: {} -> {}'.format(item['source_table_rva'], item['target_table_rva']), 'Результат: ' + item['status'], 'Проверка пары таблиц: ' + evidence['status'], 'Статические кодовые ссылки: исходная {} / целевая {}'.format(evidence['source_code_refs'], evidence['target_code_refs']), 'Статические ссылки из данных: исходная {} / целевая {}'.format(evidence['source_data_refs'], evidence['target_data_refs']), 'Сопоставленных владельцев: {}'.format(evidence['mapped_owner_count']), 'Одинаковых слотов: {}'.format(evidence['same_slot_owner_count']), 'Одинаковый слот + смещение инструкции + мнемоника: {}'.format(evidence['same_site_owner_count']), 'Конфликтов по индексам: {}'.format(evidence['conflicting_owner_count']), 'Альтернатив с той же таблицей: {}'.format(item['competing_same_table_candidate_count']), 'Других таблиц конкурентов: {}'.format(item['distinct_competing_tables']), 'Альтернатив без таблиц: {}'.format(item['unresolved_candidate_tables']), 'Таблиц конкурентов без годных статических XREF: {}'.format(item['competing_tables_without_usable_static_xrefs']), 'Символы начала таблицы (слабый признак): {} / {}'.format(evidence.get('source_symbol'), evidence.get('target_symbol')), '', 'Совпадающие владельцы (не более 20):']
    for owner in evidence.get('matching_owners', [])[:20]:
        lines.append(' {} -> {} | slot={} | {} -> {} | exact={}'.format(owner['source_owner_rva'], owner['target_owner_rva'], owner['slot_index'], owner['source_site_rva'], owner['target_site_rva'], owner['same_site_offset_and_mnemonic']))
    lines.extend(['', 'Кандидаты на основе той же таблицы не различаются этой проверкой.', '', 'Файлы: table_usage_summary.csv, table_usage_pair_comparisons.csv,', 'table_usage_owner_sites.csv, table_usage_review.json'])
    return '\n'.join(lines)


def table_usage_project(report):
    s = report['summary']
    cols = [('name', 'Функция', 250), ('lead', 'Предлагаемый RVA', 145), ('result', 'Результат', 340), ('paired', 'Точные владельцы', 140), ('rivals', 'Та же таблица у конкурентов', 210)]
    entries = report['items']
    summary_text = 'Функций: {} | Исходных таблиц: {} | Целевых: {} | Пар: {} | Принятых RVA: 0'.format(s['groups'], s['tables_known'], s['tables_target'], s['table_pairs_tested'])
    warning = 'Только статические XREF. Отсутствие ссылки не доказывает отсутствие регистрации. VT-опоры предварительные. Никаких изменений TOML.'
    rows = tuple((item, tuple(('; '.join(item['names']), item['leader_rva'], item['status'], item['winner_usage']['same_site_owner_count'], item['competing_same_table_candidate_count'])), table_usage_detail(item)) for item in entries)
    return TextDashboard(tuple(display_text(c[1]) for c in cols),rows,summary_text,warning,True,True,tuple(c[2] for c in cols))


PROJECTORS = {
    'table_family_review.json': family_project,
    'global_consistency_review.json': global_project,
    'positional_review.json': positional_project,
    'table_identity_review.json': identity_project,
    'usage_context_review.json': usage_project,
    'joint_graph_review.json': joint_project,
    'table_crossvalidation_review.json': crossvalidation_project,
    'table_usage_review.json': table_usage_project,
}
SCHEMAS = {'table_family_review.json': 1, 'positional_review.json': 1, 'table_identity_review.json': 2, 'table_crossvalidation_review.json': 1, 'table_usage_review.json': 1}
TEXT_REPORTS = frozenset(PROJECTORS)

def project_text(name,doc):
    if name in SCHEMAS and doc.get("schema") != SCHEMAS[name]:
        raise ValueError("Неподдерживаемая схема отчёта: " + name)
    if not isinstance(doc.get("items"), list):
        raise ValueError("Нет массива items: " + name)
    result = PROJECTORS[name](doc)
    if any(len(row) != len(result.headers) for _,row,_ in result.rows):
        raise ValueError("Несовместимые столбцы отчёта")
    return result
