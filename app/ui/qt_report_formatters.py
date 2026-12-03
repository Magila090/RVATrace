"""Generated pure presentation formatters from the 0.20.0.1 legacy viewers.
Original columns, values and selection details retained.  Recorder objects are
not GUI widgets; no Tk interpreter is created.  The Qt view consumes snapshots.
"""
import json
from pathlib import Path
from app.reports.report_layout import report_root
from app.ui.shared.display_text import display_text
from app.ui.shared.ui_catalog import report_name
from app.version import APP_NAME
from app.ui.qt_report_capture import tk, ttk, messagebox, notifications, prepare_refresh


def project_automatic_window(parent, folder):
    path = report_root(folder) / 'automatic_recovery_review.json'
    if not path.is_file():
        notifications.showwarning(display_text('Нет результатов v0.11.1'), display_text('Сначала нажми кнопку пересчёта RVA v0.11.1.'), parent=parent)
        return
    data = json.loads(path.read_text(encoding='utf-8'))
    challenge_path = report_root(folder) / 'rva_challenge_review.json'
    challenges = json.loads(challenge_path.read_text(encoding='utf-8')) if challenge_path.is_file() else {}
    challenge_by_source = {c['source_rva']: c for c in challenges.get('items', [])}
    ch_stats = challenges.get('summary') or {}
    evidence_path = report_root(folder) / 'evidence_resolution_review.json'
    resolution = json.loads(evidence_path.read_text(encoding='utf-8')) if evidence_path.is_file() else {}
    resolution_by_source = {r['source_rva']: r for r in resolution.get('items', [])}
    resolution_stats = resolution.get('summary') or {}
    w = tk.Toplevel(parent)
    w.title(APP_NAME + ' — ' + report_name('automatic_recovery_review.json'))
    w.geometry('1300x780')
    mode = (data.get('inventory_status') or {}).get('mode', '?')
    stats = data.get('summary') or {}
    ttk.Label(w, text='Инвентари: {}  |  Прежние группы: {}  |  Нерешённые: {}  |  Новых сильных выборов: {}'.format(mode, stats.get('baseline_provisional_groups', 0), stats.get('pending_groups', 0), stats.get('auto_selected_strong', 0)), font=('Segoe UI', 10, 'bold')).pack(fill='x', padx=10, pady=8)
    ttk.Label(w, text='Проверка всех альтернатив: {} групп; гипотез с усиленной проверкой: {}; слепых проверок по инвентарям: {}'.format(ch_stats.get('pending_groups', '—'), ch_stats.get('guarded_auto_selections', '—'), ch_stats.get('blind_tests', '—')), font=('Segoe UI', 9)).pack(fill='x', padx=10)
    ttk.Label(w, text=display_text('v0.12.0: проверено {} кандидатов | безопасных гипотез {} | RVA с неполными признаками {} | сохранённый кэш не изменяется'.format(resolution_stats.get('total_competitors', '—'), resolution_stats.get('guarded_proposals', '—'), resolution_stats.get('focused_target_rvas', '—'))), font=('Segoe UI', 9, 'bold')).pack(fill='x', padx=10, pady=(4, 2))
    ttk.Label(w, text='Сильная гипотеза НЕ означает доказанную эквивалентность. TOML не изменяется.', foreground='#854d0e').pack(fill='x', padx=10)
    frame = ttk.Frame(w)
    frame.pack(fill='both', expand=True, padx=10, pady=8)
    cols = ('name', 'source', 'best', 'status', 'challenge', 'resolution', 'count', 'score', 'margin')
    table = ttk.Treeview(frame, columns=cols, show='headings', height=15)
    headings = {'name': 'Функция', 'source': 'RVA старая', 'best': 'RVA новая', 'status': 'Решение', 'challenge': 'Проверка v0.11.1', 'resolution': 'Решение v0.12.0', 'count': 'Кандидатов', 'score': 'Оценка', 'margin': 'Отрыв'}
    for c in cols:
        table.heading(c, text=headings[c])
        table.column(c, width=230 if c == 'name' else 205 if c in ('status', 'challenge') else 115, stretch=c == 'name')
    scroll = ttk.Scrollbar(frame, orient='vertical', command=table.yview)
    table.configure(yscrollcommand=scroll.set)
    scroll.pack(side='right', fill='y')
    table.pack(side='left', fill='both', expand=True)
    items = data.get('items') or []
    for i, r in enumerate(items):
        table.insert('', 'end', iid=str(i), values=('; '.join(r.get('names') or []), r.get('source_rva'), r.get('best_rva') or '—', r.get('decision'), (challenge_by_source.get(r.get('source_rva')) or {}).get('decision', '—'), (resolution_by_source.get(r.get('source_rva')) or {}).get('decision', '—'), r.get('candidate_count', 0), r.get('best_score') if r.get('best_score') is not None else '—', r.get('margin') if r.get('margin') is not None else '—'))
    detail = tk.Text(w, height=15, wrap='word')
    detail.pack(fill='both', expand=True, padx=10, pady=(0, 10))

    def show(_event=None):
        if not table.selection():
            return
        row = items[int(table.selection()[0])]
        challenge = challenge_by_source.get(row.get('source_rva')) or {}
        resolution_row = resolution_by_source.get(row.get('source_rva')) or {}
        parts = ['Почему: ' + str(row.get('reason', '')), 'v0.12.0 — решение: ' + json.dumps({'decision': resolution_row.get('decision'), 'why': resolution_row.get('reason'), 'rival_reasons': resolution_row.get('rival_reasons'), 'focused_requests': resolution_row.get('focused_target_requests'), 'leader': resolution_row.get('leader')}, ensure_ascii=False, indent=2), 'Проверка v0.11.1: ' + json.dumps({'decision': challenge.get('decision'), 'why': challenge.get('why'), 'leader': challenge.get('leader'), 'equal_or_stronger_raw_evidence_rivals': challenge.get('equal_or_stronger_raw_evidence_rivals'), 'all_rivals_evaluated': challenge.get('all_rivals_evaluated'), 'rivals': (challenge.get('rivals') or [])[:5]}, ensure_ascii=False, indent=2), 'Доказательства лидера: ' + json.dumps(row.get('top_evidence') or {}, ensure_ascii=False, indent=2), 'Покрытие поиска: ' + json.dumps(row.get('discovery') or {}, ensure_ascii=False, indent=2), 'Первые альтернативы: ' + json.dumps((row.get('candidates') or [])[:5], ensure_ascii=False, indent=2)]
        detail.delete('1.0', 'end')
        detail.insert('end', '\n\n'.join(parts))
    table.bind('<<TreeviewSelect>>', show)
    if items:
        first = next((i for i, r in enumerate(items) if r['decision'] != 'BASELINE_PRESERVED_PROVISIONAL'), 0)
        table.selection_set(str(first))
        table.see(str(first))
        show()
    return w

def project_wrapper_window(parent, folder):
    """Separate, always read-only view of targeted Ghidra control-flow checks."""
    path = report_root(folder) / 'short_wrapper_review.json'
    if not path.is_file():
        notifications.showwarning(display_text('Нет отчёта v0.12.1'), 'Сначала запусти проверку коротких обёрток из кэша.', parent=parent)
        return
    report = json.loads(path.read_text(encoding='utf-8'))
    win = tk.Toplevel(parent)
    win.title(APP_NAME + ' — ' + report_name('short_wrapper_review.json'))
    win.geometry('950x560')
    info = report.get('export') or {}
    summary = report.get('summary') or {}
    ttk.Label(win, text='Источник: {}   |   Запрошено: {}   |   Проверено: {}   |   Обычные возвраты: {}   |   Прямые JMP: {}'.format(info.get('mode', '?'), summary.get('requests', 0), summary.get('verified_rows', 0), summary.get('terminal_nonforwarders', 0), summary.get('pure_direct_jumps', 0)), font=('Segoe UI', 10, 'bold')).pack(fill='x', padx=10, pady=10)
    ttk.Label(win, text='Ни размер функции, ни переход на другой RVA не доказывают правильность соответствия. Данные только для автоматической проверки.', foreground='#854d0e').pack(fill='x', padx=10)
    frame = ttk.Frame(win)
    frame.pack(fill='both', expand=True, padx=10, pady=10)
    fields = ('rva', 'kind', 'count', 'target', 'endpoint', 'path')
    table = ttk.Treeview(frame, columns=fields, show='headings')
    titles = {'rva': 'RVA новой DLL', 'kind': 'Классификация', 'count': 'Инстр.', 'target': 'Переход на', 'endpoint': 'Конечная функция', 'path': 'Статус цепочки'}
    for k in fields:
        table.heading(k, text=titles[k])
        table.column(k, width=130 if k not in ('kind', 'path') else 215)
    ys = ttk.Scrollbar(frame, orient='vertical', command=table.yview)
    table.configure(yscrollcommand=ys.set)
    ys.pack(side='right', fill='y')
    table.pack(side='left', fill='both', expand=True)
    recorded = {r['rva']: r for r in report.get('records', [])}
    for addr in report.get('requested_rvas', []):
        v = recorded.get(addr, {})
        table.insert('', 'end', iid=addr, values=(addr, v.get('kind', 'NOT_ANALYZED'), v.get('instruction_count', '—'), v.get('transfer_target_rva') or '—', v.get('endpoint_rva') or '—', v.get('path_status', '—')))
    detail = tk.Text(win, height=7, wrap='word')
    detail.pack(fill='x', padx=10, pady=(0, 10))

    def selected(_event=None):
        if not table.selection():
            return
        data = recorded.get(table.selection()[0])
        detail.delete('1.0', 'end')
        detail.insert('end', json.dumps(data or {'status': 'NOT_EXPORTED'}, ensure_ascii=False, indent=2))
    table.bind('<<TreeviewSelect>>', selected)
    return win

def project_call_window(parent, folder):
    """Read-only review of CALL sites; never displays a verified-RVA claim."""
    path = report_root(folder) / 'short_call_review.json'
    if not path.is_file():
        notifications.showwarning('Нет отчёта CALL', 'Запусти проверку CALL через Ghidra из прежнего кэша.', parent=parent)
        return
    report = json.loads(path.read_text(encoding='utf-8'))
    win = tk.Toplevel(parent)
    win.title(APP_NAME + ' — ' + report_name('short_call_review.json'))
    win.geometry('1100x625')
    summary = report.get('summary') or {}
    ttk.Label(win, text='Экспорт: {} | Функций: {} | Вызовов: {} | Неоднозначных целей: {}'.format((report.get('export') or {}).get('mode'), summary.get('exported'), summary.get('call_sites'), summary.get('unresolved_call_sites')), font=('Segoe UI', 10, 'bold')).pack(fill='x', padx=10, pady=8)
    ttk.Label(win, text='Цели вызовов и no-return — подсказки Ghidra, не доказательство правильного RVA.', foreground='#854d0e').pack(fill='x', padx=10)
    frame = ttk.Frame(win)
    frame.pack(fill='both', expand=True, padx=10, pady=8)
    columns = ('owner', 'site', 'target', 'function', 'noreturn', 'status')
    tree = ttk.Treeview(frame, columns=columns, show='headings')
    for key, title, width in [('owner', 'RVA обёртки', 130), ('site', 'CALL RVA', 130), ('target', 'Цель', 140), ('function', 'RVA функции', 140), ('noreturn', 'No-return', 90), ('status', 'Статус Ghidra', 300)]:
        tree.heading(key, text=title)
        tree.column(key, width=width)
    detail = {}
    for record in report.get('records', []):
        for i, site in enumerate(record.get('calls', [])):
            key = '{}_{}'.format(record.get('rva'), i)
            tree.insert('', 'end', iid=key, values=(record.get('rva'), site.get('site_rva'), site.get('direct_target_rva') or '—', site.get('target_function_entry_rva') or '—', str(site.get('target_has_no_return')), site.get('target_resolution')))
            detail[key] = {'function': record, 'site': site}
    sc = ttk.Scrollbar(frame, orient='vertical', command=tree.yview)
    tree.configure(yscrollcommand=sc.set)
    sc.pack(side='right', fill='y')
    tree.pack(side='left', fill='both', expand=True)
    view = tk.Text(win, height=14, wrap='word')
    view.pack(fill='both', padx=10, pady=(0, 10))

    def selected(_event=None):
        if not tree.selection():
            return
        view.delete('1.0', 'end')
        view.insert('end', json.dumps(detail[tree.selection()[0]], indent=2, ensure_ascii=False))
    tree.bind('<<TreeviewSelect>>', selected)
    return win

def project_transfer_window(parent, folder):
    """Read-only browseable v0.12.3 evidence; no approval controls."""
    path = report_root(folder) / 'short_transfer_review.json'
    if not path.is_file():
        notifications.showwarning('Нет отчёта', display_text('Сначала нажми проверку JMP и операндов v0.12.3.'), parent=parent)
        return
    report = json.loads(path.read_text(encoding='utf-8'))
    w = tk.Toplevel(parent)
    w.title(APP_NAME + ' — ' + report_name('short_transfer_review.json'))
    w.geometry('1200x760')
    summary = report.get('summary') or {}
    ttk.Label(w, text='Экспортировано: {} | Несовпадений JMP/CALL_TERMINATOR: {} | Подтверждено RVA: 0'.format(summary.get('exported'), summary.get('flow_disagreements')), font=('Segoe UI', 10, 'bold')).pack(pady=8)
    ttk.Label(w, text='JMP с изменением регистров остаётся возможной точкой входа. TOML не изменяется.').pack(pady=2)
    entries = report.get('competing_function_audit') or []
    cols = ('name', 'source_rva', 'rival_rva', 'leader_rva', 'classification', 'endpoint_rva', 'src_endpoint_shape', 'src_leader_shape', 'verdict')
    frame = ttk.Frame(w)
    frame.pack(fill='both', expand=True, padx=8, pady=5)
    tree = ttk.Treeview(frame, columns=cols, show='headings')
    for c in cols:
        tree.heading(c, text=c)
        tree.column(c, width=175 if c == 'name' else 115)
    scr = ttk.Scrollbar(frame, orient='vertical', command=tree.yview)
    tree.configure(yscrollcommand=scr.set)
    scr.pack(side='right', fill='y')
    tree.pack(side='left', fill='both', expand=True)
    for i, row in enumerate(entries):
        tree.insert('', 'end', iid=str(i), values=tuple((row.get(c) or '—' for c in cols)))
    detail = tk.Text(w, height=15, wrap='word')
    detail.pack(fill='both', expand=True, padx=8, pady=5)

    def show(_event=None):
        if not tree.selection():
            return
        entry = entries[int(tree.selection()[0])]
        r = entry['rival_rva']
        doc = next((x for x in report.get('records', []) if x.get('rva') == r), None)
        detail.delete('1.0', 'end')
        detail.insert('end', json.dumps({'candidate': entry, 'machine_trace': doc}, ensure_ascii=False, indent=2))
    tree.bind('<<TreeviewSelect>>', show)
    if entries:
        tree.selection_set('0')
        show()

def project_argument_window(parent, folder):
    """v0.12.4 read-only audit of straight-line R8/R9 usage; no RVA approval."""
    path = report_root(folder) / 'entry_argument_review.json'
    if not path.is_file():
        notifications.showwarning('Нет отчёта', display_text('Сначала запусти v0.12.4 — проверку R8/R9 через Ghidra.'), parent=parent)
        return
    report = json.loads(path.read_text(encoding='utf-8'))
    w = tk.Toplevel(parent)
    w.title(APP_NAME + ' — ' + report_name('entry_argument_review.json'))
    w.geometry('1150x740')
    summary = report.get('summary') or {}
    ttk.Label(w, text='Проверено пар: {} | Полных сравнений: {} | Наблюдений возможной потери аргументов: {} | Автоматически исключено: 0'.format(summary.get('audited_comparisons', 0), summary.get('complete_comparisons', 0), summary.get('observed_collapse_risks', 0)), font=('Segoe UI', 10, 'bold')).pack(pady=8)
    ttk.Label(w, text='Чтение R8/R9 в начальном блоке НЕ доказывает различия поведения; отсутствие чтения не означает, что аргумент не используется.', wraplength=1060).pack(pady=2)
    entries = report.get('comparisons') or []
    cols = ('source_rva', 'rival_rva', 'endpoint_rva', 'leader_rva', 'forced_zero_registers', 'source_entry_reads', 'status')
    frame = ttk.Frame(w)
    frame.pack(fill='both', expand=True, padx=9, pady=6)
    tree = ttk.Treeview(frame, columns=cols, show='headings')
    for c in cols:
        tree.heading(c, text=c)
        tree.column(c, width=310 if c == 'status' else 155)
    sb = ttk.Scrollbar(frame, orient='vertical', command=tree.yview)
    tree.configure(yscrollcommand=sb.set)
    sb.pack(side='right', fill='y')
    tree.pack(side='left', fill='both', expand=True)
    for i, row in enumerate(entries):
        tree.insert('', 'end', iid=str(i), values=tuple((','.join(row.get(c) or []) if isinstance(row.get(c), list) else row.get(c, '—') for c in cols)))
    detail = tk.Text(w, height=18, wrap='word')
    detail.pack(fill='both', expand=True, padx=8, pady=(1, 8))

    def show(_event=None):
        if not tree.selection():
            return
        item = entries[int(tree.selection()[0])]
        maps = {role: {x.get('rva'): x for x in report.get('records', {}).get(role, [])} for role in ('known', 'target')}
        doc = {'comparison': item, 'source_prefix': maps['known'].get(item['source_rva']), 'tail_destination_prefix': maps['target'].get(item['endpoint_rva']), 'leader_prefix': maps['target'].get(item['leader_rva'])}
        detail.delete('1.0', 'end')
        detail.insert('end', json.dumps(doc, ensure_ascii=False, indent=2))
    tree.bind('<<TreeviewSelect>>', show)
    if entries:
        tree.selection_set('0')
        show()
    return w

def project_argument_flow_window(parent, folder):
    """v0.12.5: show source/leader/endpoint CALL setup and bounded P-code evidence."""
    path = report_root(folder) / 'argument_flow_review.json'
    if not path.is_file():
        notifications.showwarning(display_text('Нет отчёта v0.12.5'), 'Запусти проверку потока аргументов и прямых вызовов через Ghidra.', parent=parent)
        return
    report = json.loads(path.read_text(encoding='utf-8'))
    w = tk.Toplevel(parent)
    w.title(APP_NAME + ' — ' + report_name('argument_flow_review.json'))
    w.geometry('1180x740')
    s = report.get('summary') or {}
    ttk.Label(w, text='Сравнений: {} | Полных экспортов: {} | Наблюдений ненулевого аргумента: {} | Автоматически исключено: 0'.format(s.get('audited_comparisons', 0), s.get('fully_exported', 0), s.get('observed_explicit_nonzero_calls', 0)), font=('Segoe UI', 10, 'bold')).pack(fill='x', padx=8, pady=(8, 4))
    ttk.Label(w, text='Только прямые статические вызовы и ограниченный P-code до первого перехода. Косвенные вызовы, альтернативные пути и влияние аргументов вне начального участка неизвестны.', wraplength=1130).pack(fill='x', padx=8, pady=2)
    rows = report.get('comparisons') or []
    cols = ('source_rva', 'leader_rva', 'rival_rva', 'endpoint_rva', 'status')
    container = ttk.Frame(w)
    container.pack(fill='both', expand=True, padx=8, pady=8)
    table = ttk.Treeview(container, columns=cols, show='headings', height=8)
    for c in cols:
        table.heading(c, text=c)
        table.column(c, width=345 if c == 'status' else 160, stretch=c == 'status')
    scroll = ttk.Scrollbar(container, orient='vertical', command=table.yview)
    table.configure(yscrollcommand=scroll.set)
    scroll.pack(side='right', fill='y')
    table.pack(side='left', fill='both', expand=True)
    for i, r in enumerate(rows):
        table.insert('', 'end', iid=str(i), values=tuple((r.get(c, '—') for c in cols)))
    detail = tk.Text(w, height=22, wrap='word')
    detail.pack(fill='both', expand=True, padx=8, pady=(0, 8))
    by_role = {role: {d.get('rva'): d for d in report.get('records', {}).get(role, [])} for role in ('known', 'target')}

    def show(_=None):
        if not table.selection():
            return
        r = rows[int(table.selection()[0])]
        doc = {'comparison': r, 'old_function': by_role['known'].get(r['source_rva']), 'leader': by_role['target'].get(r['leader_rva']), 'tail_endpoint': by_role['target'].get(r['endpoint_rva']), 'export_modes': {'known': report.get('known_export'), 'target': report.get('target_export')}}
        detail.delete('1.0', 'end')
        detail.insert('end', json.dumps(doc, ensure_ascii=False, indent=2))
    table.bind('<<TreeviewSelect>>', show)
    if rows:
        table.selection_set('0')
        show()
    return w

def caller_first_project(parent, folder):
    path = report_root(folder) / 'caller_first_review.json'
    if not path.is_file():
        notifications.showwarning('Нет отчёта', display_text('Сначала запусти v0.13.0 Caller-First.'), parent=parent)
        return
    data = json.loads(path.read_text(encoding='utf-8'))
    win = tk.Toplevel(parent)
    win.title(APP_NAME + ' — ' + report_name('caller_first_review.json'))
    win.geometry('1120x650')
    summary = data['summary']
    ttk.Label(win, text='Сопоставление CALL: {} новых защищённых гипотез; {} контрольных пар (не внешний эталон)'.format(summary['new_guarded_caller_hypotheses'], summary['baseline_control_compared']), wraplength=1070).pack(fill='x', padx=12, pady=9)
    columns = ('source', 'names', 'previous', 'best', 'callers', 'status')
    frame = ttk.Frame(win)
    frame.pack(fill='both', expand=True, padx=9)
    tree = ttk.Treeview(frame, columns=columns, show='headings')
    for col, title, width in zip(columns, ('Старый RVA', 'Функции', 'Прежний RVA', 'CALL-лидер', 'Вызывающих', 'Решение'), (115, 260, 115, 115, 95, 280)):
        tree.heading(col, text=title)
        tree.column(col, width=width, stretch=col in ('names', 'status'))
    scroll = ttk.Scrollbar(frame, orient='vertical', command=tree.yview)
    tree.configure(yscrollcommand=scroll.set)
    scroll.pack(side='right', fill='y')
    tree.pack(fill='both', expand=True)
    rows = {}
    for i, item in enumerate(data['items']):
        v = item['callers']['matches']
        n = v[0]['caller_count'] if v else 0
        iid = str(i)
        rows[iid] = item
        tree.insert('', 'end', iid=iid, values=(item['source_rva'], ', '.join(item['names']), item['previous_best_rva'] or '', item['best_caller_rva'] or '', n, item['status']))
    details = tk.Text(win, height=11, wrap='word')
    details.pack(fill='both', expand=False, padx=9, pady=8)

    def select(_event=None):
        picked = tree.selection()
        if not picked:
            return
        item = rows[picked[0]]
        details.delete('1.0', 'end')
        details.insert('end', json.dumps({'source': item['source_rva'], 'status': item['status'], 'callers': item['callers'], 'table_leads': item['table_leads']}, indent=2, ensure_ascii=False))
    tree.bind('<<TreeviewSelect>>', select)

def strategy_fusion_project(parent, folder):
    path = report_root(folder) / 'strategy_fusion_review.json'
    if not path.is_file():
        notifications.showwarning('Нет отчёта', display_text('Сначала запусти v0.14.0 — объединить способы проверки RVA.'), parent=parent)
        return
    doc = json.loads(path.read_text(encoding='utf-8-sig'))
    win = tk.Toplevel(parent)
    win.title(APP_NAME + ' — ' + report_name('strategy_fusion_review.json'))
    win.geometry('1250x720')
    summary = doc.get('summary', {})
    ttk.Label(win, text='Нерешённых групп: {}; защищённых гипотез всего: {}; +2 CALL: {}; табличных (включая прежнюю): {}; CALL сохранено: {}; | табличные подтверждения ОДНОГО семейства взаимозависимы!'.format(summary.get('pending_groups'), summary.get('guarded_hypotheses'), summary.get('new_multichannel_call'), summary.get('new_table_cohorts'), summary.get('retained_caller')), wraplength=1190).pack(fill='x', padx=12, pady=10)
    frame = ttk.Frame(win)
    frame.pack(fill='both', expand=True, padx=8)
    cols = ('source', 'name', 'target', 'route', 'status', 'call', 'table', 'rivals')
    tree = ttk.Treeview(frame, columns=cols, show='headings')
    titles = ('Исходный RVA', 'Функция', 'Лучший RVA', 'Стратегия', 'Решение', 'CALL', 'Holdout', 'Соперников')
    sizes = (115, 260, 115, 185, 260, 65, 65, 95)
    for col, title, width in zip(cols, titles, sizes):
        tree.heading(col, text=title)
        tree.column(col, width=width, stretch=col in ('name', 'status'))
    scroll = ttk.Scrollbar(frame, orient='vertical', command=tree.yview)
    tree.configure(yscrollcommand=scroll.set)
    scroll.pack(side='right', fill='y')
    tree.pack(fill='both', expand=True)
    by_id = {}
    for n, entry in enumerate(doc.get('groups', [])):
        ev = entry.get('leader') or {}
        tab = ev.get('table') or {}
        uid = str(n)
        by_id[uid] = entry
        tree.insert('', 'end', iid=uid, values=(entry['source_rva'], ', '.join(entry.get('names', [])), entry.get('best_rva') or '', entry['routing'], entry['status'], ev.get('caller_count', 0), tab.get('holdout', 0), entry['candidates_count']))
    detail = tk.Text(win, height=13, wrap='word')
    detail.pack(fill='both', padx=8, pady=8)

    def selected(_event=None):
        choice = tree.selection()
        if not choice:
            return
        item = by_id[choice[0]]
        detail.delete('1.0', 'end')
        detail.insert('end', json.dumps({'source_rva': item['source_rva'], 'status': item['status'], 'reason': item['reason'], 'route': item['routing'], 'leader': item['leader'], 'other_qualified_call': item['other_qualified_call'], 'other_qualified_table': item['other_qualified_table'], 'table_family': item.get('table_family'), 'xref_tied_rivals': item.get('xref_tied_rivals'), 'warning': doc.get('warning')}, indent=2, ensure_ascii=False))
    tree.bind('<<TreeviewSelect>>', selected)
    ttk.Label(win, text='Это проверка статических гипотез, НЕ доказательство корректности RVA и НЕ изменение TOML.', wraplength=1190).pack(fill='x', padx=12, pady=(0, 8))

def deep_context_project(parent, output):
    folder = report_root(output)
    try:
        report = json.loads((folder / 'deep_context_review.json').read_text(encoding='utf-8'))
        meta = json.loads((folder / 'analysis_summary.json').read_text(encoding='utf-8'))
        pair = {'known_sha256': meta['known']['sha256'], 'target_sha256': meta['target']['sha256']}
        if report.get('schema') != 1 or report.get('pair_identity') != pair or meta.get('deep_context', {}).get('status') != 'ok':
            raise ValueError('Нет завершённой проверки для выбранной пары DLL')
    except (OSError, KeyError, ValueError, TypeError) as exc:
        notifications.showwarning(display_text('Нет отчёта v0.10.12'), 'Запусти выборочную проверку P-code из старого отчёта.\n' + str(exc), parent=parent)
        return
    win = tk.Toplevel(parent)
    win.title(APP_NAME + ' — ' + report_name('deep_context_review.json'))
    win.geometry('1280x800')
    win.minsize(760, 480)
    frame = ttk.Frame(win, padding=10)
    frame.pack(fill='both', expand=True)
    s = report['summary']
    ttk.Label(frame, text='Выборочных функций: {} | Целевых RVA: {} | Автоматически утверждено: {}'.format(s['groups'], s['unique_target_functions'], s['automatic_approvals'])).pack(anchor='w', pady=(0, 4))
    ttk.Label(frame, foreground='#a35d00', wraplength=1180, text='Проверка диагностическая: P-code также получен из машинного кода и не является независимым доказательством одинакового поведения. Часть конкурентов не анализируется. TOML не меняется.').pack(anchor='w', pady=(0, 8))
    pane = ttk.Panedwindow(frame, orient='vertical')
    pane.pack(fill='both', expand=True)
    upper = ttk.Frame(pane)
    lower = ttk.Frame(pane)
    pane.add(upper, weight=2)
    pane.add(lower, weight=3)
    columns = [('name', 'Функция', 265), ('source', 'Исходный RVA', 120), ('leader', 'Лидер', 120), ('status', 'Вывод', 335), ('tested', 'Кандидатов', 100), ('untested', 'Не проверено', 110)]
    tree = ttk.Treeview(upper, columns=[c[0] for c in columns], show='headings', selectmode='browse')
    for key, label, width in columns:
        tree.heading(key, text=label)
        tree.column(key, width=width, stretch=key in ('name', 'status'))
    tree.pack(side='left', fill='both', expand=True)
    vs = ttk.Scrollbar(upper, orient='vertical', command=tree.yview)
    vs.pack(side='right', fill='y')
    tree.configure(yscrollcommand=vs.set)
    entries = report.get('items', [])
    for i, g in enumerate(entries):
        tree.insert('', 'end', iid=str(i), values=('; '.join(g['names']), g['source_rva'], g['leader_rva'], g['status'], g['tested_candidates'], g['competitors_not_tested']))
    text = tk.Text(lower, wrap='word', font=('Consolas', 10), state='disabled')
    text.pack(side='left', fill='both', expand=True)
    sb = ttk.Scrollbar(lower, orient='vertical', command=text.yview)
    sb.pack(side='right', fill='y')
    text.configure(yscrollcommand=sb.set)

    def refresh(_event=None):
        if not tree.selection():
            return
        g = entries[int(tree.selection()[0])]
        lines = ['Функция: ' + ', '.join(g['names']), 'Исходный: ' + g['source_rva'], 'Структурный лидер: ' + g['leader_rva'], 'Вывод: ' + g['status'], 'Проверено конкурентов: ' + str(g['sampled_competitors']), 'Осталось непроверенных конкурентов: ' + str(g['competitors_not_tested']), 'Автоматическое утверждение RVA: НЕТ', '']
        for i, c in enumerate(g['candidate_reviews'], 1):
            lines.extend(['{}. {}{}'.format(i, c['target_rva'], ' [СТРУКТУРНЫЙ ЛИДЕР]' if c['is_structural_leader'] else ''), '   P-code: {} | исходный {} | целевой {}'.format(c['status'], c['status_source'], c['status_target']), '   Общих внешних API: {} {}'.format(c['api_match_count'], ', '.join(c['matched_apis'][:12])), '   Общих смещений полей: {} {}'.format(c['distinct_field_overlap'], ', '.join(c['matched_field_offsets'][:12])), '   Общих констант: {} | сходство операций: {}'.format(c['literal_overlap'], c['opcode_cosine']), '   Прямых ссылок к началу массива: исходная {} | целевая {}'.format(c.get('source_table_base_code_refs', 'неизвестно'), c.get('target_table_base_code_refs', 'неизвестно')), ''])
        lines.extend(['Файлы: deep_context_candidates.csv, deep_context_summary.csv', 'Выводы НЕ заменяют поведенческую проверку и не изменяют TOML.'])
        text.configure(state='normal')
        text.delete('1.0', 'end')
        text.insert('1.0', '\n'.join(lines))
        text.configure(state='disabled')
    tree.bind('<<TreeviewSelect>>', refresh)
    if entries:
        tree.selection_set('0')
        refresh()

def owner_recovery_project(parent, folder):
    folder = report_root(folder)
    try:
        report = json.loads((folder / 'owner_recovery_review.json').read_text(encoding='utf-8'))
        meta = json.loads((folder / 'analysis_summary.json').read_text(encoding='utf-8'))
        pair = {'known_sha256': meta['known']['sha256'], 'target_sha256': meta['target']['sha256']}
        if report.get('schema') != 1 or report.get('pair_identity') != pair or meta.get('owner_recovery', {}).get('status') != 'ok':
            raise ValueError('Report for another binary pair, incomplete, or unsupported version')
    except (OSError, ValueError, TypeError, KeyError) as exc:
        notifications.showwarning(display_text('Нет отчёта v0.10.14'), 'Запусти восстановление владельцев v0.10.14 в текущей папке результатов.\n' + str(exc), parent=parent)
        return
    win = tk.Toplevel(parent)
    win.title(APP_NAME + ' — ' + report_name('owner_recovery_review.json'))
    win.geometry('1250x790')
    win.minsize(760, 460)
    frame = ttk.Frame(win, padding=10)
    frame.pack(fill='both', expand=True)
    s = report['summary']
    ttk.Label(frame, text='Групп: {}  |  Пар таблиц: {}  |  Владельцев: {}  |  Сопоставлено: {}  |  Без VT: {}  |  Автоутверждений RVA: 0'.format(s['groups'], s['unique_pair_comparisons'], s['unique_source_owners'], s['recovered_owners'], s['recovered_without_vt'])).pack(anchor='w')
    ttk.Label(frame, text='Это сопоставление функций-владельцев, а НЕ доказательство идентичности таблицы. Сходство машинного кода и CFG коррелирует. TOML не изменяется.', foreground='#946000', wraplength=1180).pack(anchor='w', pady=6)
    pane = ttk.Panedwindow(frame, orient='vertical')
    pane.pack(fill='both', expand=True)
    top = ttk.Frame(pane)
    bottom = ttk.Frame(pane)
    pane.add(top, weight=2)
    pane.add(bottom, weight=3)
    keys = [('name', 'Функция', 245), ('lead', 'Лидер RVA', 125), ('status', 'Результат', 285), ('mapped', 'Владельцы', 110), ('sites', 'Точные сайты', 115), ('rivals', 'Конкуренты с владельцами', 200)]
    tree = ttk.Treeview(top, columns=[k for k, _, _ in keys], show='headings', selectmode='browse')
    for k, t, w in keys:
        tree.heading(k, text=t)
        tree.column(k, width=w, stretch=k in ('name', 'status'))
    tree.pack(side='left', fill='both', expand=True)
    sc = ttk.Scrollbar(top, orient='vertical', command=tree.yview)
    sc.pack(side='right', fill='y')
    tree.configure(yscrollcommand=sc.set)
    for i, item in enumerate(report['items']):
        tree.insert('', 'end', iid=str(i), values=(';'.join(item['names']), item['leader_rva'], item['status'], item['winner_pair']['mapped_owner_count'], item['winner_pair']['same_site_owner_count'], item['other_tables_with_matching_owners']))
    detail = tk.Text(bottom, wrap='word', font=('Consolas', 10), state='disabled')
    detail.pack(side='left', fill='both', expand=True)
    sd = ttk.Scrollbar(bottom, orient='vertical', command=detail.yview)
    sd.pack(side='right', fill='y')
    detail.configure(yscrollcommand=sd.set)

    def refresh(_ev=None):
        if not tree.selection():
            return
        item = report['items'][int(tree.selection()[0])]
        pair = item['winner_pair']
        lines = ['Функция: ' + ', '.join(item['names']), 'Исходный RVA: ' + item['source_rva'], 'Предыдущий структурный лидер: ' + item['leader_rva'], 'Пара таблиц: ' + item['source_table_rva'] + ' -> ' + item['target_table_rva'], 'Статус: ' + item['status'], 'Владельцев сопоставлено: {}'.format(pair['mapped_owner_count']), 'Совпадений слотов: {}'.format(pair['same_slot_owner_count']), 'Совпавших смещений инструкций, мнемоник и типа ссылки: {}'.format(pair['same_site_owner_count']), 'Конфликтных владельцев: {}'.format(pair['conflicting_owner_count']), 'Конкурентов с той же таблицей: {}'.format(item['same_table_competitors']), 'Конкурирующих таблиц с совпадениями владельцев: {}'.format(item['other_tables_with_matching_owners']), 'Неполных/недоступных конкурирующих таблиц: {}'.format(item['unresolved_other_tables']), '', 'Совпавшие сайты:']
        for a in pair['matching_owners']:
            lines.append(' {} -> {}  slot={}  at {} -> {}  tier={}  exact={}'.format(a['source_owner_rva'], a['target_owner_rva'], a['slot_index'], a['source_site_rva'], a['target_site_rva'], a.get('mapping_tier'), a['same_site_offset_and_mnemonic']))
        lines.extend(['', 'Несопоставленные исходные обращения (не более 25):'])
        for a in pair['unmatched_source_sites'][:25]:
            lines.append(' {} / {}  slot={}  reason={}'.format(a['source_owner_rva'], a['site_rva'], a['slot_index'], a['reason']))
        lines.extend(['', 'Подробности: owner_recovery_candidates.csv, owner_recovery_table_pairs.csv, owner_recovery_sites.csv.'])
        detail.configure(state='normal')
        detail.delete('1.0', 'end')
        detail.insert('1.0', '\n'.join(lines))
        detail.configure(state='disabled')
    tree.bind('<<TreeviewSelect>>', refresh)
    if report['items']:
        tree.selection_set('0')
        refresh()

def owner_flow_project(parent, folder, recheck=False):
    folder = report_root(folder)
    try:
        filename = 'owner_flow_recheck_review.json' if recheck else 'owner_flow_review.json'
        report = json.loads((folder / filename).read_text(encoding='utf-8'))
        summary = json.loads((folder / 'analysis_summary.json').read_text(encoding='utf-8'))
        identity = {'known_sha256': summary['known']['sha256'], 'target_sha256': summary['target']['sha256']}
        if report.get('schema') != 1 or report.get('pair_identity') != identity or summary.get('owner_flow_recheck' if recheck else 'owner_flow', {}).get('status') != 'ok':
            raise ValueError('Old, mismatched or incomplete report')
    except (OSError, ValueError, TypeError, KeyError) as exc:
        notifications.showwarning(display_text('Отчёт v0.10.15 не найден'), 'Запусти адресный анализ владельцев v0.10.15. ' + str(exc), parent=parent)
        return
    win = tk.Toplevel(parent)
    win.title(APP_NAME + ' — ' + report_name('owner_flow_review.json'))
    win.geometry('1260x820')
    win.minsize(780, 450)
    frame = ttk.Frame(win, padding=10)
    frame.pack(fill='both', expand=True)
    s = report['summary']
    ttk.Label(frame, text='Групп: {} | Исходных владельцев: {} | Целевых: {} | Лидеров по коду: {} | Пар таблиц: {} | Автоутверждений: 0'.format(s['groups'], s['source_owners'], s['target_owners'], s['owner_leads'], s['table_pairs'])).pack(anchor='w')
    if recheck:
        ttk.Label(frame, text='Новых сравнимых пар: {} | Владелец: {}'.format(s.get('comparable_owner_pairs', 0), s.get('owner_decisions', {})), wraplength=1190).pack(anchor='w', pady=(2, 3))
    ttk.Label(frame, text='Адресная диагностика: выбор среди исследованных владельцев таблиц НЕ равен проверке всей DLL. Функциональная эквивалентность не доказана; TOML не меняется.', wraplength=1190, foreground='#946000').pack(anchor='w', pady=7)
    pane = ttk.Panedwindow(frame, orient='vertical')
    pane.pack(fill='both', expand=True)
    top = ttk.Frame(pane)
    bottom = ttk.Frame(pane)
    pane.add(top, weight=2)
    pane.add(bottom, weight=3)
    cols = [('name', 'Функция', 250), ('rva', 'Структурный лидер', 145), ('status', 'Результат владельца', 335), ('same', 'Совпадений слотов', 110), ('rival', 'Таблиц-конкурентов', 150)]
    tree = ttk.Treeview(top, columns=[x[0] for x in cols], show='headings', selectmode='browse')
    for key, label, width in cols:
        tree.heading(key, text=label)
        tree.column(key, width=width, stretch=key in ('name', 'status'))
    tree.pack(side='left', fill='both', expand=True)
    scroll = ttk.Scrollbar(top, orient='vertical', command=tree.yview)
    scroll.pack(side='right', fill='y')
    tree.configure(yscrollcommand=scroll.set)
    for i, g in enumerate(report['items']):
        tree.insert('', 'end', iid=str(i), values=(';'.join(g['names']), g['leader_rva'], g['status'], g['winner_pair']['same_slot_owner_count'], g['other_tables_with_same_slot_owners']))
    detail = tk.Text(bottom, font=('Consolas', 10), wrap='none', state='disabled')
    detail.pack(side='left', fill='both', expand=True)
    sc = ttk.Scrollbar(bottom, orient='vertical', command=detail.yview)
    sc.pack(side='right', fill='y')
    detail.configure(yscrollcommand=sc.set)
    audits = report['owner_comparisons']

    def refresh(_event=None):
        if not tree.selection():
            return
        g = report['items'][int(tree.selection()[0])]
        p = g['winner_pair']
        lines = [', '.join(g['names']), 'Исходная функция: {}'.format(g['source_rva']), 'Предварительный лидер: {} (НЕ утверждён)'.format(g['leader_rva']), 'Пара таблиц: {} -> {}'.format(g['source_table_rva'], g['target_table_rva']), 'Решение: ' + g['status'], 'Совпадение владельцев по слотам: {}'.format(p['same_slot_owner_count']), 'Конфликтующих владельцев: {}'.format(p['conflicting_owner_count']), 'Согласованных таблиц-конкурентов: {}'.format(g['other_tables_with_same_slot_owners']), '', 'СОПОСТАВЛЕНИЕ ФУНКЦИЙ-ВЛАДЕЛЬЦЕВ ПО КОДУ БЕЗ САЙТОВ:']
        for audit in audits:
            lines.extend(['', 'Исходный владелец: {}'.format(audit['source_owner_rva']), 'Решение: ' + audit['decision'], 'Лидер: {}'.format(audit['target_owner_leader'] or 'нет'), 'Сравнимых: {} / {}; не удалось проверить: {}'.format(audit['comparable_candidates'], audit['total_candidates'], audit['untested_candidates']), 'Лучший балл: {}  Второй: {}  Отрыв: {}'.format(audit['top_score'], audit['runner_up_score'], audit['margin']), 'Оценённых: {} | одинаковых лучших: {} | разных оценок: {}'.format(audit.get('diagnostically_scored_candidates', '—'), audit.get('top_tied_candidates', '—'), audit.get('distinct_full_code_scores', '—'))])
            for c in audit['candidates'][:18]:
                lines.append('  {}  independent={}  P-code5={}  ins5={}  site={}  {}'.format(c['target_owner_rva'], c['independent_score'], c['pcode_5gram_dice'], c['instruction_5gram_dice'], c['best_site_score'], c['reason']))
        lines.extend(['', 'Отчёты: owner_flow_recheck_owner_candidates.csv (новые) / owner_flow_owner_candidates.csv (старые), owner_flow_review.json. Все результаты диагностические.'])
        detail.configure(state='normal')
        detail.delete('1.0', 'end')
        detail.insert('1.0', '\n'.join(lines))
        detail.configure(state='disabled')
    tree.bind('<<TreeviewSelect>>', refresh)
    if report['items']:
        tree.selection_set('0')
        refresh()

def table_project(root, path):
    try:
        obj = json.loads(Path(path).read_text(encoding='utf-8'))
        if obj.get('schema') != 2 or not isinstance(obj.get('items'), list):
            raise ValueError('Нужен table_review.json от v0.9.9')
    except (OSError, ValueError) as e:
        notifications.showerror('Table Alignment', str(e), parent=root)
        return None
    derived_path = Path(path).parent / 'table_structures.json'
    structures = None
    if derived_path.is_file():
        try:
            candidate_structure = json.loads(derived_path.read_text(encoding='utf-8'))
            if candidate_structure.get('schema') == 'dll_analyzer_table_structures_v1':
                structures = candidate_structure
        except (OSError, ValueError):
            pass
    per_section = {x['section']: x for x in structures['items']} if structures else {}
    win = tk.Toplevel(root)
    win.title(APP_NAME + ' — ' + report_name('table_review.json'))
    win.geometry('1250x800')
    main = ttk.Frame(win, padding=10)
    main.pack(fill='both', expand=True)
    ttk.Label(main, text='Автоматический отбор спорных RVA и группировка таблиц указателей', font=('Segoe UI', 12, 'bold')).pack(anchor='w')
    ttk.Label(main, text='Признаки не доказывают эквивалентность функции; равные оценки остаются ничьей. Уникальные опорные функции считаются отдельно от повторных слотов. Некоторые CFG/XREF проверялись только для первых восьми кандидатов.', wraplength=1200).pack(anchor='w', pady=(4, 8))
    if obj.get('export_health'):
        health = obj['export_health']
        ttk.Label(main, text='Проблемных экспортов: {}. Изменений опор относительно прошлого отчёта: {}. Подробности: table_export_issues.csv и table_evidence_regressions.csv.'.format(health.get('issue_count', 0), health.get('regression_count', 0)), wraplength=1200).pack(anchor='w', pady=(0, 5))
    if structures:
        ttk.Label(main, text='Группы предполагаемых таблиц: {}. Повторяющихся контекстов: {}. Проверок взаимного расположения методов: {}. RTTI не исследовался.'.format(structures['table_families'], structures['repeated_contexts'], structures['relative_layout_checks']), wraplength=1200).pack(anchor='w', pady=(0, 7))
    search = tk.StringVar()
    ttk.Entry(main, textvariable=search).pack(fill='x', pady=(0, 6))
    pane = ttk.Panedwindow(main, orient='vertical')
    pane.pack(fill='both', expand=True)
    top = ttk.Frame(pane)
    bottom = ttk.Frame(pane)
    pane.add(top, weight=2)
    pane.add(bottom, weight=4)
    head = [('name', 'Функция', 245), ('source', 'Исходный RVA', 130), ('before', 'Первый раньше', 125), ('leader', 'Лидер по таблицам', 140), ('tested', 'Проверено', 95), ('comparable', 'Сопоставимо', 110), ('tie', 'Равных лидеров', 105), ('decision', 'Результат', 245)]
    functions = ttk.Treeview(top, columns=[x[0] for x in head], show='headings', height=8)
    for key, label, width in head:
        functions.heading(key, text=label)
        functions.column(key, width=width, anchor='w')
    functions.pack(side='left', fill='both', expand=True)
    vs = ttk.Scrollbar(top, orient='vertical', command=functions.yview)
    vs.pack(side='right', fill='y')
    functions.configure(yscrollcommand=vs.set)
    cols = [('rank', 'Ранг', 58), ('rva', 'RVA кандидата', 130), ('matches', 'Уник. +/всего', 135), ('repeat', 'Повторные слоты', 115), ('selected', 'Спорные опоры', 112), ('fraction', 'Доля', 70), ('str', 'Строк', 68), ('run', 'Длина таблиц', 100), ('vt', 'VT', 80), ('bsim', 'BSim', 80), ('cfg', 'CFG', 80), ('xref', 'XREF', 80), ('state', 'Состояние', 210)]
    candidates = ttk.Treeview(bottom, columns=[x[0] for x in cols], show='headings', height=15)
    for key, label, width in cols:
        candidates.heading(key, text=label)
        candidates.column(key, width=width, anchor='w')
    candidates.pack(side='left', fill='both', expand=True)
    cs = ttk.Scrollbar(bottom, orient='vertical', command=candidates.yview)
    cs.pack(side='right', fill='y')
    candidates.configure(yscrollcommand=cs.set)
    note = tk.StringVar(value='Выбери функцию в верхней таблице.')
    ttk.Label(main, textvariable=note, wraplength=1180).pack(fill='x', pady=(5, 0))
    visible = {}

    def select(_=None):
        prepare_refresh(candidates)
        candidates.delete(*candidates.get_children())
        chosen = functions.selection()
        if not chosen or chosen[0] not in visible:
            return
        e = visible[chosen[0]]
        for i, c in enumerate(e['candidates']):
            d = c['table_alignment']
            o = c['other_evidence']
            pair = d.get('best_pair') or {}
            candidates.insert('', 'end', iid='c' + str(i), values=(o.get('matching_rank') or '—', c['target_rva'], '{}/{}'.format(d['table_hits'], d['table_tested']) if d['table_tested'] else '—', d.get('duplicate_anchor_positions') or 0, d.get('selected_anchor_sources') or 0, d.get('table_fraction') if d.get('table_fraction') is not None else '—', '{} / {}'.format(c['strings_matching'], c['strings_source']), '{} / {}'.format(pair.get('source_run_length', '—'), pair.get('target_run_length', '—')), ', '.join(o.get('vt_methods') or []) or '—', str(round(o['bsim_similarity'], 3)) if o.get('bsim_similarity') is not None else '—', 'есть' if o.get('cfg') is not None else '—', 'есть' if o.get('xref') is not None else '—', d['status']))
        extra = per_section.get(str(e['section']), {})
        note.set('Проверены все {} кандидатов; сопоставимых {}, равных лидеров {}. {}. Кэш CFG/XREF не пересчитывался для остальных.'.format(e['evaluated_candidates'], e['comparable_candidates'], e['tied_best_count'], e['decision']) + ' Причины отбора: ' + ', '.join(e.get('selection_reasons') or []) + '. Различных групп таблиц: {}; повторяющихся опорных контекстов: {}.'.format(extra.get('distinct_target_table_families', '—'), extra.get('repeated_support_group_count', '—')))

    def refresh(_=None):
        prepare_refresh(functions)
        functions.delete(*functions.get_children())
        visible.clear()
        term = search.get().strip().lower()
        for i, e in enumerate(obj['items']):
            if term not in '{} {}'.format(e.get('name'), e.get('source_rva')).lower():
                continue
            key = str(i)
            visible[key] = e
            functions.insert('', 'end', iid=key, values=(e.get('name'), e['source_rva'], e.get('baseline_top') or '—', e.get('unique_table_leader') or '—', e['evaluated_candidates'], e['comparable_candidates'], e['tied_best_count'], e['decision']))
        select()
    search.trace_add('write', refresh)
    functions.bind('<<TreeviewSelect>>', select)
    refresh()
    return win

def adaptive_project(parent, directory):
    directory = report_root(directory)
    location_file = directory / 'auto_location_review.json'
    adaptive_file = directory / 'adaptive_review.json'
    recovery_file = directory / 'structural_recovery_review.json'
    if not location_file.is_file() and (not adaptive_file.is_file()):
        notifications.showwarning(display_text('Нет результатов v0.10.4'), 'Включи автоматическое определение границ и адаптивный поиск, затем запусти анализ.', parent=parent)
        return
    summary_file = directory / 'analysis_summary.json'
    summary = json.loads(summary_file.read_text(encoding='utf-8')) if summary_file.is_file() else {}
    loc_ok = (summary.get('auto_location') or {}).get('status') == 'ok'
    ada_ok = (summary.get('adaptive_candidates') or {}).get('status') == 'ok'
    recovery_ok = (summary.get('structural_recovery') or {}).get('status') == 'ok'
    loc = json.loads(location_file.read_text(encoding='utf-8')) if loc_ok and location_file.is_file() else {'items': []}
    ada = json.loads(adaptive_file.read_text(encoding='utf-8')) if ada_ok and adaptive_file.is_file() else {'items': []}
    rec = json.loads(recovery_file.read_text(encoding='utf-8')) if recovery_ok and recovery_file.is_file() else {'items': []}
    window = tk.Toplevel(parent)
    window.title(APP_NAME + ' — ' + report_name('auto_location_review.json'))
    window.geometry('1220x750')
    window.minsize(860, 540)
    tabs = ttk.Notebook(window)
    tabs.pack(fill='both', expand=True, padx=10, pady=10)

    def tab(title, rows, cols, detail, confirm=None):
        frame = ttk.Frame(tabs, padding=8)
        tabs.add(frame, text=title)
        top = ttk.Label(frame, text='Двойной щелчок не меняет результатов. Выбор строки показывает подробности. Все RVA предварительные.')
        top.pack(anchor='w', pady=(0, 6))
        holder = ttk.Frame(frame)
        holder.pack(fill='both', expand=True)
        tree = ttk.Treeview(holder, columns=[x[0] for x in cols], show='headings', selectmode='browse')
        for key, heading, width in cols:
            tree.heading(key, text=heading)
            tree.column(key, width=width, stretch=key in ('name', 'status', 'source'), anchor='w')
        sb = ttk.Scrollbar(holder, orient='vertical', command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.pack(side='left', fill='both', expand=True)
        sb.pack(side='right', fill='y')
        content = tk.Text(frame, height=10, wrap='word', state='disabled')
        content.pack(fill='x', pady=(8, 0))
        for i, row in enumerate(rows):
            tree.insert('', 'end', iid=str(i), values=[str(row.get(k) or '') for k, _, _ in cols])

        def select(_event=None):
            selected = tree.selection()
            if not selected:
                return
            txt = detail(rows[int(selected[0])])
            content.configure(state='normal')
            content.delete('1.0', 'end')
            content.insert('1.0', txt)
            content.configure(state='disabled')
        tree.bind('<<TreeviewSelect>>', select)
        if confirm:

            def confirm_selected():
                selected = tree.selection()
                if not selected:
                    notifications.showinfo('Выбери запись', 'Сначала выбери строку в таблице.', parent=window)
                    return
                confirm(rows[int(selected[0])])
            ttk.Button(frame, text='Подтвердить выбранный исходный RVA как INSIDE_FUNCTION', command=confirm_selected).pack(anchor='e', pady=(4, 0))
        return frame

    def confirm_interior(row):
        raise RuntimeError('Use native Qt confirmation')
    tab('Автоматические границы', loc.get('items', []), [('section', 'Секция', 125), ('name', 'Функция', 250), ('source_rva', 'Исходный RVA', 140), ('ghidra_location', 'Ghidra', 210), ('interpretation', 'Интерпретация', 150), ('origin', 'Основание', 285)], lambda x: 'Источник: ' + str(x.get('origin')) + '\nСоседняя инструкция: ' + str(x.get('predecessor_rva')) + '\nФункция-предшественник: ' + str(x.get('predecessor_owner_rva')) + '\nНепосредственный fallthrough: ' + str(x.get('cross_function_fallthrough')) + '\nПодозрение, НЕ доказательство: ' + str(x.get('suspicious_boundary')) + '\nДоказательства: ' + '; '.join(x.get('evidence') or []) + '\nПримечание: спорная граница не подтверждается одним лишь именем функции.', confirm=confirm_interior)
    tab('Новая DLL: сложные RVA', ada.get('items', []), [('section', 'Секция', 120), ('name', 'Функция', 250), ('reference_rva', 'Исходный RVA', 120), ('prediction_status', 'Локальная карта', 160), ('decision', 'Результат', 250), ('preferred_rva', 'Предложение', 140), ('candidate_count', 'Кандидатов', 95)], lambda x: str(x.get('reason', '')) + '\n\nКандидаты (сначала самые поддержанные):\n' + '\n'.join(('{} — score {}, VT {}, BSim {}, CFG {}, context {}, локальный вариант {}'.format(y['rva'], y['score'], y['vt_exact'], y['bsim_strong'], y['cfg_agrees'], y['context_support'], y['fits_offset_hypothesis']) for y in (x.get('candidates') or [])[:15])) + '\n\nОценки только для сопоставления гипотез; это не вероятность правильного RVA.')
    if rec.get('items'):
        tab('Связанные функции / резервный поиск', rec['items'], [('section', 'Секция', 120), ('name', 'Функция', 250), ('source_rva', 'Исходный RVA', 125), ('decision', 'Статус', 260), ('initial_candidates', 'Было кандидатов', 115), ('candidate_count', 'После поиска', 115), ('best_rva', 'Лидер для проверки', 145)], lambda x: 'Кандидаты НЕЛЬЗЯ экспортировать по одному этому отчёту.\n' + 'Проверка направленных связей вызовов, редких строк и хешей.\n' + '\n'.join(('{}: score={} graph={}/{} rareStrings={} sem={} normalized={} shape={}'.format(y['target_rva'], y['score'], y['matched_graph_anchors'], y['tested_graph_anchors'], y['rare_shared_strings'], y['semantic_match'], y['normalized_match'], y['shape_similarity']) for y in (x.get('candidates') or [])[:20])))
    return window

def local_alignment_project(root, path):
    try:
        obj = json.loads(Path(path).read_text(encoding='utf-8'))
        if obj.get('schema') != 'dll_analyzer_local_rva_v1' or not isinstance(obj.get('items'), list):
            raise ValueError('Нужен local_alignment_review.json')
    except (OSError, ValueError) as exc:
        notifications.showerror('Local RVA', str(exc), parent=root)
        return None
    win = tk.Toplevel(root)
    win.title(APP_NAME + ' — ' + report_name('local_alignment_review.json'))
    win.geometry('1240x860')
    outer = ttk.Frame(win, padding=10)
    outer.pack(fill='both', expand=True)
    ttk.Label(outer, text='Локальное смещение: сравнение всех кандидатов', font=('Segoe UI', 12, 'bold')).pack(anchor='w')
    holdout = obj.get('vt_holdout') or {}
    ttk.Label(outer, text='Внимание: прогноз адреса НЕ доказывает эквивалентность функции. VT-пары — предварительные опоры; тест с исключением части VT не является независимой проверкой. Опор: {}; тест VT: {} точных прогнозов из {} сильных ({} отложенных пар).'.format(obj.get('anchor_count'), holdout.get('exact_strong_predictions'), holdout.get('strong_predictions'), holdout.get('test_pairs')), wraplength=1190).pack(anchor='w', pady=(5, 10))
    map_path = Path(path).parent / 'local_alignment_map.json'
    try:
        map_data = json.loads(map_path.read_text(encoding='utf-8'))
        segments = map_data.get('segments', [])
        if not isinstance(segments, list):
            segments = []
        if map_data.get('schema') != 'dll_analyzer_local_rva_v1':
            segments = []
    except (OSError, ValueError):
        segments = []
    from app.ui.qt_report_capture import CaptureMap as LocalMap, parse_segments, number
    parsed = parse_segments(segments)
    chart = None
    pane = ttk.Panedwindow(outer, orient='vertical')
    pane.pack(fill='both', expand=True)
    if parsed:
        chart_frame = ttk.Frame(pane)
        pane.add(chart_frame, weight=3)
        chart = LocalMap(chart_frame, parsed)
        chart.pack(fill='both', expand=True)
        win._local_map = chart
        if len(parsed) != len(segments):
            ttk.Label(chart_frame, text=f'Некорректных сегментов: {len(segments) - len(parsed)}').pack(anchor='w')
    else:
        ttk.Label(outer, text='Карта сегментов отсутствует или пуста. Таблицы доступны.').pack(anchor='w', before=pane)
    top = ttk.Frame(pane)
    bottom = ttk.Frame(pane)
    pane.add(top, weight=2)
    pane.add(bottom, weight=3)
    q = tk.StringVar()
    ttk.Entry(top, textvariable=q).pack(fill='x', pady=(0, 6))
    cols = [('name', 'Функция', 250), ('from', 'Исходный RVA', 120), ('expected', 'Прогноз', 125), ('delta', 'Сдвиг', 85), ('n', 'Опоры', 85), ('near', 'Слева/справа', 105), ('baseline', 'Первый ранее', 125), ('local', 'Локальный лидер', 125), ('decision', 'Диагностика', 290)]
    tree = ttk.Treeview(top, columns=[c[0] for c in cols], show='headings', height=9)
    for key, label, width in cols:
        tree.heading(key, text=label)
        tree.column(key, width=width, anchor='w')
    tree.pack(side='left', fill='both', expand=True)
    scroll = ttk.Scrollbar(top, orient='vertical', command=tree.yview)
    scroll.pack(side='right', fill='y')
    tree.configure(yscrollcommand=scroll.set)
    ccols = [('rank', 'Старый ранг', 95), ('target', 'RVA кандидата', 145), ('delta', 'Фактический сдвиг', 145), ('dist', 'Отклонение (байт)', 155), ('fit', 'Локальное совпадение', 185), ('src', 'Методы', 185), ('code', 'Признак кода', 220)]
    ct = ttk.Treeview(bottom, columns=[c[0] for c in ccols], show='headings', height=14)
    for key, label, width in ccols:
        ct.heading(key, text=label)
        ct.column(key, width=width, anchor='w')
    ct.pack(side='left', fill='both', expand=True)
    cscroll = ttk.Scrollbar(bottom, orient='vertical', command=ct.yview)
    cscroll.pack(side='right', fill='y')
    ct.configure(yscrollcommand=cscroll.set)
    info = tk.StringVar(value='Выбери функцию для просмотра кандидатов.')
    ttk.Label(outer, textvariable=info, wraplength=1150).pack(fill='x', pady=(6, 0))
    lookup = {}
    from_chart = False

    def on_select(_=None):
        prepare_refresh(ct)
        ct.delete(*ct.get_children())
        selected = tree.selection()
        if not selected or selected[0] not in lookup:
            info.set('Выбери функцию для просмотра кандидатов.')
            return
        item = lookup[selected[0]]
        order = {r: i for i, r in enumerate(item.get('local_order') or [])}
        for i, c in enumerate(sorted(item['candidates'], key=lambda c: order.get(c['target_rva'], 10 ** 9))):
            ct.insert('', 'end', iid='r' + str(i), values=(c.get('matching_rank'), c['target_rva'], c['delta'], c['distance_hex'] if c['distance_hex'] is not None else '—', c['position_fit'], ', '.join(c.get('sources') or []), c.get('code_evidence') or '—'))
        p = item['local_prediction']
        if chart is not None and (not from_chart):
            try:
                chart.select_function(number(item['reference_rva']), number(p['mode_delta']))
            except (ValueError, TypeError, KeyError):
                chart.marker = None
                chart.selected = None
                chart.details.set('Для выбранной функции нет прогноза смещения.')
                chart.paint()
        info.set('Радиус: {}; ближайшие опоры: слева {}, справа {}; доля согласованных: {}/{}. Одинаковое локальное размещение не исключает перенос функций. Статус: {}.'.format(p.get('radius_hex'), p.get('nearest_left') or '—', p.get('nearest_right') or '—', p['support'], p['total'], item['decision']))

    def populate(*_):
        prepare_refresh(tree)
        tree.delete(*tree.get_children())
        lookup.clear()
        s = q.get().strip().lower()
        for idx, item in enumerate(obj['items']):
            if s not in (str(item.get('name')) + ' ' + str(item.get('reference_rva'))).lower():
                continue
            key = str(idx)
            lookup[key] = item
            p = item['local_prediction']
            tree.insert('', 'end', iid=key, values=(item.get('name'), item.get('reference_rva'), p.get('expected_rva') or '—', p.get('mode_delta') or '—', '{}/{}'.format(p['support'], p['total']), '{}/{}'.format(p['left_anchors'], p['right_anchors']), item.get('baseline_top') or '—', item.get('local_top_review') or '—', item['decision']))
        on_select()

    def pick_segment(seg):
        nonlocal from_chart
        choices = []
        for key in tree.get_children():
            item = lookup[key]
            try:
                rva = number(item['reference_rva'])
                delta = number(item['local_prediction']['mode_delta'])
            except (ValueError, TypeError, KeyError):
                continue
            if seg.start <= rva <= seg.end and delta == seg.delta:
                choices.append((abs(rva - (seg.start + seg.end) / 2), key))
        if choices:
            key = min(choices)[1]
            from_chart = True
            tree.selection_set(key)
            tree.focus(key)
            tree.see(key)
            on_select()

            def unlock():
                nonlocal from_chart
                from_chart = False
            tree.after_idle(unlock)
        else:
            tree.selection_remove(*tree.selection())
            on_select()
            chart.details.set(chart.describe(seg) + ' | Нет подходящей видимой функции в таблице')
    if chart is not None:
        chart.on_pick = pick_segment
    q.trace_add('write', populate)
    tree.bind('<<TreeviewSelect>>', on_select)
    populate()
    return win

def experimental_v15_project(parent, results):
    path = report_root(results) / 'experimental_v150' / 'experimental_v150_review.json'
    if not path.is_file():
        notifications.showwarning('Нет отчёта', 'Запусти экспериментальный анализ всех пяти методов.', parent=parent)
        return
    report = json.loads(path.read_text(encoding='utf-8'))
    win = tk.Toplevel(parent)
    win.title(APP_NAME + ' — ' + report_name('experimental_v150/experimental_v150_review.json'))
    win.geometry('1240x790')
    summary = report['summary']
    ttk.Label(win, text='Проверено групп: {}; конкурентов: {}; Ghidra: {} исходных / {} новых; согласий: {}; противоречий: {}. TOML не изменяется.'.format(summary['pending_groups'], summary['candidate_pairs'], summary['source_feature_exports'], summary['target_feature_exports'], summary['agreeing_groups'], summary['conflicting_groups']), wraplength=1160).pack(fill='x', padx=10, pady=(9, 6))
    fields = ('source', 'name', 'method', 'leader', 'runner', 'coverage', 'status')
    grid = ttk.Frame(win)
    grid.pack(fill='both', expand=True, padx=9)
    tree = ttk.Treeview(grid, columns=fields, show='headings', height=19)
    widths = (105, 240, 170, 120, 120, 105, 250)
    for field, title, width in zip(fields, ('Исходный RVA', 'Функция', 'Метод', 'Лидер', 'Конкурент', 'Покрытие', 'Статус'), widths):
        tree.heading(field, text=title)
        tree.column(field, width=width, stretch=field in ('name', 'status'))
    scrollbar = ttk.Scrollbar(grid, orient='vertical', command=tree.yview)
    tree.configure(yscrollcommand=scrollbar.set)
    scrollbar.pack(side='right', fill='y')
    tree.pack(side='left', fill='both', expand=True)
    selected = {}
    for i, item in enumerate(report['comparison']):
        for j, method in enumerate(item['method_results']):
            key = f'{i}:{j}'
            selected[key] = (item, method)
            tree.insert('', 'end', iid=key, values=(item['source_rva'], ', '.join(item['names']), method['method'], method['leader_rva'] or '', method['runner_up_rva'] or '', f"{method['coverage_candidates']}/{method['total_candidates']}", method['status']))
    detail = tk.Text(win, height=17, wrap='word')
    detail.pack(fill='both', expand=False, padx=9, pady=8)

    def show(_=None):
        if not tree.selection():
            return
        item, method = selected[tree.selection()[0]]
        detail.delete('1.0', 'end')
        detail.insert('end', json.dumps({'source': item['source_rva'], 'previous_best': item['previous_best_rva'], 'method': method, 'methods_agree': item['methods_agree'], 'conflict': item['conflict'], 'limits': report['limitations']}, indent=2, ensure_ascii=False))
    tree.bind('<<TreeviewSelect>>', show)
    return win

def experimental_v151_project(parent, folder):
    path = report_root(folder) / 'experimental_v151' / 'experimental_v151_review.json'
    if not path.is_file():
        notifications.showwarning(display_text('Нет отчёта v0.15.1'), display_text('Сначала запусти дополнительные проверки v0.15.1.'), parent=parent)
        return
    report = json.loads(path.read_text(encoding='utf-8'))
    win = tk.Toplevel(parent)
    win.title(APP_NAME + ' — ' + report_name('experimental_v151/experimental_v151_review.json'))
    win.geometry('1260x790')
    summary = report['summary']
    ttk.Label(win, text='Функций: {}; кандидатов: {}; новые данные Ghidra: {} / {}; согласий: {}; конфликтов: {}. ТОЛЬКО статические гипотезы; TOML не меняется.'.format(summary['pending_groups'], summary['candidate_pairs'], summary['source_provenance_exports'], summary['target_provenance_exports'], summary['agreeing_groups'], summary['conflicting_groups']), wraplength=1210).pack(fill='x', padx=10, pady=10)
    columns = ('source', 'name', 'method', 'leader', 'runner', 'coverage', 'status')
    frame = ttk.Frame(win)
    frame.pack(fill='both', expand=True, padx=8)
    tree = ttk.Treeview(frame, columns=columns, show='headings')
    for col, title, width in zip(columns, ['Исх. RVA', 'Функция', 'Метод', 'Лидер', 'Соперник', 'Покрытие', 'Статус'], [110, 230, 215, 110, 110, 115, 275]):
        tree.heading(col, text=title)
        tree.column(col, width=width, stretch=col in ('name', 'status'))
    scrollbar = ttk.Scrollbar(frame, orient='vertical', command=tree.yview)
    tree.configure(yscrollcommand=scrollbar.set)
    scrollbar.pack(side='right', fill='y')
    tree.pack(fill='both', expand=True)
    selection = {}
    for i, g in enumerate(report['comparison']):
        for j, method in enumerate(g['method_results']):
            key = f'{i}:{j}'
            selection[key] = (g, method)
            tree.insert('', 'end', iid=key, values=(g['source_rva'], ', '.join(g['names']), method['method'], method['leader_rva'] or '', method['runner_up_rva'] or '', f"{method['covered_candidates']}/{method['candidate_count']}", method['status']))
    detail = tk.Text(win, height=15, wrap='word')
    detail.pack(fill='both', padx=8, pady=8)

    def on_select(_=None):
        if not tree.selection():
            return
        g, m = selection[tree.selection()[0]]
        detail.delete('1.0', 'end')
        detail.insert('end', json.dumps({'source': g['source_rva'], 'previous_best': g['previous_best_rva'], 'status': g['previous_status'], 'method': m, 'limit': report['limitations']}, ensure_ascii=False, indent=2))
    tree.bind('<<TreeviewSelect>>', on_select)
    return win

def experimental_v152_project(parent, folder):
    path = report_root(folder) / 'experimental_v152' / 'experimental_v152_review.json'
    if not path.is_file():
        notifications.showwarning(display_text('Нет результатов v0.15.2'), display_text('Сначала запусти v0.15.2 — уточнить семь RVA.'), parent=parent)
        return
    report = json.loads(path.read_text(encoding='utf-8'))
    win = tk.Toplevel(parent)
    win.title(APP_NAME + ' — ' + report_name('experimental_v152/experimental_v152_review.json'))
    win.geometry('1230x785')
    s = report['summary']
    ttk.Label(win, text='Групп: {}; сравнений: {}; новые данные Ghidra: {}; совпадений методов: {}; противоречий: {}; автоматически утверждено: 0.'.format(s['pending_groups'], s['candidate_pairs'], 'есть' if s['new_ghidra_export_available'] else 'нет (используются только старые CALL)', s['methods_agree'], s['methods_conflict']), wraplength=1180).pack(fill='x', padx=10, pady=10)
    columns = ('source', 'name', 'method', 'leader', 'runner', 'score', 'coverage', 'status')
    frame = ttk.Frame(win)
    frame.pack(fill='both', expand=True, padx=8)
    tree = ttk.Treeview(frame, columns=columns, show='headings')
    names = ('Исходный RVA', 'Функция', 'Метод', 'Лидер', 'Конкурент', 'Оценка', 'Покрытие', 'Статус')
    widths = (110, 235, 190, 115, 115, 65, 105, 290)
    for key, label, width in zip(columns, names, widths):
        tree.heading(key, text=label)
        tree.column(key, width=width, stretch=key in ('name', 'status'))
    sc = ttk.Scrollbar(frame, orient='vertical', command=tree.yview)
    tree.configure(yscrollcommand=sc.set)
    sc.pack(side='right', fill='y')
    tree.pack(side='left', fill='both', expand=True)
    indexed = {}
    for i, item in enumerate(report['comparison']):
        for j, m in enumerate(item['method_results']):
            iid = f'{i}-{j}'
            indexed[iid] = (item, m)
            tree.insert('', tk.END, iid=iid, values=(item['source_rva'], ','.join(item['names']), m['method'], m['leader_rva'] or '', m['runner_up_rva'] or '', str(m['leader_score']) if m['leader_score'] is not None else '', f"{m['covered_candidates']}/{m['candidate_count']}", m['status']))
    detail = tk.Text(win, height=14, wrap='word')
    detail.pack(fill='both', padx=9, pady=8)

    def select(_event=None):
        if not tree.selection():
            return
        group, method = indexed[tree.selection()[0]]
        rows = method.get('rows')
        if rows is None:
            full = next((entry for entry in report.get('method_reports', {}).get(method['method'], []) if entry.get('source_rva') == group['source_rva']), {})
            rows = full.get('rows', [])
        leader = next((x for x in rows if x.get('target_rva') == method.get('leader_rva')), None)
        detail.delete('1.0', tk.END)
        detail.insert(tk.END, json.dumps({'source': group['source_rva'], 'previous_best': group['previous_best_rva'], 'method': method['method'], 'status': method['status'], 'reason': method['reason'], 'leader_observation': leader.get('observation') if leader else None, 'warning': report['warning']}, ensure_ascii=False, indent=2))
    tree.bind('<<TreeviewSelect>>', select)
    ttk.Label(win, text='Статусы — только исследовательские гипотезы. Сходство ≠ доказанная эквивалентность. TOML не изменён.', wraplength=1180).pack(fill='x', padx=10, pady=(0, 8))
    return win

def experimental_v153_project(parent, folder):
    path = report_root(folder) / 'experimental_v153' / 'experimental_v153_review.json'
    if not path.is_file():
        notifications.showwarning(display_text('Нет отчёта v0.15.3'), display_text('Сначала запусти проверки v0.15.3.'), parent=parent)
        return
    doc = json.loads(path.read_text(encoding='utf-8'))
    s = doc['summary']
    win = tk.Toplevel(parent)
    win.title(APP_NAME + ' — ' + report_name('experimental_v153/experimental_v153_review.json'))
    win.geometry('1250x760')
    ttk.Label(win, text='Групп: {}; кандидатов: {}; Ghidra owner-экспорт: {}; позиционных лидеров: {}; утверждено автоматически: 0'.format(s['groups'], s['candidate_pairs'], 'да' if s['owner_ghidra_export_present'] else 'нет', s['distinct_slot_leads']), wraplength=1200).pack(fill='x', padx=10, pady=10)
    columns = ('source', 'name', 'best', 'source_lead', 'anchors', 'runner', 'compared', 'status')
    frame = ttk.Frame(win)
    frame.pack(fill='both', expand=True, padx=8)
    tree = ttk.Treeview(frame, columns=columns, show='headings')
    titles = ('RVA старой DLL', 'Функция', 'Прежний лидер', 'Слот: лидер', 'Уникальных VT-опор', 'Конкурент', 'Таблицы', 'Результат')
    widths = (115, 250, 125, 120, 150, 120, 80, 250)
    for c, t, w in zip(columns, titles, widths):
        tree.heading(c, text=t)
        tree.column(c, width=w, stretch=c in ('name', 'status'))
    scroll = ttk.Scrollbar(frame, orient='vertical', command=tree.yview)
    tree.configure(yscrollcommand=scroll.set)
    scroll.pack(side='right', fill='y')
    tree.pack(side='left', fill='both', expand=True)
    mapping = {}
    for i, g in enumerate(doc['groups']):
        key = str(i)
        mapping[key] = g
        tree.insert('', tk.END, iid=key, values=(g['source_rva'], g['name'], g['old_best_rva'], g['best_interface_rva'] or '', g['exact_slot_anchors'], g['runner_interface_rva'] or '', f"{g['interface_covered']}/{g['candidates']}", g['interface_status']))
    info = tk.Text(win, height=15, wrap='word')
    info.pack(fill='both', padx=8, pady=8)

    def show(_=None):
        ids = tree.selection()
        if not ids:
            return
        g = mapping[ids[0]]
        candidates = [x for x in doc['table_candidates'] if x['source_rva'] == g['source_rva']]
        mismatches = [x for x in doc['call_arg_discrepancies'] if x['source_rva'] == g['source_rva'] and x['target_rva'] == g['old_best_rva']]
        info.delete('1.0', 'end')
        info.insert('end', json.dumps({'source_rva': g['source_rva'], 'old_best_rva': g['old_best_rva'], 'table_leader': g['best_interface_rva'], 'anchors': g['exact_slot_anchors'], 'best_candidate': next((x for x in candidates if x['target_rva'] == g['best_interface_rva']), None), 'call_discrepancies_on_previous_best': mismatches[:15], 'warning': doc['warning']}, ensure_ascii=False, indent=2))
    tree.bind('<<TreeviewSelect>>', show)
    ttk.Label(win, text='Только статические признаки. Нет автоматического подтверждения RVA или изменений TOML.', wraplength=1200).pack(fill='x', padx=10, pady=(0, 8))
    return win

def experimental_v154_project(parent, folder):
    path = report_root(folder) / 'experimental_v154' / 'experimental_v154_review.json'
    if not path.is_file():
        notifications.showwarning(display_text('Нет отчёта v0.15.4'), display_text('Сначала запусти адресную проверку v0.15.4.'), parent=parent)
        return
    doc = json.loads(path.read_text(encoding='utf-8-sig'))
    summary = doc['summary']
    win = tk.Toplevel(parent)
    win.title(APP_NAME + ' — ' + report_name('experimental_v154/experimental_v154_review.json'))
    win.geometry('1330x800')
    ttk.Label(win, text=f"Групп: {summary['groups']}; RVA-пар: {summary['candidate_pairs']}; расширенный экспорт Ghidra: {('да' if summary['enhanced_ghidra_export'] else 'нет')}; совпадений адресов инструкций: {summary['owner_site_matches']}; независимо подтверждённых RVA: 0", wraplength=1250).pack(fill='x', padx=10, pady=10)
    columns = ('src', 'name', 'old', 'leader', 'runner', 'call', 'pcode', 'table', 'decision')
    frame = ttk.Frame(win)
    frame.pack(fill='both', expand=True, padx=8)
    tree = ttk.Treeview(frame, columns=columns, show='headings')
    labels = ('Исходный RVA', 'Функция', 'Прежний', 'Новый лидер', 'Конкурент', 'CALL', 'P-code', 'Таблицы', 'Статус')
    widths = (110, 235, 115, 115, 115, 75, 75, 75, 320)
    for c, label, w in zip(columns, labels, widths):
        tree.heading(c, text=label)
        tree.column(c, width=w, stretch=c in ('name', 'decision'))
    scroll = ttk.Scrollbar(frame, orient='vertical', command=tree.yview)
    tree.configure(yscrollcommand=scroll.set)
    scroll.pack(side='right', fill='y')
    tree.pack(side='left', fill='both', expand=True)
    mapping = {}
    for i, g in enumerate(doc['groups']):
        mapping[str(i)] = g
        tree.insert('', tk.END, iid=str(i), values=(g['source_rva'], g['name'], g['previous_best_rva'], g['targeted_leader_rva'] or 'НИЧЬЯ', g['runner_rva'] or '', f"{g['call_covered']}/{g['candidate_count']}", f"{g['pcode_covered']}/{g['candidate_count']}", f"{g['table_window_covered']}/{g['candidate_count']}", g['decision']))
    info = tk.Text(win, height=17, wrap='word')
    info.pack(fill='both', padx=8, pady=8)

    def show(_=None):
        if not tree.selection():
            return
        g = mapping[tree.selection()[0]]
        detail = [x for x in doc['candidate_ledger'] if x['source_rva'] == g['source_rva']]
        top = sorted(detail, key=lambda r: (-int(r['matching_owner_site_functions'] or 0), -int(r['exact_slot_anchors'] or 0), r['target_rva']))[:10]
        selected_sites = [x for x in doc['owner_site_matches'] if x['source_rva'] == g['source_rva'] and x['target_rva'] == g['targeted_leader_rva']]
        conflicts = [x for x in doc['flush_argument_discrepancies'] if x['source_rva'] == g['source_rva'] and x['target_rva'] == g['targeted_leader_rva']]
        info.delete('1.0', 'end')
        info.insert('end', json.dumps({'group': g, 'owner_rival_leaders': top, 'matching_owner_sites': selected_sites[:30], 'argument_discrepancies': conflicts[:25], 'warnings': doc['limitations']}, ensure_ascii=False, indent=2))
    tree.bind('<<TreeviewSelect>>', show)
    ttk.Label(win, text='Предварительные статические свидетельства. Совпадения Ghidra не доказывают эквивалентность, TOML не изменяется.', wraplength=1250).pack(fill='x', padx=10, pady=(0, 8))
    return win

experimental_v155_LABELS = {'fileexists': 'FileExists / interface identity', 'tickets': 'Ticket functions / exact slot', 'flush': 'FlushToDisk / CALL differences', 'strong': 'Strong candidates / challenge', 'global': '46 functions / global consistency'}

def experimental_v155_project(parent, folder):
    root = report_root(folder) / 'experimental_v155'
    main = root / 'suite_review.json'
    if not main.is_file():
        notifications.showwarning(display_text('Нет отчёта v0.15.5'), display_text('Сначала нажми «v0.15.5 — все пять независимых проверок».'), parent=parent)
        return
    doc = json.loads(main.read_text(encoding='utf-8-sig'))
    win = tk.Toplevel(parent)
    win.title(APP_NAME + ' — ' + report_name('experimental_v155/suite_review.json'))
    win.geometry('1250x815')
    ttk.Label(win, text='Общий запуск: ' + doc['status'] + '  |  Подтверждённых RVA: 0  |  Запись в TOML: 0', wraplength=1190).pack(fill='x', padx=10, pady=10)
    columns = ('method', 'status', 'groups', 'evidence', 'warnings', 'error')
    frame = ttk.Frame(win)
    frame.pack(fill='both', expand=True, padx=8)
    tree = ttk.Treeview(frame, show='headings', columns=columns, height=9)
    for key, label, width in zip(columns, ('Независимый метод', 'Результат', 'Группы', 'Записей', 'Предупреждений', 'Ошибка'), (250, 190, 72, 80, 105, 500)):
        tree.heading(key, text=label)
        tree.column(key, width=width, stretch=key == 'error')
    sc = ttk.Scrollbar(frame, orient='vertical', command=tree.yview)
    tree.configure(yscrollcommand=sc.set)
    sc.pack(side='right', fill='y')
    tree.pack(side='left', fill='both', expand=True)
    for row in doc['module_summary']:
        tree.insert('', tk.END, iid=row['module'], values=(experimental_v155_LABELS.get(row['module'], row['module']), row['status'], row['groups'], row['details'], row['warnings'], row['error']))
    ttk.Label(win, text='Выбери проверку — ниже будет подробный отчёт, включая варианты RVA и причины неопределённости.').pack(fill='x', padx=10)
    detail_frame = ttk.Frame(win)
    detail_frame.pack(fill='both', expand=True, padx=8, pady=8)
    output = tk.Text(detail_frame, height=24, wrap='none')
    ys = ttk.Scrollbar(detail_frame, orient='vertical', command=output.yview)
    xs = ttk.Scrollbar(detail_frame, orient='horizontal', command=output.xview)
    output.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
    ys.pack(side='right', fill='y')
    xs.pack(side='bottom', fill='x')
    output.pack(side='left', fill='both', expand=True)

    def show(_=None):
        if not tree.selection():
            return
        key = tree.selection()[0]
        target = root / (key + '.json')
        if not target.is_file():
            raise FileNotFoundError(str(target))
        obj = json.loads(target.read_text(encoding='utf-8'))
        output.configure(state='normal')
        output.delete('1.0', tk.END)
        output.insert(tk.END, json.dumps(obj, ensure_ascii=False, indent=2))
        output.configure(state='disabled')
    tree.bind('<<TreeviewSelect>>', show)
    ttk.Label(win, text='Файлы: experimental_v155/{fileexists,tickets,flush,strong,global}.json, suite_review.json, CSV и CHECKLIST_RU.txt. RVA — только структурные гипотезы.', wraplength=1200).pack(fill='x', padx=10, pady=(0, 10))
    return win

experimental_v156_LABELS = {'fileexists': 'FileExists: interface and wrapper owners', 'tickets': 'Two ticket functions: slot and semantics', 'flush': 'FlushToDisk: calls and side effects', 'strong': 'Three strong leads: side-effect control'}

def experimental_v156_project(parent, folder):
    path = report_root(folder) / 'experimental_v156' / 'suite_review.json'
    if not path.is_file():
        notifications.showwarning(display_text('Нет отчёта v0.15.6'), display_text('Сначала запусти целевую проверку v0.15.6.'), parent=parent)
        return
    doc = json.loads(path.read_text(encoding='utf8'))
    win = tk.Toplevel(parent)
    win.title(APP_NAME + ' — ' + report_name('experimental_v156/suite_review.json'))
    win.geometry('1250x810')
    ttk.Label(win, text='Выполнено: ' + doc['status'] + ' | Ghidra-декомпиляция: ' + ('есть' if doc['decompiler_export_available'] else 'нет, только прежние данные') + ' | Подтверждено RVA: 0 | Изменено TOML: 0', wraplength=1170).pack(fill='x', padx=8, pady=8)
    columns = ('module', 'status', 'groups', 'candidates', 'observed', 'error')
    frame = ttk.Frame(win)
    frame.pack(fill='both', expand=True, padx=8)
    view = ttk.Treeview(frame, columns=columns, show='headings', height=8)
    for k, label, w in zip(columns, ('Модуль', 'Статус', 'Группы', 'Кандидатов', 'Декомпилировано', 'Ошибка'), (315, 145, 80, 105, 145, 440)):
        view.heading(k, text=label)
        view.column(k, width=w, stretch=k == 'error')
    scroll = ttk.Scrollbar(frame, orient='vertical', command=view.yview)
    view.configure(yscrollcommand=scroll.set)
    scroll.pack(side='right', fill='y')
    view.pack(side='left', fill='both', expand=True)
    for r in doc['modules']:
        view.insert('', tk.END, iid=r['module'], values=(experimental_v156_LABELS.get(r['module'], r['module']), r['status'], r['groups'], r['candidates'], r['decompiled'], r['error'] or ''))
    out = tk.Text(win, height=26, wrap='word')
    out.pack(fill='both', expand=True, padx=8, pady=8)

    def show(_=None):
        if not view.selection():
            return
        key = view.selection()[0]
        d = json.loads((path.parent / (key + '.json')).read_text(encoding='utf8'))
        out.delete('1.0', tk.END)
        out.insert(tk.END, json.dumps({'groups': d.get('groups', []), 'warnings': d.get('warnings', []), 'candidates_with_decomp': [{'target_rva': r.get('target_rva'), 'decomp_status': r.get('decomp_status'), 'summary': {k: r.get('decomp_evidence', {}).get(k) for k in ('call_anchor_coverage', 'pcode_similarity', 'small_constant_similarity', 'known_memory_stores', 'target_memory_stores', 'missing_whole_body_coverage')}} for r in d.get('candidates', []) if str(r.get('decomp_status', '')).startswith('OBSERVED')]}, ensure_ascii=False, indent=2))
    view.bind('<<TreeviewSelect>>', show)
    ttk.Label(win, text='Полный псевдокод и места инструкций: experimental_v156_data/*.jsonl. Отчёт не утверждает эквивалентность.', wraplength=1160).pack(fill='x', padx=8, pady=(0, 8))
    return win

def experimental_v157_project(parent, folder):
    root = report_root(folder) / 'experimental_v157'
    path = root / 'suite_review.json'
    if not path.is_file():
        notifications.showwarning(display_text('Нет отчёта v0.15.7'), display_text('Сначала запусти v0.15.7 ABI / исходный FileExists.'), parent=parent)
        return
    d = json.loads(path.read_text(encoding='utf-8-sig'))
    win = tk.Toplevel(parent)
    win.title(APP_NAME + ' — ' + report_name('experimental_v157/suite_review.json'))
    win.geometry('1360x800')
    ttk.Label(win, text='Статус: ' + d['status'] + ' | Новый Ghidra ABI: ' + ('да' if d['new_abi_export_present'] else 'нет') + ' | Доказано: 0 | TOML изменён: 0', wraplength=1300).pack(fill='x', padx=10, pady=8)
    cols = ('module', 'status', 'number', 'error')
    tree = ttk.Treeview(win, columns=cols, show='headings', height=3)
    for x, title, width in zip(cols, ('Модуль', 'Статус', 'Кандидатов', 'Ошибка'), (250, 400, 120, 450)):
        tree.heading(x, text=title)
        tree.column(x, width=width, stretch=True)
    for ent in d['modules']:
        tree.insert('', tk.END, iid=ent['module'], values=(ent['module'], ent['status'], ent['candidate_rows'], ent['error'] or ''))
    tree.pack(fill='x', padx=10)
    area = tk.Text(win, height=32, wrap='word')
    area.pack(fill='both', expand=True, padx=10, pady=8)

    def selected(_=None):
        if not tree.selection():
            return
        module = tree.selection()[0]
        obj = json.loads((root / (module + '.json')).read_text(encoding='utf8'))
        if module == 'fileexists_origin':
            view = {'module': module, 'source_rva': obj['source_rva'], 'status': obj['status'], 'source_role_hypothesis': obj['source_role_hypothesis'], 'structural_counterpart': obj['structural_source_equivalent_candidate'], 'actual_FileExists_method': obj['target_method_FileExists_rva'], 'candidates': obj['candidates'], 'warnings': obj['warnings']}
        else:
            view = {'module': module, 'groups': obj['groups'], 'candidate_summaries': [{k: v for k, v in r.items() if k not in ('source_witnesses', 'target_witnesses', 'source_method_literal_tokens', 'target_method_literal_tokens')} for r in obj['candidates']], 'warnings': obj['warnings']}
        area.delete('1.0', tk.END)
        area.insert('end', json.dumps(view, ensure_ascii=False, indent=2))
    tree.bind('<<TreeviewSelect>>', selected)
    ttk.Label(win, text='Полные места вызова и предполагаемые регистры: experimental_v157/abi_caller_review.json. Отчёты не подтверждают семантику FileExists и не гарантируют ABI.', wraplength=1300).pack(fill='x', padx=10, pady=(0, 8))
    return win
