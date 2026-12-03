"""Presentation-only grouping and isolated copies for manual report checks."""
from pathlib import Path
import shutil
import stat
import tempfile
from app.core.cache_manager import linked, safe_chain
from app.core.analysis_control import checkpoint, AnalysisCancelled
from app.ui.shared.ui_catalog import diagnostic_name

# Keep the original action keys and callbacks; availability is evaluated per mode.
MODES = {
    'independent': ('Независимые проверки', 'Проверка сохранённых доказательств.', 'independent_offline', 'independent_refresh'),
    'decompile': ('Проверка декомпиляции', 'Проверка сохранённых результатов декомпиляции.', 'decompile_offline', 'decompile_fresh'),
    'abi': ('Проверка ABI и вызовов', 'Дополнительная проверка сохранённых данных о вызовах.', 'abi_offline', 'abi_fresh'),
    'references': ('Проверка расширенных ссылок', 'Пересчёт отчёта по расширенным ссылкам.', 'references_offline', 'references_fresh'),
}


def combine_actions(groups):
    by_key = {k: (k, text, cb) for _, actions in groups for k,text,cb in actions}
    lookup = {key: name for name, (_, _, *keys) in MODES.items() for key in keys if all(k in by_key for k in keys)}
    combined = {}; result = []
    for label, actions in groups:
        visible = []
        for k,text,cb in actions:
            name = lookup.get(k)
            if name is None:
                visible.append((k,text,cb))
            elif name not in combined:
                title,description,*keys = MODES[name]
                title=diagnostic_name(name,title)
                combined[name] = (description, tuple(by_key[key] for key in keys))
                visible.append((name,title,None))
        result.append((label,visible))
    return result,combined


def mode_availability(modes, checks):
    states = [checks.get(key,(False,'Требования не проверены.')) for key,_,_ in modes]
    if any(ok for ok,_ in states):
        return True,'Выбери способ выполнения.'
    return False,'\n'.join(label+': '+reason for (_,label,_),(_,reason) in zip(modes,states))


def copy_pair(folder):
    """Copy a single results tree to a unique sibling, never follow links.

    Existing files are not edited. The operation does not copy the shared cache.
    """
    source = Path(folder).absolute()
    safe_chain(source)
    if not source.is_dir(): raise ValueError('Папка пары отсутствует.')
    # Validate the tree before allocating a destination. No arbitrary special files.
    def entries(path):
        for child in path.iterdir():
            checkpoint()
            s=child.lstat()
            if linked(s) or not (stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode)):
                raise ValueError('Нельзя копировать ссылку или специальный файл: '+str(child))
            yield child,stat.S_ISDIR(s.st_mode)
    def verify(path):
        for child,is_dir in entries(path):
            if is_dir:verify(child)
    verify(source)
    dest=Path(tempfile.mkdtemp(prefix='diagnostic_'+source.name[:48]+'_',dir=source.parent))
    def transfer(src,dst):
        for child,is_dir in entries(src):
            target=dst/child.name
            if is_dir:
                target.mkdir();transfer(child,target)
            else:
                shutil.copy2(child,target,follow_symlinks=False)
                if linked(target.lstat()):raise ValueError('Обнаружена ссылка при копировании.')
    try:
        transfer(source,dest)
        checkpoint()
    except (Exception, AnalysisCancelled):
        # Only our freshly allocated directory can be cleaned up.
        shutil.rmtree(dest,ignore_errors=True)
        raise
    return dest


def overwrite_message(folder, key):
    """Describe known report outputs; auxiliary files may also be regenerated."""
    from app.reports.report_layout import report_root
    from app.ui.shared.ui_catalog import DIAGNOSTICS
    folder=Path(folder).resolve()
    base=report_root(folder)
    names={
        'bsim': ('toml_audit.json','toml_audit.csv','rva_candidates_review.csv','rva_top_review.csv','summary.json'),
        'vt': ('vt_review/evidence_report.json','vt_review/evidence_report.csv'),
        'quality': tuple('quality_review/'+n for n in ('quality_metrics.json','quality_cases.csv',*(prefix+'_quality'+suffix for prefix in ('matching','deep','xref','data','table') for suffix in ('.json','_cases.csv')))),
        'owner_score': ('owner_flow_recheck_review.json',),
    }.get(key)
    if names is None:
        name=DIAGNOSTICS.get(key,(None,))[0]
        names=(name,) if name else ()
    existing=[str(base/name) for name in names if (base/name).is_file()]
    message='Проверка изменяет отчёты в папке:\n'+str(folder)
    if existing:message+='\n\nСуществующие отчёты (могут быть перезаписаны):\n'+'\n'.join(existing[:6])
    if len(existing)>6:message+='\n… и ещё '+str(len(existing)-6)
    return message+'\n\nВспомогательные файлы также могут быть обновлены. Продолжить?'
