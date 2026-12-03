"""Non-mutating preflight for diagnostic actions. Runners retain final validation."""
from pathlib import Path
from functools import lru_cache, cached_property
from app.core.cache_engine import find_headless, sha256
from app.reports.report_layout import report_root
from app.reports.result_storage import read_object

RECOVERY = ('matching_review.json','adaptive_review.json','joint_graph_review.json')
FUSION = ('automatic_recovery_review.json','caller_first_review.json','table_crossvalidation_review.json','evidence_resolution_review.json','evidence_resolution_all_rivals.csv')
SNAPSHOT = ('strategy_fusion_review.json',)+FUSION[1:]
OWNER = ('analysis_summary.json','table_usage_requests.json')
V155 = tuple('experimental_v155/'+name+'.json' for name in ('suite_review','fileexists','tickets','flush','strong'))
V156 = ('experimental_v156/suite_review.json',)
V153 = ('experimental_v153/experimental_v153_review.json',)
V154 = ('experimental_v154/experimental_v154_review.json',)
def exports(folder,prefix):
    return tuple(folder+'/'+prefix+side+suffix for side in ('known','target') for suffix in ('.jsonl','.meta.json'))
DEEP_EXPORT = exports('experimental_v152_data','experimental_deep_v152_')
OWNER_EXPORT = exports('experimental_v153_data','experimental_interface_v153_')
DECOMP_EXPORT = exports('experimental_v156_data','experimental_decomp_v156_')
RULES = {
 'cache': (), 'bsim': (), 'vt': ('evidence_report.json',), 'quality': ('evidence_report.json',),
 'independent_offline': SNAPSHOT, 'independent_refresh': SNAPSHOT,
 'decompile_fresh': SNAPSHOT+V155, 'decompile_offline': SNAPSHOT+V155,
 'abi_fresh': SNAPSHOT+V155+V156+V154+DECOMP_EXPORT, 'abi_offline': SNAPSHOT+V155+V156+V154+DECOMP_EXPORT,
 'recovery': RECOVERY, 'focused': RECOVERY, 'wrappers': RECOVERY, 'calls': RECOVERY,
 'transfers': RECOVERY, 'arguments': RECOVERY, 'flow': RECOVERY,
 'caller': RECOVERY+('automatic_recovery_review.json',), 'fusion': FUSION,
 'positional': ('table_family_review.json',),
 'crossvalidation': ('analysis_summary.json','matching_review.json','joint_graph_review.json','table_identity_review.json'),
 'deep_context': ('analysis_summary.json','table_crossvalidation_review.json'),
 'table_usage': ('analysis_summary.json','table_crossvalidation_review.json'),
 'owner_recovery': OWNER, 'owner_flow': OWNER,
 'owner_score': OWNER+('table_usage_review.json','owner_flow_review.json'),
 'export': ('analysis_summary.json','local_alignment_review.json','matching_review.json'),
 'experimental': SNAPSHOT, 'provenance': SNAPSHOT, 'cfg': SNAPSHOT,
 'owners': SNAPSHOT+DEEP_EXPORT,
 'references_fresh': SNAPSHOT+V153+DEEP_EXPORT+OWNER_EXPORT+('experimental_v152/experimental_v152_review.json',), 'references_offline': SNAPSHOT+V153+DEEP_EXPORT+OWNER_EXPORT+('experimental_v152/experimental_v152_review.json',),
}
RECORDED_PROJECTS={'crossvalidation','deep_context','table_usage','owner_recovery','owner_flow'}
CACHE_GHIDRA={'focused','wrappers','calls','transfers','arguments','flow','caller','independent_refresh','decompile_fresh','abi_fresh','references_fresh'}
OPTIONAL_GHIDRA={'experimental','provenance','cfg','owners'}
INPUTS={'cache':('known','target','toml'),'bsim':('json','toml'),'vt':('known','target','vt'),'export':('known','target','toml')}
LABELS={'known':'исходная DLL','target':'целевая DLL','toml':'исходный TOML','json':'готовый BSim JSON','vt':'VT CSV'}

@lru_cache(maxsize=128)
def _hash(path, size, mtime_ns, ctime_ns):
    return sha256(path)

def cached_digest(path):
    p=Path(path).resolve();s=p.stat()
    return _hash(str(p),s.st_size,s.st_mtime_ns,s.st_ctime_ns)

def _file(value):
    return bool(value) and Path(value).is_file()

def _dir(value):
    return bool(value) and Path(value).is_dir()

class AvailabilityProbe:
    """One refresh only: reuse identical reads without retaining stale filesystem state.
    Final launch calls still perform a fresh independent check.
    """
    def __init__(self, folder):
        self.folder=folder
        self.paths={};self.documents={};self.files={};self.globs={}

    @cached_property
    def exists(self):return _dir(self.folder)

    @cached_property
    def root(self):return report_root(self.folder) if self.folder else None

    def path(self,name):
        if name not in self.paths:self.paths[name]=self.root/name
        return self.paths[name]

    def is_file(self,name):
        if name not in self.files:self.files[name]=self.path(name).is_file()
        return self.files[name]

    def read(self,name):
        if name not in self.documents:self.documents[name]=read_object(self.path(name)) or {}
        return self.documents[name]

    def glob(self,pattern):
        if pattern not in self.globs:self.globs[pattern]=list(self.root.glob(pattern))
        return self.globs[pattern]


def availability(key, folder, values, digest=cached_digest, *, probe=None):
    """Only prerequisites, not a guarantee of successful calculations.
    No checks of optional evidence that the original runner can work without.
    """
    if key not in RULES:return False,'Неизвестный инструмент.'
    probe=probe if probe is not None else AvailabilityProbe(folder)
    if key!='cache' and not probe.exists:return False,'Сначала выбери папку отчётов пары.'
    r=probe.root
    missing=[name for name in RULES[key] if not probe.is_file(name)]
    if missing:return False,'Отсутствуют необходимые отчёты:\n'+'\n'.join(missing)
    summary=probe.read('analysis_summary.json') if r else {}
    for k in INPUTS.get(key,()):
        if not _file(values.get(k)):
            return False,'Не найден или не подтверждён файл: '+LABELS[k]+'.'
    ghidra=values.get('ghidra');cache=values.get('cache')
    needs_ghidra=key=='cache' or key in RECORDED_PROJECTS or key in CACHE_GHIDRA or (key in OPTIONAL_GHIDRA and ghidra and cache)
    if needs_ghidra:
        if not ghidra:return False,'Не указана папка Ghidra.'
        try:find_headless(ghidra)
        except (OSError,ValueError):return False,'Не найден запуск Ghidra: support/analyzeHeadless.'
    if key=='cache' and not cache:return False,'Не указан путь к кэшу.'
    if key=='cache' and Path(cache).exists() and not Path(cache).is_dir():return False,'Путь к кэшу ведёт к файлу.'
    # The read-only cache preview is also useful for a not-yet-created cache.
    if (key in CACHE_GHIDRA or (key in OPTIONAL_GHIDRA and ghidra and cache)) and not _dir(cache):
        return False,'Не найдена папка кэша.'
    if key in RECORDED_PROJECTS:
        for side in ('known','target'):
            meta=summary.get(side) or {}
            source=meta.get('path');expected=meta.get('sha256')
            if not _file(source):return False,'Не найдена оригинальная DLL из отчёта: '+LABELS[side]+'.'
            try:
                if not expected or digest(source)!=expected:return False,'SHA-256 не совпадает: '+LABELS[side]+'.'
            except (OSError,ValueError):return False,'Не удалось проверить SHA-256: '+LABELS[side]+'.'
            if not _dir(meta.get('project_path')):return False,'Не найден прежний проект Ghidra: '+LABELS[side]+'.'
            if key in ('crossvalidation','owner_recovery') and not _file(meta.get('inventory')):
                return False,'Не найден сохранённый инвентарь: '+LABELS[side]+'.'
        if key=='crossvalidation' and summary.get('vt_file'):
            vt=summary['vt_file'];copy=summary.get('vt_results_copy')
            if not any(_file(p) for p in (vt,copy,r/Path(vt).name,r/Path(copy).name if copy else None)):
                return False,'Не найден прежний VT CSV.'
    if key in ('independent_offline','independent_refresh','decompile_fresh','decompile_offline','abi_fresh','abi_offline','experimental','provenance','cfg','owners','references_fresh','references_offline'):
        if len(probe.glob('vt_*.csv'))!=1:return False,'Нужен единственный VT CSV в папке результатов.'
    if key=='owner_score':
        for name,section in (('table_usage_review.json','export'),('owner_flow_review.json','owner_flow')):
            doc=probe.read(name)
            provenance=doc.get('provenance') or {}
            for side in ('known','target'):
                path=(provenance.get(side+'_'+section) or {}).get('path')
                if not _file(path) or not _file(Path(path).with_suffix('.meta.json')):
                    return False,'Отсутствует сохранённый экспорт или его метаданные: '+LABELS[side]+' ('+name+').'
    if key=='caller':
        matching=probe.read('matching_review.json')
        pair=matching.get('pair_identity') or {}
        a,b=pair.get('known_sha256'),pair.get('target_sha256')
        if not isinstance(a,str) or not isinstance(b,str):return False,'Не определена SHA-256 пара в отчёте сопоставления.'
        if len(probe.glob('vt_'+a[:12]+'__'+b[:12]+'__*.csv'))!=1:
            return False,'Нужен единственный VT CSV соответствующей пары в папке результатов.'
    if key=='export':
        for section,name in (('interior_alignment','interior_review.json'),('adaptive_candidates','adaptive_review.json')):
            if (summary.get(section) or {}).get('status')=='ok' and not probe.is_file(name):return False,'Отсутствует '+name
    return True, 'Предварительные требования выполнены.' 
