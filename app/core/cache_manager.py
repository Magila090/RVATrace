"""Read-only inventory and conservative explicit deletion of generated cache units."""
from dataclasses import dataclass, replace
from pathlib import Path
import hashlib
import itertools
import json
import os
import re
import shutil
import stat
import tempfile

HEX64 = re.compile(r'[0-9a-f]{64}\Z')
PAIR = re.compile(r'[0-9a-f]{16}__[0-9a-f]{16}\Z')
REPARSE = getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400)


def linked(s):
    return stat.S_ISLNK(s.st_mode) or bool(getattr(s, 'st_file_attributes', 0) & REPARSE)


def safe_chain(path):
    for p in reversed((path, *path.parents)):
        s = p.lstat()
        if linked(s):
            raise ValueError('Ссылка или точка соединения: ' + str(p))
    return path


def root_path(raw):
    if not raw or not str(raw).strip():
        raise ValueError('Путь к кэшу не указан.')
    p = Path(os.path.abspath(raw))
    if p == p.parent:
        raise ValueError('Корень диска нельзя использовать для управления кэшем.')
    return p


def children(p):
    return sorted(p.iterdir(), key=lambda x: x.name)


def directory(p):
    s = p.lstat()
    return stat.S_ISDIR(s.st_mode) and not linked(s)


def metadata(p):
    try:
        s = p.lstat()
        if linked(s) or not stat.S_ISREG(s.st_mode) or s.st_size > 4_000_000:
            return {}
        d = json.loads(p.read_text(encoding='utf-8-sig'))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def measure(p):
    """Never follow links. Snapshot identity and content metadata, not contents."""
    size = count = 0
    modified = 0.0
    issues = set()
    fingerprint = hashlib.sha256()
    todo = [p]
    while todo:
        f = todo.pop()
        try:
            s = f.lstat()
            fingerprint.update(repr((str(f.relative_to(p)), s.st_dev, s.st_ino,
                s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)).encode('utf-8', 'surrogatepass'))
            modified = max(modified, s.st_mtime)
            if linked(s):
                issues.add('Содержит ссылку / точку соединения'); continue
            if f.name.lower().endswith(('.lock', '.lock~', '.lock.db')):
                issues.add('Обнаружена блокировка')
            if stat.S_ISDIR(s.st_mode):
                todo.extend(reversed(children(f)))
            elif stat.S_ISREG(s.st_mode):
                size += s.st_size; count += 1
                if f.suffix.lower() in ('.dll', '.exe', '.toml') or f.name.startswith('location_overrides') or f.name in ('analysis_summary.json','settings.json','batch_summary.json','execution.log'):
                    issues.add('Содержит исходный файл или ручные уточнения')
            else:
                issues.add('Необычный тип файла')
        except OSError:
            issues.add('Не удалось прочитать все файлы')
    return size, count, modified, fingerprint.hexdigest(), '; '.join(sorted(issues))


@dataclass(frozen=True)
class Entry:
    relative: str
    category: str
    kind: str
    hashes: tuple
    name: str
    size: int
    files: int
    modified: float
    created: float | None
    fingerprint: str
    status: str
    deletable: bool


@dataclass(frozen=True)
class Inventory:
    root: Path
    entries: tuple
    free: int | None

    @property
    def size(self):
        return sum(e.size for e in self.entries)

    @property
    def libraries(self):
        return len({h for e in self.entries if e.category == 'dll' for h in e.hashes})


def inspect_unit(root, p, category='other', kind='Прочее', hashes=(), name='', recognized=False, complete=False):
    size, count, modified, fingerprint, issues = measure(p)
    status = issues or ('Маркер готовности' if complete else 'Неполный / не подтверждён' if category != 'other' else 'Защищён')
    s=p.lstat()
    created=getattr(s,'st_birthtime',s.st_ctime if os.name=='nt' else None)
    return Entry(p.relative_to(root).as_posix(), category, kind, hashes, name or p.name,
                 size, count, modified, created, fingerprint, status, bool(recognized and not issues))


def is_hash(h):
    return isinstance(h, str) and HEX64.fullmatch(h) is not None


def pair_hashes(d, prefix):
    a, b = d.get('known_sha256'), d.get('target_sha256')
    return (a,b) if is_hash(a) and is_hash(b) and prefix == a[:16]+'__'+b[:16] else ()


def inventory(raw):
    root = root_path(raw)
    if not root.exists():
        # A missing cache is normal before the first run. Do not create it.
        if root.is_symlink(): raise ValueError('Путь к кэшу является ссылкой.')
        ancestor = next((p for p in root.parents if p.exists()), None)
        if ancestor: safe_chain(ancestor)
        return Inventory(root, (), shutil.disk_usage(ancestor).free if ancestor else None)
    safe_chain(root)
    if not directory(root): raise ValueError('Путь к кэшу не является обычной папкой.')
    entries = []; names = {}; comparisons = []
    def add(p, *a, **kw): entries.append(inspect_unit(root,p,*a,**kw))
    for p in children(root):
        if not directory(p): add(p); continue
        if HEX64.fullmatch(p.name):
            for unit in children(p):
                if directory(unit) and re.fullmatch(r'ghidra_[0-9a-f]{12}',unit.name):
                    d=metadata(unit/'analysis_ok.json')
                    valid=d.get('dll_sha256')==p.name and isinstance(d.get('dll_name'),str)
                    if valid: names[p.name]=d['dll_name']
                    complete=valid and (unit/'DLLAnalysis.gpr').is_file() and (unit/'DLLAnalysis.rep').is_dir()
                    add(unit,'dll','Ghidra',(p.name,),d.get('dll_name') if valid else p.name,valid,complete)
                else: add(unit)
        elif p.name=='bsim_databases':
            for h in children(p):
                if not directory(h) or not HEX64.fullmatch(h.name): add(h); continue
                for unit in children(h):
                    if not directory(unit) or not re.fullmatch(r'db_[0-9a-f]{20}',unit.name): add(unit); continue
                    d=metadata(unit/'target_functions.meta.json'); valid=d.get('target_sha256')==h.name
                    if valid and isinstance(d.get('target_project_name'),str):names.setdefault(h.name,d['target_project_name'])
                    add(unit,'dll','BSim — база',(h.name,),d.get('target_project_name') if valid else h.name,valid,
                        valid and d.get('complete') is True and (unit/'target_functions.mv.db').is_file())
        elif p.name in ('vt_pairs','bsim_queries'):
            for pair in children(p):
                if not directory(pair) or not PAIR.fullmatch(pair.name): add(pair); continue
                units = [pair] if p.name=='vt_pairs' else children(pair)
                for unit in units:
                    if not directory(unit) or (p.name=='bsim_queries' and not re.fullmatch(r'query_[0-9a-f]{20}',unit.name)):
                        add(unit);continue
                    files=[f for f in children(unit) if f.name.endswith('.meta.json')]
                    ds=[metadata(f) for f in files]
                    pairs=[pair_hashes(d,pair.name) for d in ds]
                    valid=bool(pairs and all(x and x==pairs[0] for x in pairs))
                    hs=pairs[0] if valid else ()
                    suffix='.csv' if p.name=='vt_pairs' else '.json'
                    complete=valid and all(d.get('complete') is True and f.with_name(f.name[:-10]+suffix).is_file() for d,f in zip(ds,files))
                    for d in ds:
                        for role in ('known','target'):
                            h=d.get(role+'_sha256'); n=d.get(role+'_original_name')
                            if is_hash(h) and isinstance(n,str): names.setdefault(h,n)
                    add(unit,'pair','Version Tracking' if p.name=='vt_pairs' else 'BSim — запрос',hs,pair.name,valid,complete)
        elif p.name=='comparisons':
            for unit in children(p):
                if not directory(unit) or not re.fullmatch(r'[0-9a-f]{24}',unit.name):add(unit);continue
                fs=children(unit)
                valid=bool(fs) and all(re.fullmatch(r'comparison_[0-9a-f]{24}\.json',f.name) and metadata(f).get('comparison_schema') == 3 for f in fs)
                add(unit,'pair','Сравнение функций',(),unit.name,valid,valid)
                comparisons.append(len(entries)-1)
        else: add(p)
    # Resolve old comparison identities only from verified pair metadata or known DLL hashes.
    hashes=sorted({h for e in entries for h in e.hashes})
    wanted={entries[i].name:i for i in comparisons}
    if len(hashes)<=300:  # avoid quadratic work on unusually large caches
        for a,b in itertools.product(hashes,repeat=2):
            key=hashlib.sha256(('pair-v2:'+a+':'+b).encode('ascii')).hexdigest()[:24]
            if key in wanted:
                i=wanted.pop(key); entries[i]=replace(entries[i],hashes=(a,b))
    for i,e in enumerate(entries):
        if e.hashes:
            name=' → '.join(names.get(h,h[:16]) for h in e.hashes)
            entries[i]=replace(e,name=name)
    return Inventory(root,tuple(entries),shutil.disk_usage(root).free)


def overlaps(a,b):
    return a==b or a in b.parents or b in a.parents


def protected_paths(paths):
    result=[]
    for p in paths:
        if p and str(p).strip():
            result.append(Path(os.path.abspath(p)).resolve(strict=False))
    return result


def delete_entries(snapshot, selected, protected=()):
    """Re-inventory and validate ALL requested units before any deletion.

    Caller must hold an application operation lock; other versions/CLI must be closed.
    """
    current=inventory(snapshot.root)
    old={e.relative:e for e in snapshot.entries}; new={e.relative:e for e in current.entries}
    paths=[]; protected=protected_paths(protected)
    for rel in dict.fromkeys(selected):
        e=old.get(rel); now=new.get(rel)
        if not e or not e.deletable or not now or not now.deletable or e.fingerprint!=now.fingerprint:
            raise ValueError('Кэш изменился или защищён. Обнови список: '+str(rel))
        p=safe_chain(current.root/rel)
        if not directory(p) or not p.is_relative_to(current.root) or any(overlaps(p,q) for q in protected):
            raise ValueError('Папка пересекается с пользовательскими файлами: '+str(p))
        paths.append(p)
    removed=[]; errors=[]
    for p in paths:
        try:
            safe_chain(p)
            if measure(p)[3]!=old[p.relative_to(current.root).as_posix()].fingerprint:
                raise ValueError('Кэш изменился перед удалением')
            shutil.rmtree(p)
            removed.append(p.relative_to(current.root).as_posix())
        except (OSError,ValueError) as exc:
            errors.append(str(p)+': '+str(exc));break
    return removed,errors


class OperationGate:
    """Nonblocking OS lock shared by GUI operations, released automatically on process exit."""
    def __init__(self, path=None):
        self.path=Path(path or Path(tempfile.gettempdir())/'DLLAnalyzer-operation-v1611.lock')
        self.file=None
    def acquire(self):
        if self.file is not None: raise RuntimeError('Операция уже выполняется.')
        try:f=self.path.open('a+b')
        except OSError as exc:raise RuntimeError('Не удалось открыть файл блокировки операций: '+str(exc)) from exc
        try:
            if os.name=='nt':
                import msvcrt
                if f.tell()==0: f.write(b'0');f.flush()
                f.seek(0);msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
            else:
                import fcntl
                fcntl.flock(f.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
        except OSError:
            f.close();raise RuntimeError('Другая копия программы выполняет операцию. Дождись завершения.') from None
        self.file=f
    def release(self):
        if self.file is not None:
            self.file.close();self.file=None
