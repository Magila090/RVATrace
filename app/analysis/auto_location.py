"""v0.10.4: known-binary-specific, evidence-bound source location diagnostics.

No function-name heuristics. Ghidra's start classification is not ground truth:
a disassembly fallthrough from a preceding *different* function is positive
structural evidence of a split entry. Manual overrides are cached by exact
source SHA256 + TOML section/RVA, and never generalized to other binaries.
"""
import csv
import json
import os
from collections import Counter
from pathlib import Path
from app.reports.report_layout import report_root
from app.core.cache_engine import atomic_json, sha256
from app.analysis.feature_validation import locate_reference_rva
from app.analysis.interior_alignment import prepare_instruction_export

SCHEMA = 1


def _rva(v):
    return int(v, 0) if isinstance(v, str) else int(v)


def _key(ref):
    return (str(ref['section']), _rva(ref['old_rva']))


def registry_path(cache_dir, known_sha256):
    """User-wide confirmed overrides, independent of application versions and cache folders.

    DLL_ANALYZER_LOCATION_HOME is an opt-in portable/test override. This is
    deliberately NOT the Ghidra cache directory: changing that must not discard
    an explicit manual location classification.
    """
    base = os.environ.get('DLL_ANALYZER_LOCATION_HOME')
    if base:
        root = Path(base).expanduser()
    elif os.environ.get('LOCALAPPDATA'):
        root = Path(os.environ['LOCALAPPDATA'])/'DLLAnalyzer'/'source_locations'
    else:
        root = Path(os.environ.get('XDG_STATE_HOME', str(Path.home()/'.local'/'state'))) / 'dll_analyzer' / 'source_locations'
    return root/known_sha256/'location_overrides_v1.json'


def old_registry_path(cache_dir, known_sha256):
    return Path(cache_dir)/'source_location_overrides'/known_sha256/'location_overrides_v1.json'


def _contiguous_predecessor(window, src):
    previous = window.get('predecessor_rva')
    if not previous:
        return False
    try:
        p, s = _rva(previous), _rva(src)
    except (TypeError, ValueError):
        return False
    # Use exported instruction length to rule out mere proximity in memory.
    return any(_rva(ins.get('rva')) == p and p + ins.get('length', 0) == s
               for ins in (window.get('instructions') or []))


def _suspicious_split(window, src):
    """Weak signal only: short previous Ghidra function, contiguous instructions.

    A jump/call/return boundary may be intentional; never generate an actual
    INSIDE_FUNCTION override using this signal on its own.
    """
    if window.get('status') != 'OK' or window.get('exact_instruction_start') is not True:
        return False
    if window.get('predecessor_owned_by_other_function') is not True:
        return False
    if window.get('cross_function_fallthrough') is True:
        return False  # Stronger rule handles this separately.
    predecessor_owner = window.get('predecessor_function_rva')
    if not predecessor_owner or not _contiguous_predecessor(window, src):
        return False
    try:
        distance = _rva(src) - _rva(predecessor_owner)
    except (ValueError, TypeError):
        return False
    return 4 <= distance <= 0x20


def load_cached_overrides(path, known_sha256, refs):
    if not Path(path).is_file():
        return {}
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    if data.get('schema') != SCHEMA or data.get('known_sha256') != known_sha256:
        raise ValueError('Location overrides cache checksum/identity mismatch')
    expected = {_key(r) for r in refs}
    rows = data.get('entries', [])
    if not isinstance(rows, list):
        raise ValueError('Invalid location overrides list')
    result = {}
    seen = set()
    for rec in rows:
        key = (rec['section'], _rva(rec['source_rva']))
        if key in seen:
            raise ValueError('Duplicate location override')
        seen.add(key)
        if key in expected and rec.get('interpretation') == 'INSIDE_FUNCTION':
            result[rec['section']] = 'INSIDE_FUNCTION'
    return result


def persist_manual_overrides(path, known_sha256, refs, explicit_hints):
    """Cache only user-supplied hints, never a speculative auto-inference.

    Preserve prior explicit user hints for other sections of the same source.
    """
    path = Path(path)
    old = load_cached_overrides(path, known_sha256, refs)
    old.update(explicit_hints)
    sections = {r['section']: r for r in refs}
    entries = [{'section': s, 'source_rva': '0x%X' % sections[s]['old_rva'],
                'interpretation': 'INSIDE_FUNCTION', 'origin': 'EXPLICIT_USER_OVERRIDE'}
               for s in sorted(old) if s in sections]
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_json(path, {'schema': SCHEMA, 'known_sha256': known_sha256, 'entries': entries,
                       'warning': 'User-confirmed source-specific interpretations, not Ghidra discoveries.'})
    return old


def infer_locations(refs, known_inventory, windows=None, explicit_hints=None, cached_hints=None):
    """Pure function so heuristic can be tested with synthetic Ghidra windows."""
    explicit_hints = explicit_hints or {}
    cached_hints = cached_hints or {}
    windows = windows or {}
    chosen = {}; rows = []
    for ref in refs:
        section = str(ref['section'])
        src = '0x%X' % _rva(ref['old_rva'])
        inventory = locate_reference_rva(_rva(ref['old_rva']), known_inventory)
        observed = inventory['status']
        window = windows.get(src) or windows.get(src.upper()) or {}
        evidence = []
        interpretation = 'FUNCTION_START'
        origin = 'GHIDRA_FUNCTION_START'
        if observed == 'INSIDE_FUNCTION':
            interpretation, origin = 'INSIDE_FUNCTION', 'GHIDRA_BODY_CONTAINMENT'
            evidence.append('RVA is inside one Ghidra function body, not at its entry')
        elif observed == 'FUNCTION_START' and (window.get('status') == 'OK' and
              window.get('cross_function_fallthrough') is True and
              window.get('predecessor_owned_by_other_function') is True and
              window.get('exact_instruction_start') is True):
            interpretation, origin = 'INSIDE_FUNCTION', 'GHIDRA_CROSS_FUNCTION_FALLTHROUGH'
            evidence.append('Preceding instruction in another Ghidra function falls through to this entry')
        elif observed == 'FUNCTION_START' and _suspicious_split(window, src):
            interpretation, origin = 'SUSPECTED_INTERIOR', 'GHIDRA_SHORT_ADJACENT_SPLIT'
            evidence.append('Contiguous instruction follows an unusually short separate Ghidra function; ambiguous, not a confirmed interior RVA')
        elif observed != 'FUNCTION_START':
            interpretation, origin = 'UNRESOLVED', 'GHIDRA_LOCATION_UNCERTAIN'
            evidence.append('Ghidra did not identify a unique exact function entry')
        if section in cached_hints:
            interpretation, origin = 'INSIDE_FUNCTION', 'CACHED_USER_OVERRIDE'
            evidence.append('Previously supplied user hint for identical source SHA256 and section/RVA')
        if section in explicit_hints:
            interpretation, origin = 'INSIDE_FUNCTION', 'EXPLICIT_USER_OVERRIDE'
            evidence.append('User supplied explicit location hint for this run')
        if interpretation == 'INSIDE_FUNCTION':
            chosen[section] = 'INSIDE_FUNCTION'
        rows.append({'section':section, 'name':ref['name'], 'source_rva':src,
                     'ghidra_location':observed,'interpretation':interpretation,
                     'origin':origin,'window_status':window.get('status', 'NOT_EXPORTED'),
                     'predecessor_rva':window.get('predecessor_rva'),
                     'predecessor_owner_rva':window.get('predecessor_function_rva'),
                     'cross_function_fallthrough':window.get('cross_function_fallthrough'),
                     'suspicious_boundary':origin == 'GHIDRA_SHORT_ADJACENT_SPLIT',
                     'evidence':evidence})
    return chosen, rows


def write_location_review(out, known_sha256, refs, known_inventory, windows=None,
                          explicit_hints=None,cached_hints=None,cache=None,
                          exporter_error=None):
    chosen, rows = infer_locations(refs,known_inventory,windows,explicit_hints,cached_hints)
    out=report_root(out);out.mkdir(parents=True,exist_ok=True)
    counts=dict(Counter(r['origin'] for r in rows))
    payload={'schema':SCHEMA,'known_sha256':known_sha256,'summary':{'entries':len(rows),
             'interior':len(chosen), 'suspected_interiors':sum(r['interpretation']=='SUSPECTED_INTERIOR' for r in rows), 'origin_counts':counts},'items':rows,
             'export_error':exporter_error,
             'manual_override_cache':str(cache) if cache else None,
             'warning':'Auto-inference is conservative; Ghidra function starts can be incorrect even without detectable fallthrough.'}
    atomic_json(out/'auto_location_review.json',payload)
    with (out/'auto_location_summary.csv').open('w',encoding='utf-8-sig',newline='') as fp:
        fields=['section','name','source_rva','ghidra_location','interpretation','origin',
                'window_status','predecessor_rva','predecessor_owner_rva',
                'cross_function_fallthrough','suspicious_boundary','evidence']
        writer=csv.DictWriter(fp,fieldnames=fields);writer.writeheader()
        for row in rows:
            writer.writerow({**row,'evidence':'; '.join(row['evidence'])})
    return chosen, {'status':'ok','interior':len(chosen), 'suspected_interiors':sum(r['interpretation']=='SUSPECTED_INTERIOR' for r in rows), 'origin_counts':counts,
            'export_error':exporter_error,
            'files':['auto_location_review.json','auto_location_summary.csv']}


def run_auto_location(ghidra_home,known_project,refs,known_inventory,out,cache,
                      known_sha256,explicit_hints=None,progress=print):
    explicit_hints=explicit_hints or {}
    store=registry_path(cache,known_sha256)
    cached=load_cached_overrides(store,known_sha256,refs)
    # Backward compatibility: migrate previously user-confirmed overrides in
    # this Ghidra cache only, never auto-generated guesses.
    legacy=old_registry_path(cache,known_sha256)
    if legacy.is_file():
        imported=load_cached_overrides(legacy,known_sha256,refs)
        novel={k:v for k,v in imported.items() if k not in cached}
        if novel:
            cached=persist_manual_overrides(store,known_sha256,refs,novel)
    # Export the original *reference* locations, which do not change when the target DLL changes.
    windows={};error=None
    try:
        windows,_ = prepare_instruction_export(ghidra_home,known_project,
                ['0x%X'%r['old_rva'] for r in refs],out,'location_known',progress)
    except Exception as exc:
        error=str(exc)
        progress('Auto-location: Ghidra instruction inspection unavailable: '+error)
    if explicit_hints:
        cached=persist_manual_overrides(store,known_sha256,refs,explicit_hints)
    chosen,stats=write_location_review(out,known_sha256,refs,known_inventory,windows,
                       explicit_hints,cached,store,error)
    progress('Auto-location: {} interior overrides, origins: {}'.format(len(chosen),stats['origin_counts']))
    return chosen,stats
