"""TOML-aware BSim matching, review-only CSV export (never a hook configuration)."""
import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from app.reports.report_layout import report_root

try:
    import tomllib
except ImportError as exc:
    raise RuntimeError('Нужен Python 3.11+ (включённый модуль tomllib).') from exc


_SIG_PART = re.compile(r'(?:[0-9A-Fa-f]{2}|\?\?)\Z')


def parse_reference(path):
    path = Path(path).expanduser().resolve()
    if not path.is_file() or path.suffix.lower() != '.toml':
        raise ValueError('Не найден эталонный файл *.toml: ' + str(path))
    with path.open('rb') as inp:
        data = tomllib.load(inp)
    if not data:
        raise ValueError('Эталонный TOML пуст.')
    records = []
    names = set()
    for section, entry in data.items():
        if not isinstance(entry, dict):
            raise ValueError('Ожидалась таблица [ID] для ' + str(section))
        name = entry.get('name')
        rva_text = entry.get('rva')
        sig_text = entry.get('sig')
        if not isinstance(name, str) or not name.strip():
            raise ValueError('[{}]: поле name должно быть непустой строкой'.format(section))
        if name in names:
            raise ValueError('Имя функции повторяется: ' + name)
        names.add(name)
        if not isinstance(rva_text, str) or not re.fullmatch(r'0[xX][0-9A-Fa-f]+', rva_text):
            raise ValueError('[{}]: неверный формат rva'.format(section))
        rva = int(rva_text, 16)
        if rva < 0 or rva > 0xFFFFFFFF:
            raise ValueError('[{}]: RVA выходит за пределы допустимого диапазона'.format(section))
        if not isinstance(sig_text, str) or not sig_text.strip():
            raise ValueError('[{}]: поле sig должно содержать сигнатуру'.format(section))
        parts = sig_text.split()
        if not all(_SIG_PART.fullmatch(part) for part in parts):
            raise ValueError('[{}]: сигнатура содержит некорректные байты'.format(section))
        records.append({
            'section': str(section), 'name': name, 'old_rva': rva,
            'old_rva_text': '0x{:X}'.format(rva),
            'signature': sig_text, 'signature_bytes': len(parts),
            'signature_wildcards': sum(part == '??' for part in parts)
        })
    return records


def _candidate_reference_base(functions, old_rvas):
    """Guess Ghidra's reference image-base via 16 MiB boundary buckets.

    Includes a coverage test, so a plausible-looking but incorrect base is not
    silently accepted. Override manually for unusual PE image layouts.
    """
    known = set(old_rvas)
    addresses = set()
    for f in functions:
        for hit in f.get('matches', []):
            try:
                addresses.add(int(hit['reference_address'], 16))
            except (ValueError, TypeError, KeyError):
                continue
    if not addresses:
        raise ValueError('В BSim JSON отсутствуют адреса эталонных функций.')
    bases = {addr & ~0xFFFFFF for addr in addresses}
    # Keep auto-detection conservative: cases that span a >16 MiB RVA range
    # should use the explicit --ref-base switch.
    if any(rva >= 0x1000000 for rva in known):
        raise ValueError('Невозможно надёжно определить базу: один из эталонных RVA >= 16 МиБ. '
                         'Укажи базу вручную: --ref-base 0x...')
    ranked = sorted(((sum(1 for rva in known if base+rva in addresses), base)
                     for base in bases), reverse=True)
    covered, base = ranked[0]
    if covered == 0:
        raise ValueError('BSim не содержит совпадений с RVA эталонного TOML. '
                         'Возможно, использована другая DLL или H2-база. '
                         'Попробуй задать --ref-base 0x...')
    return base, covered


def _write_csv(path, header, records):
    with Path(path).open('w', newline='', encoding='utf-8-sig') as f:
        writer = csv.DictWriter(f, fieldnames=header, extrasaction='ignore')
        writer.writeheader()
        writer.writerows(records)


def build_reference_audit(bsim_json, template_toml, output_dir, reference_base=None,
                          expected_reference_md5=None):
    """Produce an audit and an explicitly unverified RVA candidate report."""
    refs = parse_reference(template_toml)
    out = report_root(output_dir).expanduser().resolve()
    out.mkdir(parents=True, exist_ok=True)
    with Path(bsim_json).open('r', encoding='utf-8') as f:
        data = json.load(f)
    if data.get('status') != 'ok' or not isinstance(data.get('functions'), list):
        raise ValueError('Неверный bsim_results.json: требуется status=ok и массив functions.')
    # If a known reference executable was supplied, NEVER match an address from
    # a different executable in the H2 database. Offline JSON-only audits have
    # no trusted executable identity and remain explicitly unverified.
    rejected_hits = 0
    if expected_reference_md5 is not None:
        md5 = str(expected_reference_md5).lower()
        if not re.fullmatch(r'[0-9a-f]{32}', md5):
            raise ValueError('Ожидался MD5 известной DLL в формате 32 hex символов.')
        filtered = []
        for func in data['functions']:
            if not isinstance(func, dict):
                continue
            matches = func.get('matches', [])
            accepted = [hit for hit in matches if (hit.get('reference_md5') or '').lower() == md5]
            rejected_hits += len(matches) - len(accepted)
            filtered.append({**func, 'matches': accepted})
        data['functions'] = filtered
        if not any(f['matches'] for f in filtered):
            raise ValueError('BSim не содержит совпадений с MD5 известной DLL. '
                             'Нужна база, в которую импортирована именно выбранная эталонная DLL.')
    old_rvas = {r['old_rva'] for r in refs}
    if reference_base is None:
        base, base_coverage = _candidate_reference_base(data['functions'], old_rvas)
        base_source = 'auto'
    else:
        base = int(reference_base, 0) if isinstance(reference_base, str) else int(reference_base)
        if base < 0:
            raise ValueError('База образа не может быть отрицательной.')
        base_coverage = None
        base_source = 'manual'

    # Build a narrow lookup to avoid exporting 58k functions and large RVA lists.
    # A duplicate old RVA deliberately shares the same per-address statistics.
    selected_addresses = {base + rva: rva for rva in old_rvas}
    matched = defaultdict(list)
    reference_executables = Counter()
    for func in data['functions']:
        for hit in func.get('matches', []):
            try:
                rva = selected_addresses.get(int(hit['reference_address'], 16))
            except (TypeError, ValueError, KeyError):
                continue
            if rva is None:
                continue
            try:
                similarity = float(hit['similarity'])
                confidence = float(hit['confidence'])
            except (ValueError, TypeError, KeyError):
                continue
            # The queried function is in the target/new image. The hit is
            # the known/reference function in BSim. Never invert the mapping.
            target_text = func.get('rva')
            if not isinstance(target_text, str) or not re.fullmatch(r'0[xX][0-9A-Fa-f]+', target_text):
                continue
            target_rva = int(target_text, 16)
            if target_rva < 0 or target_rva > 0xFFFFFFFF:
                continue
            matched[rva].append({
                'target_rva': target_rva,
                'target_name': func.get('name', ''),
                'similarity': similarity,
                'confidence': confidence,
                'reference_md5': hit.get('reference_md5', ''),
                'reference_executable': hit.get('reference_executable', '')
            })
            reference_executables[(hit.get('reference_executable') or '',
                                   hit.get('reference_md5') or '')] += 1

    grouped = defaultdict(list)
    for ref in refs:
        grouped[ref['old_rva']].append(ref)
    # De-duplicate identical target RVAs and keep strongest recorded scores.
    # Aliases of one reference RVA share candidates, intentionally.
    unique_by_rva = {}
    for old_rva, observations in matched.items():
        unique = {}
        for candidate in observations:
            k = candidate['target_rva']
            rank = (candidate['similarity'], candidate['confidence'])
            if k not in unique or rank > (unique[k]['similarity'], unique[k]['confidence']):
                unique[k] = candidate
        unique_by_rva[old_rva] = sorted(unique.values(), key=lambda x: (
            -x['similarity'], -x['confidence'], x['target_rva']))

    report = []
    candidates_report = []
    top_report = []
    for ref in refs:
        aliases = grouped[ref['old_rva']]
        candidates = unique_by_rva.get(ref['old_rva'], [])
        ranks = [(x['similarity'], x['confidence']) for x in candidates]
        distinct_sig = len({a['signature'] for a in aliases})
        if not ranks:
            status = 'NO_BSIM_HIT'
        elif len(ranks) == 1:
            status = 'SINGLE_HIT_REVIEW'
        elif abs(ranks[0][0] - ranks[1][0]) < 1e-7 and abs(ranks[0][1] - ranks[1][1]) < 1e-7:
            status = 'AMBIGUOUS_EQUAL_SCORES'
        else:
            status = 'MULTIPLE_HITS_REVIEW'
        top_ties = (sum(1 for score in ranks if
                        abs(score[0]-ranks[0][0]) < 1e-7 and
                        abs(score[1]-ranks[0][1]) < 1e-7) if ranks else 0)
        # Include ALL returned BSim alternatives, not just the highest score.
        for idx, cand in enumerate(candidates, 1):
            candidates_report.append({
                'section': ref['section'], 'name': ref['name'],
                'reference_rva': ref['old_rva_text'],
                'target_rva': '0x{:X}'.format(cand['target_rva']),
                'rank': idx, 'similarity': round(cand['similarity'], 8),
                'confidence': round(cand['confidence'], 4),
                'total_candidates': len(candidates), 'top_score_ties': top_ties,
                'review_status': status, 'shared_reference_rva': len(aliases) > 1,
                'target_function_name': cand['target_name'],
                'review_required': 'YES'
            })
        # A one-row-per-TOML overview; tied results stay intentionally blank.
        safe_best = candidates[0] if candidates and top_ties == 1 else None
        top_report.append({
            'section': ref['section'], 'name': ref['name'],
            'reference_rva': ref['old_rva_text'],
            'top_candidate_rva': '0x{:X}'.format(safe_best['target_rva']) if safe_best else '',
            'candidate_count': len(candidates), 'top_score_ties': top_ties,
            'best_similarity': round(ranks[0][0], 8) if ranks else '',
            'best_confidence': round(ranks[0][1], 4) if ranks else '',
            'status': status, 'review_required': 'YES'
        })
        report.append({
            'section': ref['section'], 'name': ref['name'],
            'reference_rva': ref['old_rva_text'],
            'signature_bytes': ref['signature_bytes'],
            'signature_wildcards': ref['signature_wildcards'],
            'shared_reference_rva': len(aliases) > 1,
            'aliases': '; '.join(a['name'] for a in aliases if a['name'] != ref['name']),
            'alias_signatures_differ': distinct_sig > 1,
            'bsim_hit_count': len(ranks),
            'best_similarity': round(ranks[0][0], 6) if ranks else None,
            'best_confidence': round(ranks[0][1], 3) if ranks else None,
            'top_score_ties': top_ties,
            'status': status,
        })
    header = ['section','name','reference_rva','signature_bytes','signature_wildcards',
              'shared_reference_rva','aliases','alias_signatures_differ',
              'bsim_hit_count','best_similarity','best_confidence',
              'top_score_ties','status']
    _write_csv(out/'toml_audit.csv', header, report)
    _write_csv(out/'rva_candidates_review.csv', [
        'section','name','reference_rva','target_rva','rank','similarity',
        'confidence','total_candidates','top_score_ties','review_status',
        'shared_reference_rva','target_function_name','review_required'],
        candidates_report)
    _write_csv(out/'rva_top_review.csv', [
        'section','name','reference_rva','top_candidate_rva','candidate_count',
        'top_score_ties','best_similarity','best_confidence','status',
        'review_required'], top_report)
    # Keep JSON small: only reference-level diagnostics, not all 58k functions.
    with (out/'toml_audit.json').open('w', encoding='utf-8') as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    states = Counter(r['status'] for r in report)
    summary = {
        'mode': 'reference_toml_audit',
        'reference_entries': len(refs),
        'reference_unique_rvas': len(old_rvas),
        'reference_alias_groups': sum(len(v)>1 for v in grouped.values()),
        'bsim_hit_entries': sum(r['bsim_hit_count']>0 for r in report),
        'bsim_no_hit_entries': sum(r['bsim_hit_count']==0 for r in report),
        'status_counts': dict(states),
        'reference_image_base': '0x{:X}'.format(base),
        'reference_image_base_source': base_source,
        'reference_md5_checked': expected_reference_md5 is not None,
        'reference_md5_filtered_hits': rejected_hits,
        'reference_image_base_auto_coverage': base_coverage,
        'reference_executable_md5_counts': [{'executable': k[0], 'md5': k[1], 'hits': count}
                                            for k,count in reference_executables.most_common()],
        'bsim_functions_in_target': len(data['functions']),
        'target_input_file': data.get('input', ''),
        'candidate_rows_exported': len(candidates_report),
        'candidate_export': 'rva_candidates_review.csv',
        'top_candidate_export': 'rva_top_review.csv',
        'warning': ('Новые RVA являются НЕПРОВЕРЕННЫМИ кандидатами BSim, а не готовой конфигурацией. '
                    'Совпадение не доказывает идентичность, ABI и безопасность вызова.')
    }
    with (out/'summary.json').open('w', encoding='utf-8') as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)
    return summary


if __name__ == '__main__':
    import argparse
    cli = argparse.ArgumentParser(description='Read-only quality audit of a TOML reference against BSim JSON')
    cli.add_argument('--reference', required=True)
    cli.add_argument('--bsim-json', required=True)
    cli.add_argument('--out', required=True)
    cli.add_argument('--ref-base')
    a = cli.parse_args()
    print(json.dumps(build_reference_audit(a.bsim_json, a.reference, a.out, a.ref_base),
                     indent=2, ensure_ascii=False))
