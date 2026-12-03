"""Strictly identified BSim evidence for the two-binary diagnostic report.

No BSim score is interpreted as probability or allowed to change an RVA/ABI.
"""
from collections import Counter, defaultdict
import json
from pathlib import Path


def load_bsim_json(path, known_md5, target_md5, known_image_base):
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    if data.get('status') != 'ok' or not isinstance(data.get('functions'), list):
        raise ValueError('BSim JSON: нужен status=ok и functions[]')
    # Old JSON exports did not include the identity of the queried DLL.
    # Reject instead of silently accepting a possible wrong target DLL.
    if (data.get('target_md5') or '').lower() != target_md5.lower():
        raise ValueError('BSim JSON не привязан к исследуемой DLL: target_md5 отсутствует или не совпадает. '
                         'Создай новый JSON через QueryBSimInventory.py v0.9.1.')
    mappings = defaultdict(dict)
    rejected = 0
    matched = 0
    for f in data['functions']:
        try:
            target_rva = int(f['rva'], 16)
        except (TypeError, KeyError, ValueError):
            continue
        for hit in f.get('matches', ()):
            if (hit.get('reference_md5') or '').lower() != known_md5.lower():
                rejected += 1
                continue
            try:
                source_rva = int(hit['reference_address'], 16) - known_image_base
                sim = float(hit['similarity'])
                conf = float(hit['confidence'])
                if not (0 <= source_rva <= 0xffffffff and 0 <= target_rva <= 0xffffffff
                        and 0 <= sim <= 1 and conf == conf):
                    raise ValueError('invalid numeric values')
            except (TypeError, KeyError, ValueError):
                rejected += 1
                continue
            old = mappings[source_rva].get(target_rva)
            if old is None or (sim, conf) > (old['similarity'], old['confidence']):
                mappings[source_rva][target_rva] = {'similarity': sim, 'confidence': conf}
            matched += 1
    if not matched:
        raise ValueError('BSim не нашёл ни одного совпадения с MD5 выбранной эталонной DLL.')
    return mappings, {'accepted_hits': matched, 'rejected_hits': rejected,
                      'known_md5': known_md5.lower(), 'target_md5': target_md5.lower(),
                      'database': data.get('bsim_database'), 'source': str(Path(path).resolve())}


def annotate_bsim(evidence, mappings, metrics):
    states = Counter()
    for item in evidence['items']:
        item['bsim_matches'] = []
        item['bsim_status'] = 'UNAVAILABLE'
        for c in item['candidates']:
            c['bsim_similarity'] = None
            c['bsim_confidence'] = None
        if item['location_status'] != 'FUNCTION_START':
            item['bsim_status'] = 'INTERIOR_OR_UNKNOWN_NOT_TRANSFERABLE'
        elif item['signature_check'] != 'SIGNATURE_MATCH' or len(item['source_owners']) != 1:
            item['bsim_status'] = 'SOURCE_NOT_VERIFIED'
        else:
            matches = mappings.get(int(item['reference_rva'], 0), {})
            item['bsim_matches'] = [dict(target_function_rva='0x{:X}'.format(rva), **v)
                                    for rva, v in sorted(matches.items(),
                                        key=lambda p: (-p[1]['similarity'], -p[1]['confidence'], p[0]))]
            for c in item['candidates']:
                v = matches.get(int(c['target_function_rva'], 0))
                if v:
                    c['bsim_similarity'] = v['similarity']
                    c['bsim_confidence'] = v['confidence']
            if matches:
                top = int(item['candidates'][0]['target_function_rva'], 0) if item['candidates'] else None
                own_set = {int(c['target_function_rva'], 0) for c in item['candidates']}
                if top in matches and len(matches) == 1:
                    item['bsim_status'] = 'AGREES_WITH_TOP_REVIEW'
                elif top in matches:
                    item['bsim_status'] = 'TOP_INCLUDED_WITH_ALTERNATIVES'
                elif own_set & matches.keys():
                    item['bsim_status'] = 'OTHER_CANDIDATE_SUPPORTED'
                else:
                    item['bsim_status'] = 'OUTSIDE_OWN_CANDIDATES'
            # Absence of a BSim hit is NOT a disagreement or evidence of absence.
        states[item['bsim_status']] += 1
    evidence['bsim_summary'] = {**metrics, 'by_bsim_status': dict(states),
                                'warning': 'BSim similarity/confidence are not probabilities of equivalence.'}
    evidence['evidence_schema'] = max(evidence.get('evidence_schema', 0), 5)
    return evidence


def load_selected_bsim_json(path, known_md5, target_md5):
    """Read the automatic BSim query (known TOML functions -> target H2 database).

    All fields are untrusted until both binary identities have been validated.
    Empty query matches are a valid diagnostic outcome.
    """
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    if data.get('status') != 'ok' or data.get('schema') != 'bsim_selected_v1':
        raise ValueError('Неизвестный формат автоматического BSim JSON')
    if (data.get('source_md5') or '').lower() != known_md5.lower():
        raise ValueError('BSim known/source MD5 не совпадает')
    if (data.get('target_md5') or '').lower() != target_md5.lower():
        raise ValueError('BSim target MD5 не совпадает')
    if not isinstance(data.get('functions'), list):
        raise ValueError('Нужен массив BSim functions')
    mappings = defaultdict(dict)
    accepted = rejected = 0
    for f in data['functions']:
        try:
            source_rva = int(f['source_rva'], 0)
            if not 0 <= source_rva <= 0xffffffff:
                raise ValueError()
            matches = f['matches']
            if not isinstance(matches, list):
                raise ValueError()
        except (ValueError, KeyError, TypeError):
            rejected += 1
            continue
        for match in matches:
            try:
                if (match.get('target_md5') or '').lower() != target_md5.lower():
                    raise ValueError()
                target_rva = int(match['target_rva'], 0)
                similarity, confidence = float(match['similarity']), float(match['confidence'])
                if not (0 <= target_rva <= 0xffffffff and 0 <= similarity <= 1 and
                        abs(confidence) != float('inf') and confidence == confidence):
                    raise ValueError()
            except (ValueError, KeyError, TypeError):
                rejected += 1
                continue
            item = {'similarity': similarity, 'confidence': confidence}
            previous = mappings[source_rva].get(target_rva)
            if previous is None or (similarity, confidence) > (previous['similarity'], previous['confidence']):
                mappings[source_rva][target_rva] = item
            accepted += 1
    return mappings, {
        'accepted_hits': accepted, 'rejected_hits': rejected,
        'known_md5': known_md5.lower(), 'target_md5': target_md5.lower(),
        'queried_source_functions': len(data['functions']),
        'not_function_start': data.get('not_function_start', []),
        'source': str(Path(path).resolve()),
    }
