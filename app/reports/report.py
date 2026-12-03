"""Conservative reports about candidate matches from an existing H2 BSim database."""
import csv
import json
from pathlib import Path
from app.reports.report_layout import report_root


def save_csv(path, fields, records):
    with Path(path).open('w', encoding='utf-8-sig', newline='') as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction='ignore')
        w.writeheader()
        w.writerows(records)


def build_reports(query_json, output_dir):
    with open(query_json, encoding='utf-8') as f:
        data = json.load(f)
    if data.get('status') != 'ok' or not isinstance(data.get('functions'), list):
        raise ValueError('Invalid BSim query results')
    out = report_root(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    all_rows, overview = [], []
    with_hits = 0
    ambiguous = 0
    for func in data['functions']:
        hits = func['matches']
        if hits:
            with_hits += 1
        if len(hits) > 1:
            ambiguous += 1
        for rank, hit in enumerate(hits, 1):
            all_rows.append({
                'new_name': func['name'], 'new_rva': func['rva'],
                'candidate_rank': rank, 'reference_name': hit['reference_name'],
                'reference_address': hit['reference_address'],
                'reference_executable': hit['reference_executable'],
                'reference_md5': hit['reference_md5'],
                'similarity': hit['similarity'], 'confidence': hit['confidence'],
                'review_required': 'yes',
            })
        overview.append({
            'new_name': func['name'], 'new_rva': func['rva'],
            'matches': len(hits),
            'best_similarity': hits[0]['similarity'] if hits else '',
            'best_confidence': hits[0]['confidence'] if hits else '',
            'top_reference_name': hits[0]['reference_name'] if hits else '',
            'top_reference_executable': hits[0]['reference_executable'] if hits else '',
            'status': ('needs_review' if hits else 'no_match')
        })
    save_csv(out / 'bsim_candidates.csv', ['new_name','new_rva','candidate_rank',
        'reference_name','reference_address','reference_executable','reference_md5',
        'similarity','confidence','review_required'], all_rows)
    save_csv(out / 'function_overview.csv', ['new_name','new_rva','matches',
        'best_similarity','best_confidence','top_reference_name',
        'top_reference_executable','status'], overview)
    summary = {
        'functions_in_new_dll': len(overview),
        'functions_with_candidates': with_hits,
        'functions_with_multiple_candidates': ambiguous,
        'functions_without_candidates': len(overview)-with_hits,
        'candidate_rows': len(all_rows),
        'bsim_database': data.get('bsim_database'),
        'warning': ('BSim similarity is not proof of function identity or ABI compatibility. '
                    'All matches require review; no hooking configuration is generated.')
    }
    with (out / 'summary.json').open('w', encoding='utf-8') as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)
    return summary


def selftest():
    import tempfile
    test = {'status':'ok','functions':[
        {'name':'F','rva':'0x100','matches':[
            {'reference_name':'G','reference_address':'0x200','reference_executable':'test.dll',
             'reference_md5':'123','similarity':0.93,'confidence':4.1}]},
        {'name':'X','rva':'0x200','matches':[]}]}
    with tempfile.TemporaryDirectory() as d:
        src = Path(d)/'result.json'
        src.write_text(json.dumps(test), encoding='utf-8')
        r = build_reports(src, d)
        assert r['functions_with_candidates'] == 1
        assert r['functions_without_candidates'] == 1
        assert (Path(d)/'bsim_candidates.csv').exists()
    return 'PASS'

if __name__ == '__main__':
    print(selftest())
