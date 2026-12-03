"""Regression: BSim scores are scalar floats, not sequences for str.join."""
import csv
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from app.analysis.comparison_evidence import write_evidence


def run():
    with TemporaryDirectory() as d:
        d = Path(d)
        candidate = {
            'target_function_rva': '0x200',
            'code_evidence': 'SEMANTIC_OPERANDS',
            'context_anchor_agreements': 1,
            'context_anchor_tested': 1,
            'vt_methods': ['Exact Function Instructions Match', 'Exact Function Mnemonics Match'],
            'competing_reference_rvas': ['0x300', '0x400'],
            'bsim_similarity': 0.9529052868,
            'bsim_confidence': 75.0468812,
        }
        data = {'items': [{
            'section': '0xA1', 'name': 'ExampleFunction', 'reference_rva': '0x100',
            'signature_check': 'SIGNATURE_MATCH', 'location_status': 'FUNCTION_START',
            'source_owners': [{'rva': '0x100', 'offset': 0}],
            'alias_names': [], 'candidate_count': 1, 'candidates': [candidate],
            'top_candidate_has_competitors': True,
            'status': 'AMBIGUOUS_REVIEW', 'warning': 'Review required',
            'top_vs_runner_up': ['Only one candidate'],
            'vt_status': 'AGREES_WITH_TOP_REVIEW',
            'vt_matches': [{'target_function_rva': '0x200'}],
            'bsim_status': 'AGREES_WITH_TOP_REVIEW',
            'bsim_matches': [{'target_function_rva': '0x200'}],
        }]}
        write_evidence(d/'evidence_report.json', d/'evidence_report.csv', data)
        with (d/'candidate_comparison.csv').open(encoding='utf-8-sig', newline='') as fh:
            rows = list(csv.DictReader(fh))
        assert len(rows) == 1
        assert rows[0]['bsim_similarity'] == str(candidate['bsim_similarity'])
        assert rows[0]['bsim_confidence'] == str(candidate['bsim_confidence'])
        assert rows[0]['vt_methods'] == '; '.join(candidate['vt_methods'])
        assert rows[0]['competing_reference_rvas'] == '0x300; 0x400'
        assert json.loads((d/'evidence_report.json').read_text(encoding='utf-8'))['items'][0]['name'] == 'ExampleFunction'
    print('PASS v0.9.2 hotfix: numeric BSim scores emitted as scalar CSV fields')

if __name__ == '__main__':
    run()
