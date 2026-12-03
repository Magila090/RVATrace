"""Deterministic tests for v0.10.10 positional review, no Ghidra dependency."""
import json
import tempfile
import unittest
from pathlib import Path

from app.analysis.positional_verification import (_methods, _source_pool, _evaluate_pair,
                                     evaluate_positional, run_positional_report)


SRC_RUN='0x10000'
GOOD='0x20000'
ALT='0x30000'


def record(i, aligned=True, conflict=False, target_base=0x80000, vt=True):
    src=f'0x{0x40000+i*16:X}'
    target=f'0x{target_base+i*16:X}'
    methods={'semantic_sha256':{'target_rva':target,'same_relative':aligned}}
    if vt:
        methods['vt']={'target_rva':target,'same_relative':aligned}
    if conflict:
        methods['vt']={'target_rva':f'0x{0x90000+i*16:X}','same_relative':True}
    return {'source_rva':src,'methods':methods,'conflict':conflict}


def pair(start=GOOD, matches=20, aligned=True, index=5, target_index=None,
         conflict_at=None, repeat=False):
    details=[record(i,aligned=aligned,conflict=(i==conflict_at)) for i in range(matches)]
    if repeat:
        details=details[:1]*100
    return {'source_run_start_rva':SRC_RUN,'target_run_start_rva':start,
            'source_center_index':index,'target_center_index':index if target_index is None else target_index,
            'source_slots':40,'target_slots':40,'exact_owner_matches_for_run':0,
            'unique_match_details':details}


def family(one=None, two=None, with_other=False):
    a={'source_rva':'0x5000','names':['FunctionA'],
       'candidates':[{'target_rva':'0x7000','run_comparisons':[one or pair()]},
                     {'target_rva':'0x7010','run_comparisons':[two or pair(ALT,matches=0)]}]}
    # no name-based hard coding; source hashes belong to actual run matches.
    items=[a]
    if with_other:
        items.append({'source_rva':'0x5010','names':['FunctionB'],
                      'candidates':[{'target_rva':'0x7000',
                                     'run_comparisons':[one or pair()]}]})
    return {'schema':1,'pair_identity':{'known_sha256':'a'*64,'target_sha256':'b'*64},
            'items':items}


class PositionTests(unittest.TestCase):
    def test_five_review_leads_are_not_automatic_approvals(self):
        result=evaluate_positional(family())
        e=result['items'][0]
        self.assertEqual('POSITIONAL_LEAD_REVIEW',e['status'])
        self.assertEqual('0x7000',e['leader_for_review'])
        self.assertGreaterEqual(e['best_pair']['heldout_methods'],4)
        self.assertGreaterEqual(e['best_pair']['heldout_vt'],1)
        self.assertIn('No RVA selection',result['warning'])

    def test_pools_are_stable_with_candidate_reordering(self):
        a=family()
        b=family()
        b['items'][0]['candidates'].reverse()
        self.assertEqual(_source_pool({'candidates':a['items'][0]['candidates']}),
                         _source_pool({'candidates':b['items'][0]['candidates']}))
        self.assertEqual(evaluate_positional(a)['items'][0]['leader_for_review'],
                         evaluate_positional(b)['items'][0]['leader_for_review'])

    def test_holdout_is_required_not_just_training(self):
        result=evaluate_positional(family(one=pair(matches=7)))
        self.assertIsNone(result['items'][0]['leader_for_review'])

    def test_repeated_source_pointer_is_one_method(self):
        m, bad=_methods(pair(repeat=True))
        self.assertEqual(len(m),1)
        self.assertFalse(bad)
        out=evaluate_positional(family(one=pair(repeat=True)))
        self.assertIsNone(out['items'][0]['leader_for_review'])

    def test_conflicting_source_method_is_not_proof(self):
        m,bad=_methods(pair(matches=20,conflict_at=1))
        self.assertEqual(19,len(m))
        self.assertEqual(1,len(bad))
        out=evaluate_positional(family(one=pair(matches=20,conflict_at=1)))
        self.assertIsNone(out['items'][0]['leader_for_review'])
        self.assertEqual('CONFLICTING_METHOD_IDENTITIES',out['items'][0]['status'])

    def test_duplicate_target_mapping_does_not_count_twice(self):
        p=pair(matches=20)
        p['unique_match_details'][1]['methods']['vt']['target_rva']=p['unique_match_details'][0]['methods']['vt']['target_rva']
        p['unique_match_details'][1]['methods']['semantic_sha256']['target_rva']=p['unique_match_details'][0]['methods']['vt']['target_rva']
        m,bad=_methods(p)
        self.assertEqual(len(bad),2)
        self.assertEqual(len(m),18)

    def test_identity_requires_correct_target_index(self):
        out=evaluate_positional(family(one=pair(target_index=6)))
        self.assertIsNone(out['items'][0]['leader_for_review'])

    def test_competing_candidate_cannot_be_ignored(self):
        out=evaluate_positional(family(two=pair(start=ALT,matches=20)))
        self.assertIsNone(out['items'][0]['leader_for_review'])
        self.assertEqual('AMBIGUOUS_POSITIONAL_CANDIDATES',out['items'][0]['status'])

    def test_multiple_groups_same_target_is_conflict(self):
        out=evaluate_positional(family(with_other=True))
        self.assertEqual(0,out['summary']['review_leads'])
        self.assertTrue(all(x['status']=='CROSS_FUNCTION_TARGET_COLLISION' for x in out['items']))

    def test_incomplete_alternatives_not_eliminated(self):
        a=family()
        a['items'][0]['candidates'][1]['run_comparisons']=[]
        out=evaluate_positional(a)
        self.assertEqual('POSITIONAL_LEAD_REVIEW_INCOMPLETE_ALTERNATIVES',out['items'][0]['status'])

    def test_truncated_source_provenance_cannot_promote(self):
        p=pair()
        p['independent_neighbor_sources']=65
        out=evaluate_positional(family(one=p))
        self.assertIsNone(out['items'][0]['leader_for_review'])
        self.assertEqual('TRUNCATED_METHOD_PROVENANCE',out['items'][0]['status'])

    def test_deferred_dispatch_is_never_evaluated(self):
        f=family()
        f['items'][0]['names']=['IClientRemoteStorage::Dispatch']
        self.assertEqual(0,evaluate_positional(f)['summary']['groups'])

    def test_pair_sha_required(self):
        a=family();del a['pair_identity']['known_sha256']
        with self.assertRaises(ValueError):evaluate_positional(a)

    def test_reports_written_and_offline_cli_input(self):
        with tempfile.TemporaryDirectory() as folder:
            src=Path(folder)/'hf2.json';src.write_text(json.dumps(family()),encoding='utf-8')
            results=run_positional_report(folder,src)
            self.assertEqual('ok',results['status'])
            for name in results['files']:
                self.assertTrue((Path(folder)/name).is_file())
            self.assertEqual('a'*64,json.loads((Path(folder)/'positional_review.json').read_text())['pair_identity']['known_sha256'])


if __name__=='__main__':unittest.main()
