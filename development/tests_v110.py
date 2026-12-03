import json
import tempfile
import unittest
from pathlib import Path

from app.analysis.automatic_recovery import (evaluate, discover, _index, _validate_reports,
                                write_reports, resolve_inventories, load_reports,
                                _decision, _groups, _baseline_anchors,
                                compare_external_reference)
from app.core.cache_engine import sha256, atomic_json

PAIR={'known_sha256':'a'*64,'target_sha256':'b'*64}


def record(r, byte, calls=(), strings=(), semantic=None):
    return {'rva':hex(r),'byte_sha256':byte,'semantic_sha256':semantic or byte,
            'normalized_sha256':byte,'mnemonic_sha256':byte,
            'instruction_count':40,'body_bytes':120,'cfg_blocks':3,'cfg_edges':2,
            'call_instructions':len(calls),'branch_instructions':1,
            'terminal_instructions':1,'direct_call_targets':[hex(x) for x in calls],
            'string_reference_tokens':list(strings),
            'reference_features_truncated':False,
            'direct_call_targets_truncated':False}


def fixture():
    baseline={'section':'B','name':'Base','reference_rva':'0x1000',
              'preferred_rva':'0x1100','decision':'EXISTING_LOCAL_REVIEW'}
    pending={'section':'P','name':'Pending','reference_rva':'0x2000',
             'preferred_rva':None,'decision':'NO_PROPOSAL'}
    dispatch={'section':'X','name':'IClientRemoteStorage::Dispatch',
              'reference_rva':'0x3000','preferred_rva':'0x3300'}
    match={'section':'P','matching_candidates':[{'target_function_rva':'0x2200',
            'vt_methods':[],'bsim_similarity':None}]}
    reports={'matching_review.json':{'pair_identity':PAIR,'items':[match]},
             'adaptive_review.json':{'pair_identity':PAIR,'items':[baseline,pending,dispatch]},
             'joint_graph_review.json':{'pair_identity':PAIR,'items':[
                  {'sections':['P'],'best_rva':'0x2200','ranked_candidates':[]}]},
             'analysis_summary.json':{'known':{'sha256':PAIR['known_sha256']},
                                      'target':{'sha256':PAIR['target_sha256']}}}
    known=[record(0x1000,'1'*64),record(0x2000,'2'*64,[0x1000],['S:rare'])]
    target=[record(0x1100,'1'*64),record(0x2200,'2'*64,[0x1100],['S:rare']),
            record(0x2400,'4'*64)]
    return reports,known,target


class AutomaticRecovery110(unittest.TestCase):
    def test_group_baselines_and_dispatch(self):
        reports,_,_=fixture()
        groups,excluded=_groups(reports['adaptive_review.json'])
        self.assertEqual(len(groups),2)
        self.assertEqual(excluded,['X'])
        self.assertEqual(_baseline_anchors(groups,reports),{0x1000:0x1100})

    def test_strong_unique_bytes_and_graph(self):
        reports,k,t=fixture()
        result=evaluate(reports,k,t)
        pending=next(x for x in result['items'] if x['sections']==['P'])
        self.assertEqual(pending['best_rva'],'0x2200')
        self.assertEqual(pending['decision'],'AUTO_SELECTED_STRONG')
        self.assertIn('EXACT_MACHINE_BYTES',pending['top_evidence']['families'])
        self.assertEqual(result['summary']['excluded_dispatch_sections'],['X'])
        self.assertEqual(result['masked_baseline_check']['tested'],1)
        self.assertEqual(result['masked_baseline_check']['agreements'],1)
        self.assertFalse(result['summary']['selected_are_semantically_proven'])

    def test_non_unique_bytes_not_automatically_accepted(self):
        reports,k,t=fixture()
        t.append(record(0x2300,'2'*64,[0x1100],['S:rare']))
        result=evaluate(reports,k,t)
        p=next(x for x in result['items'] if x['sections']==['P'])
        self.assertNotEqual(p['decision'],'AUTO_SELECTED_STRONG')
        self.assertEqual(p['margin'],0)

    def test_report_only_is_safe_and_keeps_prior_lead(self):
        reports,_,_=fixture()
        result=evaluate(reports)
        p=next(x for x in result['items'] if x['sections']==['P'])
        self.assertEqual(p['decision'],'REPORT_ONLY_LEAD')
        self.assertEqual(p['best_rva'],'0x2200')
        self.assertEqual(result['masked_baseline_check']['tested'],0)

    def test_index_search_find_unreported_rare_string(self):
        reports,k,t=fixture()
        found,coverage=discover(0x2000,_index(k),_index(t),{0x1000:0x1100})
        self.assertIn(0x2200,found)
        self.assertEqual(coverage['status'],'COMPLETE')
        self.assertTrue(coverage['scanned_all_target'])

    def test_baseline_collision_is_rejected(self):
        reports,k,t=fixture()
        # Original baseline claims 0x1100, but its code does not match source P.
        t[0]=record(0x1100,'2'*64,[0x1100],['S:rare'])
        t[1]=record(0x2200,'4'*64)
        reports['matching_review.json']['items'][0]['matching_candidates'][0]['target_function_rva']='0x1100'
        result=evaluate(reports,k,t)
        p=next(x for x in result['items'] if x['sections']==['P'])
        self.assertEqual(p['best_rva'],'0x1100')
        self.assertEqual(p['decision'],'COLLISION_WITH_BASELINE')

    def test_alias_conflict_prevents_decision(self):
        reports,k,t=fixture()
        reports['adaptive_review.json']['items'].append({
            'section':'P2','name':'Pending alias','reference_rva':'0x2000',
            'preferred_rva':'0x2400'})
        result=evaluate(reports,k,t)
        p=next(x for x in result['items'] if 'P2' in x['sections'])
        self.assertEqual(p['decision'],'ALIAS_BASELINE_CONFLICT')

    def test_pair_mismatch_is_error(self):
        reports,_,_=fixture()
        reports['joint_graph_review.json']['pair_identity']={'known_sha256':'wrong','target_sha256':'wrong'}
        with self.assertRaises(ValueError):_validate_reports(reports)

    def test_report_writers_without_toml(self):
        reports,k,t=fixture()
        with tempfile.TemporaryDirectory() as tmp:
            write_reports(tmp,evaluate(reports,k,t))
            self.assertTrue((Path(tmp)/'automatic_recovery_review.json').is_file())
            self.assertTrue((Path(tmp)/'automatic_recovery_masked_baselines.csv').is_file())
            self.assertFalse(list(Path(tmp).glob('*.toml')))

    def test_external_reference_checked_only_after_decision(self):
        reports,k,t=fixture()
        result=evaluate(reports,k,t)
        with tempfile.TemporaryDirectory() as tmp:
            f=Path(tmp)/'verified.json'
            f.write_text(json.dumps({'pair_identity':PAIR,
                'verified_sections':{'P':'0x2200'}}))
            evaluation=compare_external_reference(result,f)
            self.assertEqual(evaluation['auto_selected'],1)
            self.assertEqual(evaluation['wrong_auto_selected'],0)
            f.write_text(json.dumps({'pair_identity':PAIR,
                'verified_sections':{'P':'0x9999'}}))
            evaluation=compare_external_reference(result,f)
            self.assertEqual(evaluation['wrong_auto_selected'],1)
            self.assertEqual(result['summary']['auto_selected_strong'],1)
            f.write_text(json.dumps({'pair_identity':{'known_sha256':'wrong'},
                'verified_sections':{'P':'0x2200'}}))
            with self.assertRaises(ValueError):compare_external_reference(result,f)

    def test_missing_explicit_inventory_rejected(self):
        reports,_,_=fixture()
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FileNotFoundError):
                resolve_inventories(tmp,reports,tmp+'/missing.jsonl',tmp+'/missing2.jsonl')

    def test_inventory_manifest_digest_validation(self):
        reports,k,t=fixture()
        with tempfile.TemporaryDirectory() as tmp:
            paths=[]
            for role,rows in [('known',k),('target',t)]:
                file=Path(tmp)/(role+'.jsonl')
                file.write_text(''.join(json.dumps({**r,'inventory_schema':2})+'\n' for r in rows))
                atomic_json(file.with_suffix('.meta.json'),{'complete':True,'inventory_schema':2,
                    'source_binary_sha256':PAIR[role+'_sha256'],'inventory_sha256':sha256(file),
                    'function_count':len(rows)})
                paths.append(file)
            kk,tt,status=resolve_inventories(tmp,reports,*paths)
            self.assertEqual(status['mode'],'FULL_INVENTORY_VERIFIED')
            self.assertEqual(len(kk),2)
            paths[1].write_text(paths[1].read_text()+'{}\n')
            with self.assertRaises(RuntimeError):resolve_inventories(tmp,reports,*paths)

    def test_provenance_excludes_joint_duplicate_votes(self):
        reports,k,t=fixture()
        a=evaluate(reports,k,t)
        pending=next(x for x in a['items'] if x['sections']==['P'])
        score=pending['best_score']
        reports['joint_graph_review.json']['items'][0]['ranked_candidates']=[{'rva':'0x2200','score':100000,'anchor_missing':0}]
        b=evaluate(reports,k,t)
        self.assertEqual(score,next(x for x in b['items'] if x['sections']==['P'])['best_score'])


if __name__=='__main__':unittest.main()
