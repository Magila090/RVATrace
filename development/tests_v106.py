import csv
import tempfile
import unittest
from pathlib import Path

from app.analysis.joint_graph import evaluate, write_review
from app.analysis.structural_recovery import write_review as write_recovery


class JointGraphTests(unittest.TestCase):
    def setUp(self):
        self.pair={'known_sha256':'a'*64,'target_sha256':'b'*64}
        self.known=[
            {'rva':'0x100','direct_call_targets':['0x300']},
            {'rva':'0x200','direct_call_targets':['0x300']},
            {'rva':'0x300','direct_call_targets':['0x100','0x400'],
             'normalized_sha256':'a'*64,'string_reference_tokens':['S:rare']},
            {'rva':'0x400','direct_call_targets':[]},
            {'rva':'0x500','direct_call_targets':[]},
            {'rva':'0x600','direct_call_targets':[]},
        ]
        self.target=[
            {'rva':'0x1100','direct_call_targets':['0x2300']},
            {'rva':'0x1200','direct_call_targets':['0x2300']},
            {'rva':'0x2300','direct_call_targets':['0x1100','0x2400'],
             'normalized_sha256':'a'*64,'string_reference_tokens':['S:rare']},
            {'rva':'0x3300','direct_call_targets':['0x3400']},
            {'rva':'0x2400','direct_call_targets':[]},
            {'rva':'0x3400','direct_call_targets':[]},
        ]
        self.adaptive={'pair_identity':self.pair, 'items':[
            {'section':'A','name':'anchor A','reference_rva':'0x100',
             'decision':'EXISTING_LOCAL_REVIEW','preferred_rva':'0x1100'},
            {'section':'B','name':'anchor B','reference_rva':'0x200',
             'decision':'EXISTING_LOCAL_REVIEW','preferred_rva':'0x1200'},
            {'section':'C','name':'target C','reference_rva':'0x300',
             'decision':'NO_PROPOSAL','preferred_rva':None},
            {'section':'C_ALIAS','name':'alias of C','reference_rva':'0x300',
             'decision':'NO_PROPOSAL','preferred_rva':None},
            {'section':'D','name':'target D','reference_rva':'0x400',
             'decision':'NO_PROPOSAL','preferred_rva':None},
        ]}
        self.match={'pair_identity':self.pair,'items':[
            {'section':'C','matching_candidates':[
                {'target_function_rva':'0x2300'}, {'target_function_rva':'0x3300'}]},
            {'section':'C_ALIAS','matching_candidates':[]},
            {'section':'D','matching_candidates':[
                {'target_function_rva':'0x2400'}, {'target_function_rva':'0x3400'}]}
        ]}
        self.recovery={'pair_identity':self.pair,'items':[]}

    def rows(self,result):
        return {x['sections'][0]:x for x in result['items']}

    def test_preserved_anchors_alias_and_structural_lead(self):
        result=evaluate(self.match,self.adaptive,self.recovery,self.known,self.target)
        rows=self.rows(result)
        self.assertEqual(result['summary']['baseline_groups_preserved'],2)
        self.assertEqual(result['summary']['pending_groups'],2)
        self.assertEqual(rows['C']['sections'],['C','C_ALIAS'])
        self.assertEqual(rows['C']['decision'],'JOINT_CONTEXT_LEAD_REVIEW')
        self.assertEqual(rows['C']['best_rva'],'0x2300')
        top=rows['C']['ranked_candidates'][0]
        self.assertEqual(top['anchor_matched'],2)
        self.assertEqual(top['rare_strings'],1)
        self.assertEqual(top['joint_links'],1)
        self.assertEqual(top['joint_unique_links'],1)
        with tempfile.TemporaryDirectory() as directory:
            info=write_review(directory,result)
            self.assertEqual(info['status'],'ok')
            self.assertTrue((Path(directory)/'joint_graph_candidates.csv').exists())
            with (Path(directory)/'joint_graph_candidates.csv').open(encoding='utf-8-sig',newline='') as fp:
                csv_rows=list(csv.DictReader(fp))
            self.assertEqual(csv_rows[0]['sections'],'C;C_ALIAS')
            self.assertEqual(csv_rows[0]['candidate_rva'],'0x2300')

    def test_identical_candidates_do_not_become_chosen(self):
        # Two target functions share the same calls and source code context.
        self.target[3]={**self.target[2],'rva':'0x3300'}
        self.target[0]['direct_call_targets'].append('0x3300')
        self.target[1]['direct_call_targets'].append('0x3300')
        result=evaluate(self.match,self.adaptive,self.recovery,self.known,self.target)
        row=self.rows(result)['C']
        self.assertEqual(row['decision'],'AMBIGUOUS_CANDIDATES')
        self.assertEqual(row['margin'],0)

    def test_source_dispatch_neither_group_nor_anchor(self):
        self.adaptive['items'].append({'section':'DISPATCH',
            'name':'IClientRemoteStorage::Dispatch','reference_rva':'0x600',
            'preferred_rva':'0x1600','decision':'EXISTING_LOCAL_REVIEW'})
        self.known.append({'rva':'0x600','direct_call_targets':[]})
        self.target.append({'rva':'0x1600','direct_call_targets':[]})
        result=evaluate(self.match,self.adaptive,self.recovery,self.known,self.target)
        self.assertEqual(result['summary']['excluded_interior_sections'],['DISPATCH'])
        self.assertEqual(result['summary']['stable_anchors'],2)
        self.assertEqual(result['summary']['source_groups'],4)

    def test_restore_zero_candidate_from_structural_review(self):
        self.match['items'].append({'section':'F','matching_candidates':[]})
        self.adaptive['items'].append({'section':'F','name':'FlushToDisk',
            'reference_rva':'0x500','preferred_rva':None,'decision':'NO_CANDIDATES'})
        self.recovery['items']=[{'section':'F','candidates':[{'target_rva':'0x3300'}]}]
        result=evaluate(self.match,self.adaptive,self.recovery,self.known,self.target)
        row=self.rows(result)['F']
        self.assertEqual(row['candidate_count'],1)
        self.assertEqual(row['best_rva'],'0x3300')
        self.assertEqual(row['decision'],'CANDIDATES_FOR_REVIEW')
        self.assertIn('STRUCTURAL_RECOVERY',row['ranked_candidates'][0]['source_methods'])
        self.assertEqual(result['summary']['baseline_groups_preserved'],2)

    def test_suspected_location_does_not_become_anchor(self):
        locations={'items':[{'section':'B','interpretation':'SUSPECTED_INTERIOR'}]}
        result=evaluate(self.match,self.adaptive,self.recovery,self.known,self.target,locations)
        self.assertEqual(result['summary']['stable_anchors'],1)
        self.assertEqual(result['summary']['baseline_groups_preserved'],1)

    def test_pair_mismatch_rejected(self):
        self.recovery['pair_identity']={'known_sha256':'x'*64}
        with self.assertRaisesRegex(ValueError,'different DLL pairs'):
            evaluate(self.match,self.adaptive,self.recovery,self.known,self.target)

    def test_alias_disagreement_not_auto_accepted(self):
        for x in self.adaptive['items']:
            if x['section']=='C':x['preferred_rva']='0x2300'
            if x['section']=='C_ALIAS':x['preferred_rva']='0x3300'
        row=self.rows(evaluate(self.match,self.adaptive,self.recovery,self.known,self.target))['C']
        self.assertEqual(row['decision'],'ALIAS_DISAGREEMENT')
        self.assertEqual(row['baseline_proposals'],['0x2300','0x3300'])

    def test_collision_with_existing_claim_is_diagnostic(self):
        self.adaptive['items'][1]['preferred_rva']='0x2300'
        result=evaluate(self.match,self.adaptive,self.recovery,self.known,self.target)
        lead=self.rows(result)['C']['ranked_candidates'][0]
        self.assertIn('0x200',lead['collision_sources'])
        self.assertNotEqual(self.rows(result)['C']['decision'],'JOINT_CONTEXT_LEAD_REVIEW')

    def test_truncated_edges_cannot_prove_negative(self):
        self.known[2]['direct_call_targets_truncated']=True
        top=self.rows(evaluate(self.match,self.adaptive,self.recovery,self.known,self.target))['C']['ranked_candidates'][0]
        self.assertEqual(top['anchor_tested'],0)
        self.assertEqual(top['anchor_missing'],0)

    def test_csv_original_context_fields_are_retained(self):
        with tempfile.TemporaryDirectory() as directory:
            write_recovery(directory,{'summary':{'pending_entries':1},'items':[{
                'section':'S','name':'candidate owner','source_rva':'0x1234',
                'decision':'ALTERNATIVES_FOUND','initial_candidates':0,
                'candidate_count':1,'candidates':[{'target_rva':'0x5678','score':7}]}]})
            with (Path(directory)/'structural_recovery_candidates.csv').open(
                    encoding='utf-8-sig',newline='') as fp:
                row=next(csv.DictReader(fp))
            self.assertEqual(row['section'],'S')
            self.assertEqual(row['name'],'candidate owner')
            self.assertEqual(row['source_rva'],'0x1234')


if __name__=='__main__':
    unittest.main()
