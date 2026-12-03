"""Regression tests for diagnostic-only global spatial consistency v0.10.7."""
import csv
import json
import tempfile
import unittest
from pathlib import Path

from app.analysis.global_consistency import _hungarian_max, evaluate, write_review


class GlobalConsistencyTests(unittest.TestCase):
    def setUp(self):
        self.pair={'known_sha256':'a'*64,'target_sha256':'b'*64}
        self.adaptive={'pair_identity':self.pair,'items':[
            {'section':'ANCHOR','name':'anchor','reference_rva':'0x1000',
             'preferred_rva':'0x2000','decision':'EXISTING_LOCAL_REVIEW'},
            {'section':'ANCHOR2','name':'anchor2','reference_rva':'0x1100',
             'preferred_rva':'0x2100','decision':'EXISTING_LOCAL_REVIEW'},
            {'section':'B','name':'second','reference_rva':'0x1300',
             'preferred_rva':None,'decision':'NO_PROPOSAL'},
            {'section':'A','name':'first','reference_rva':'0x1200',
             'preferred_rva':None,'decision':'NO_PROPOSAL'},
            {'section':'D','name':'IClientRemoteStorage::Dispatch','reference_rva':'0x1450',
             'preferred_rva':'0x2450','decision':'EXISTING_LOCAL_REVIEW'},
        ]}
        self.joint={'pair_identity':self.pair,
          'summary':{'excluded_interior_sections':['D']},'items':[
            {'names':['anchor'],'sections':['ANCHOR'],'source_rva':'0x1000',
             'decision':'BASELINE_PRESERVED','baseline_proposals':['0x2000'],
             'candidate_count':0,'ranked_candidates':[]},
            {'names':['anchor2'],'sections':['ANCHOR2'],'source_rva':'0x1100',
             'decision':'BASELINE_PRESERVED','baseline_proposals':['0x2100'],
             'candidate_count':0,'ranked_candidates':[]},
            {'names':['first'],'sections':['A'],'source_rva':'0x1200',
             'decision':'AMBIGUOUS_CANDIDATES','candidate_count':2,
             'ranked_candidates':[self.c('0x2200',16),self.c('0x3300',16)]},
            {'names':['second'],'sections':['B'],'source_rva':'0x1300',
             'decision':'AMBIGUOUS_CANDIDATES','candidate_count':2,
             'ranked_candidates':[self.c('0x2300',16),self.c('0x3400',16)]},
        ]}

    @staticmethod
    def c(rva,score,**kwargs):
        return {'rva':rva,'score':score,'rare_strings':0,'anchor_matched':0,
                'normalized_match':False,'semantic_match':False,**kwargs}

    def by_name(self,report):
        return {x['names'][0]:x for x in report['items']}

    def test_layout_does_not_make_unverified_pair_ground_truth(self):
        # Both 0x2200/2300 and 0x3300/3400 preserve exactly 0x100.
        result=evaluate(self.joint,self.adaptive)
        rows=self.by_name(result)
        a=rows['first']
        self.assertEqual(a['top_candidates'][0]['anchor_votes'],2)
        self.assertEqual(a['top_candidates'][0]['anchor_left'],2)
        self.assertEqual(a['top_candidates'][0]['layout_bonus'],4)
        self.assertIn(a['decision'],('GLOBAL_AMBIGUOUS_REVIEW','GLOBAL_CONTEXT_LEAD_REVIEW'))
        self.assertTrue(result['summary']['previous_proposals_unchanged'])
        self.assertEqual(result['summary']['excluded_sections'],['D'])
        self.assertFalse(any(c['pair_bonus']>0 for x in result['items'] for c in x['top_candidates']))
        self.assertTrue(any(c['pair_layout'] for x in result['items'] for c in x['top_candidates']))

    def test_collision_free_matching_and_no_duplicate_assigned_destinations(self):
        # The highest local score for both groups is the same RVA, but a
        # second-choice target is available for one of them.
        a=self.joint['items'][2]
        b=self.joint['items'][3]
        a['ranked_candidates']=[self.c('0x4400',40),self.c('0x4410',36)]
        b['ranked_candidates']=[self.c('0x4400',39),self.c('0x4420',3)]
        result=evaluate(self.joint,self.adaptive)
        rows=self.by_name(result)
        assigned=[v['global_scenario_rva'] for v in rows.values()]
        self.assertEqual(len(assigned),len(set(assigned)))
        self.assertIn('0x4400',assigned)
        self.assertNotIn('0x2000',assigned)
        self.assertNotIn('0x2100',assigned)

    def test_assignment_objective_exact_and_alternative_margin(self):
        # Exact weighted bipartite optimal choice; forbidden alternatives
        # must be tested globally, not from local score gaps.
        rows=[{'weights':{10:100,20:99}}, {'weights':{10:100,20:1}}]
        chosen,objective=_hungarian_max(rows,set())
        self.assertEqual(chosen,[20,10]);self.assertEqual(objective,199)
        alternative,alt_objective=_hungarian_max(rows,set(),blocked={(1,10)})
        self.assertEqual(alt_objective,101)
        self.assertNotEqual(chosen,alternative)

    def test_equal_code_tie_is_reported_not_promoted(self):
        self.joint['items'][2]['ranked_candidates']=[self.c('0x5000',12),self.c('0x6000',12)]
        self.joint['items'][3]['ranked_candidates']=[self.c('0x7000',12),self.c('0x8000',12)]
        result=evaluate(self.joint,self.adaptive)
        for item in result['items']:
            self.assertEqual(item['global_margin'],0.0)
            self.assertEqual(item['decision'],'GLOBAL_AMBIGUOUS_REVIEW')

    def test_no_promoted_conflicting_baseline_claim(self):
        self.joint['items'][2]['ranked_candidates']=[self.c('0x2000',100),self.c('0x4000',10)]
        self.joint['items'][3]['ranked_candidates']=[self.c('0x2000',100),self.c('0x4300',10)]
        r=evaluate(self.joint,self.adaptive)
        self.assertTrue(all(x['global_scenario_rva']!='0x2000' for x in r['items']))
        self.assertTrue(all('BASELINE_TARGET_CONFLICT_IN_POOL' in x['warnings'] for x in r['items']))

    def test_alias_group_and_sparse_candidates_do_not_force_proof(self):
        self.joint['items'][2]['sections']=['A','A_ALIAS']
        self.joint['items'][2]['names']=['first','first_alias']
        self.joint['items'][2]['ranked_candidates']=[self.c('0x5500',25)]
        self.joint['items'][2]['candidate_count']=1
        self.joint['items'][3]['ranked_candidates']=[]
        self.joint['items'][3]['candidate_count']=0
        r=evaluate(self.joint,self.adaptive)
        rows=self.by_name(r)
        self.assertEqual(rows['first']['decision'],'SINGLE_CANDIDATE_REVIEW')
        self.assertEqual(rows['first']['sections'],['A','A_ALIAS'])
        self.assertEqual(rows['second']['decision'],'UNASSIGNED_REVIEW')

    def test_truncated_candidates_dont_claim_unique_pair(self):
        # Only one pair among retained candidates, but source reports there
        # are unseen candidates. Thus no uniqueness bonus is legitimate.
        self.joint['items'][2]['ranked_candidates']=[self.c('0x5000',10)]
        self.joint['items'][2]['candidate_count']=101
        self.joint['items'][3]['ranked_candidates']=[self.c('0x5100',10)]
        self.joint['items'][3]['candidate_count']=102
        r=evaluate(self.joint,self.adaptive)
        a=self.by_name(r)['first']
        self.assertEqual(a['top_candidates'][0]['pair_bonus'],0)
        self.assertFalse(a['top_candidates'][0]['pair_layout'][0]['pair_is_unique_among_retained'])
        self.assertIn('CANDIDATE_LIST_TRUNCATED',a['warnings'])

    def test_mismatched_pair_rejected(self):
        self.adaptive['pair_identity']={'known_sha256':'x'*64}
        with self.assertRaisesRegex(ValueError,'different DLL pairs'):
            evaluate(self.joint,self.adaptive)

    def test_outputs_include_pair_identity_and_csv(self):
        data=evaluate(self.joint,self.adaptive)
        with tempfile.TemporaryDirectory() as folder:
            stats=write_review(folder,data)
            self.assertEqual(stats['status'],'ok')
            with (Path(folder)/'global_consistency_candidates.csv').open(
                    encoding='utf-8-sig',newline='') as fp:
                rows=list(csv.DictReader(fp))
            self.assertTrue(rows)
            self.assertEqual(json.loads((Path(folder)/'global_consistency_review.json').read_text())['pair_identity'],self.pair)
            self.assertTrue(any(x['candidate_rva']=='0x2200' for x in rows))


if __name__=='__main__':unittest.main()
