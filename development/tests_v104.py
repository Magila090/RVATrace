"""v0.10.4 boundary auto-inference / target-pair adaptive review regressions."""
import json
import tempfile
import unittest
from pathlib import Path

from app.analysis.auto_location import (infer_locations,load_cached_overrides,persist_manual_overrides,
                           write_location_review)
from app.analysis.adaptive_candidates import evaluate,write_adaptive
from app.reports.rva_export import _pick_proposals,make_review
from tests_v103 import ExportTests
from app.core.cache_engine import sha256


class LocationTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.refs=[{'section':'0xAAAA','name':'alpha','old_rva':0x1000},
                   {'section':'0xBBBB','name':'beta','old_rva':0x1100},
                   {'section':'0xCCCC','name':'gamma','old_rva':0x1200}]
        self.inv=[{'rva':'0x1000','name':'alpha','body_ranges':[['0x1000','0x10ff']]},
                  {'rva':'0x1100','name':'beta','body_ranges':[['0x1100','0x11ff']]},
                  {'rva':'0x1200','name':'gamma','body_ranges':[['0x1200','0x1250']]}]

    def test_detect_non_ghidra_entry_containment(self):
        refs=[{'section':'inside','name':'unknown','old_rva':0x1004}]
        hints,items=infer_locations(refs,self.inv,{})
        self.assertEqual(hints,{'inside':'INSIDE_FUNCTION'})
        self.assertEqual(items[0]['origin'],'GHIDRA_BODY_CONTAINMENT')

    def test_detect_split_with_external_fallthrough_but_not_simple_adjacency(self):
        source='0x1100'
        window={'status':'OK','exact_instruction_start':True,
                'predecessor_owned_by_other_function':True,
                'cross_function_fallthrough':True}
        hints,rows=infer_locations(self.refs,self.inv,{source:window})
        self.assertEqual(hints,{'0xBBBB':'INSIDE_FUNCTION'})
        self.assertEqual(rows[1]['origin'],'GHIDRA_CROSS_FUNCTION_FALLTHROUGH')
        for prop in ('cross_function_fallthrough','predecessor_owned_by_other_function',
                     'exact_instruction_start'):
            false=dict(window);false[prop]=False
            hints,_=infer_locations(self.refs,self.inv,{source:false})
            self.assertFalse(hints,prop)

    def test_source_specific_manual_overrides_are_reused_not_cross_contaminated(self):
        store=self.root/'location_overrides_v1.json'
        expected=persist_manual_overrides(store,'a'*64,self.refs,{'0xBBBB':'INSIDE_FUNCTION'})
        self.assertEqual(expected,{'0xBBBB':'INSIDE_FUNCTION'})
        self.assertEqual(load_cached_overrides(store,'a'*64,self.refs),expected)
        with self.assertRaisesRegex(ValueError,'identity'):
            load_cached_overrides(store,'b'*64,self.refs)
        changed=[{**r,'old_rva':0xFFFF} if r['section']=='0xBBBB' else r for r in self.refs]
        self.assertEqual(load_cached_overrides(store,'a'*64,changed),{})
        hints,rows=infer_locations(self.refs,self.inv,cached_hints=expected)
        self.assertEqual(rows[1]['origin'],'CACHED_USER_OVERRIDE')
        self.assertEqual(hints,expected)

    def test_report_when_exporter_unavailable_is_not_a_false_positive(self):
        hints,stats=write_location_review(self.root,'a'*64,self.refs,self.inv,
                                             exporter_error='Ghidra unavailable')
        self.assertFalse(hints)
        self.assertEqual(stats['interior'],0)
        report=json.loads((self.root/'auto_location_review.json').read_text())
        self.assertEqual(report['export_error'],'Ghidra unavailable')
        self.assertTrue((self.root/'auto_location_summary.csv').is_file())


class AdaptiveTests(unittest.TestCase):
    def setUp(self):
        self.c={'target_function_rva':'0x2200','vt_methods':['Exact Function Instructions Match'],
                'bsim_similarity':1.0,'code_evidence':'NORMALIZED_SHAPE',
                'cfg_agrees':True,'abi_hypothesis_differs':False,
                'context_anchor_agreements':0,'strings_shared':1}
        self.m={'pair_identity':{'known_sha256':'1'*64,'target_sha256':'2'*64},
                'items':[{'section':'0xAA','name':'f','reference_rva':'0x1000',
                          'matching_candidates':[self.c]}]}
        self.l={'items':[{'section':'0xAA','name':'f','reference_rva':'0x1000',
                          'decision':'INSUFFICIENT_LOCAL_EVIDENCE',
                          'local_prediction':{'status':'OFFSET_BOUNDARY',
                             'nearest_left_delta':'+0x1200','nearest_right_delta':'+0x1300'},
                          'interior_hint':False}]}

    def test_unique_strong_vt_bsim_candidate(self):
        out=evaluate(self.m,self.l)
        row=out['items'][0]
        self.assertEqual(row['preferred_rva'],'0x2200')
        self.assertEqual(row['decision'],'CROSS_METHOD_CANDIDATE_REVIEW')
        self.assertTrue(row['provisional_only'])

    def test_indistinguishable_alternatives_abstain(self):
        self.m['items'][0]['matching_candidates']=[self.c,{
            **self.c,'target_function_rva':'0x2300'}]
        row=evaluate(self.m,self.l)['items'][0]
        self.assertEqual(row['decision'],'MULTIPLE_STRONG_ALTERNATIVES')
        self.assertIsNone(row['preferred_rva'])

    def test_location_alone_never_selects(self):
        candidate={'target_function_rva':'0x2200','vt_methods':[],
                   'bsim_similarity':.5,'cfg_agrees':False,'code_evidence':'MNEMONIC_SHAPE'}
        self.m['items'][0]['matching_candidates']=[candidate]
        row=evaluate(self.m,self.l)['items'][0]
        self.assertIsNone(row['preferred_rva'])

    def test_interiors_not_reinterpreted_as_functions(self):
        self.l['items'][0]['interior_hint']=True
        self.assertEqual(evaluate(self.m,self.l)['items'][0]['decision'],
                         'INTERIOR_SEPARATE_INSTRUCTION_REVIEW')

    def test_old_local_candidates_unchanged(self):
        self.l['items'][0].update({'decision':'LOCAL_PREFERRED_REVIEW','local_top_review':'0x2200'})
        out=evaluate(self.m,self.l)
        self.assertEqual(out['items'][0]['decision'],'EXISTING_LOCAL_REVIEW')
        self.assertEqual(out['items'][0]['preferred_rva'],'0x2200')

    def test_pair_binding_and_csv(self):
        with tempfile.TemporaryDirectory() as d:
            output=evaluate(self.m,self.l)
            stats=write_adaptive(d,output)
            self.assertEqual(stats['proposals'],1)
            reread=json.loads((Path(d)/'adaptive_review.json').read_text())
            self.assertEqual(reread['pair_identity']['known_sha256'],'1'*64)
            self.assertTrue((Path(d)/'adaptive_candidates.csv').exists())

    def test_export_fallback_is_explicit(self):
        refs=[{'section':'0xAA'}]
        adaptive={'items':[{'section':'0xAA','decision':'CROSS_METHOD_CANDIDATE_REVIEW',
                            'preferred_rva':'0x2200'}]}
        first=_pick_proposals(refs,self.l,{'items':[]},adaptive)
        self.assertEqual(first['0xAA'][0],0x2200)
        self.assertEqual(first['0xAA'][2],'CROSS_METHOD_CANDIDATE_REVIEW')
        self.l['items'][0]['interior_hint']=True
        selected=_pick_proposals(refs,self.l,{'items':[]},adaptive)
        self.assertIsNone(selected['0xAA'][0])


class ExportAdaptiveIntegration(ExportTests):
    def test_source_target_bound_adaptive_proposal_can_be_previewed(self):
        f=self.out/'local_alignment_review.json'
        local=json.loads(f.read_text())
        local['items'][0]['decision']='INSUFFICIENT_LOCAL_EVIDENCE'
        local['items'][0]['local_top_review']=None
        f.write_text(json.dumps(local))
        summary_file=self.out/'analysis_summary.json'
        summary=json.loads(summary_file.read_text())
        summary['adaptive_candidates']={'status':'ok'}
        summary_file.write_text(json.dumps(summary))
        (self.out/'adaptive_review.json').write_text(json.dumps({
            'pair_identity':{'known_sha256':sha256(self.known),
                              'target_sha256':sha256(self.target)},
            'items':[{'section':'0xAAAA','decision':'CROSS_METHOD_CANDIDATE_REVIEW',
                      'preferred_rva':'0x1020'}]}))
        preview=make_review(self.src,self.known,self.target,self.out)
        self.assertEqual(preview['rows'][0]['new_rva'],'0x1020')
        self.assertIn('ADAPTIVE_PROVISIONAL_REQUIRES_MANUAL_VERIFICATION',
                      preview['rows'][0]['warnings'])
        self.assertTrue(preview['rows'][0]['eligible'])
        # A stale adaptive report must never be accepted against another DLL.
        data=json.loads((self.out/'adaptive_review.json').read_text())
        data['pair_identity']['target_sha256']='f'*64
        (self.out/'adaptive_review.json').write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError,'Adaptive RVA'):
            make_review(self.src,self.known,self.target,self.out)


if __name__=='__main__':
    unittest.main()
