"""v0.15.8.1: exact regression for the 46/48 export failure and safe abstentions."""
import ast
import json
import tempfile
import unittest
from pathlib import Path
from app.analysis.dispatch_resolver import compare_windows, reviewed_dispatch_choice, _short_window_distinguished
from app.reports.rva_final import _mapping


def sample_short_report(rival_matched=3):
    return {
        'schema':'dll_analyzer_dispatch_v158_v1',
        'status':'AMBIGUOUS_OR_SHORT_INSTRUCTION_WINDOW',
        'source_location':'OK',
        'source_rva':'0xF806E4',
        'source_cross_function_fallthrough':False,
        'target_request_limit_hit':False,
        'has_close_competitor':False,
        'candidate_details':[
            {'target_rva':'0xFB3B04', 'requested_window_rva':'0xFB3B04',
             'center_exact':True,'center_matches':True,'matched':6,'compared':6,
             'contiguous_match':6,'distinctive_tokens':3},
            {'target_rva':'0xFE6584','requested_window_rva':'0xFE6584',
             'center_exact':True,'center_matches':True,'matched':rival_matched,
             'compared':6,'contiguous_match':2,'distinctive_tokens':1}]}


class DispatchShortTests(unittest.TestCase):
    def test_saved_real_shape_selected_provisionally(self):
        x=reviewed_dispatch_choice(sample_short_report())
        self.assertEqual(x['selected_rva'],'0xFB3B04')
        self.assertEqual(x['status'],'SHORT_WINDOW_PROVISIONAL_LEAD')
        self.assertFalse(x['selected_is_semantically_verified'])
    def test_rival_within_one_match_blocks(self):
        self.assertIsNone(reviewed_dispatch_choice(sample_short_report(5)).get('selected_rva'))
    def test_truncated_candidate_list_blocks(self):
        d=sample_short_report();d['target_request_limit_hit']=True
        self.assertIsNone(reviewed_dispatch_choice(d).get('selected_rva'))
    def test_cross_function_fallthrough_blocks(self):
        d=sample_short_report();d['source_cross_function_fallthrough']=True
        self.assertIsNone(reviewed_dispatch_choice(d).get('selected_rva'))
    def test_only_five_instructions_blocks(self):
        d=sample_short_report();d['candidate_details'][0]['matched']=5
        self.assertIsNone(reviewed_dispatch_choice(d).get('selected_rva'))
    def test_only_two_distinct_tokens_blocks(self):
        d=sample_short_report();d['candidate_details'][0]['distinctive_tokens']=2
        self.assertIsNone(reviewed_dispatch_choice(d).get('selected_rva'))
    def test_inexact_target_instruction_blocks(self):
        d=sample_short_report();d['candidate_details'][0]['center_exact']=False
        self.assertIsNone(reviewed_dispatch_choice(d).get('selected_rva'))
    def test_no_other_windows_for_short_case_abstains(self):
        d=sample_short_report();d['candidate_details']=d['candidate_details'][:1]
        self.assertIsNone(reviewed_dispatch_choice(d).get('selected_rva'))
    def test_old_reports_without_evidence_cannot_invent_selection(self):
        d={'status':'AMBIGUOUS_OR_SHORT_INSTRUCTION_WINDOW','source_location':'OK',
            'source_cross_function_fallthrough':False,'has_close_competitor':False,
            'target_request_limit_hit':False,'candidate_details':[]}
        self.assertIsNone(reviewed_dispatch_choice(d).get('selected_rva'))
    def test_source_snapped_blocks(self):
        d=sample_short_report();d['source_location']='SNAPPED'
        self.assertIsNone(reviewed_dispatch_choice(d).get('selected_rva'))
    def test_existing_strong_approval_untouched(self):
        d=sample_short_report();d['selected_rva']='0x1234';d['status']='INSTRUCTION_LEAD_REVIEW'
        self.assertEqual(reviewed_dispatch_choice(d)['selected_rva'],'0x1234')


class GlobalFallbackTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.folder=Path(self.tmp.name)
        self.pair={'known_sha256':'1'*64,'target_sha256':'2'*64}
        self.write('global_consistency_review.json', {'pair_identity':self.pair,'items':[
            {'source_rva':'0x5B9030','global_scenario_rva':'0x5D7FC0',
             'decision':'GLOBAL_CONTEXT_LEAD_REVIEW','global_margin':9.366,
             'candidate_count':8,'candidates_evaluated':8,'chosen_evidence':{'rare_strings':17,
             'baseline_target_collision':False}}]})
        self.write('joint_graph_review.json', {'pair_identity':self.pair,'items':[
            {'source_rva':'0x5B9030','best_rva':'0x5D7FC0','margin':9.366}]})
        self.write('dispatch_v158_review.json', {**sample_short_report(),
            'pair_identity':self.pair})
    def write(self,filename,contents):
        (self.folder/filename).write_text(json.dumps(contents),encoding='utf8')
    def edit(self,filename,func):
        d=json.loads((self.folder/filename).read_text());func(d);self.write(filename,d)
    def test_two_missing_rvas_recovered_from_pair_bound_evidence(self):
        mapping,disp=_mapping(self.folder,self.pair)
        self.assertEqual(mapping[0x5B9030]['rva'],0x5D7FC0)
        self.assertEqual(mapping[0xF806E4]['rva'],0xFB3B04)
        self.assertEqual(mapping[0x5B9030]['source'],'GLOBAL_JOINT_RECOVERY_PROVISIONAL')
        self.assertEqual(disp['status'],'SHORT_WINDOW_PROVISIONAL_LEAD')
    def test_global_wrong_pair_cannot_fallback(self):
        self.edit('global_consistency_review.json',lambda d:d['pair_identity'].update(target_sha256='0'*64))
        self.assertNotIn(0x5B9030,_mapping(self.folder,self.pair)[0])
    def test_joint_wrong_pair_cannot_fallback(self):
        self.edit('joint_graph_review.json',lambda d:d['pair_identity'].update(known_sha256='0'*64))
        self.assertNotIn(0x5B9030,_mapping(self.folder,self.pair)[0])
    def test_joint_disagreement_cannot_fallback(self):
        self.edit('joint_graph_review.json',lambda d:d['items'][0].update(best_rva='0x5D7200'))
        self.assertNotIn(0x5B9030,_mapping(self.folder,self.pair)[0])
    def test_insufficient_margin_cannot_fallback(self):
        self.edit('global_consistency_review.json',lambda d:d['items'][0].update(global_margin=.01))
        self.assertNotIn(0x5B9030,_mapping(self.folder,self.pair)[0])
    def test_partial_rival_coverage_cannot_fallback(self):
        self.edit('global_consistency_review.json',lambda d:d['items'][0].update(candidates_evaluated=7))
        self.assertNotIn(0x5B9030,_mapping(self.folder,self.pair)[0])
    def test_no_rare_data_cannot_fallback(self):
        self.edit('global_consistency_review.json',lambda d:d['items'][0]['chosen_evidence'].update(rare_strings=0))
        self.assertNotIn(0x5B9030,_mapping(self.folder,self.pair)[0])
    def test_collision_flag_cannot_fallback(self):
        self.edit('global_consistency_review.json',lambda d:d['items'][0]['chosen_evidence'].update(baseline_target_collision=True))
        self.assertNotIn(0x5B9030,_mapping(self.folder,self.pair)[0])
    def test_existing_mapping_is_not_overwritten_by_global(self):
        self.write('matching_review.json',{'pair_identity':self.pair,'items':[
            {'reference_rva':'0x5B9030','matching_top_rva':'0x5D7200'}]})
        result,_=_mapping(self.folder,self.pair)
        self.assertEqual(result[0x5B9030]['rva'],0x5D7200)
    def test_dispatch_mismatch_report_not_used(self):
        self.edit('dispatch_v158_review.json',lambda d:d['pair_identity'].update(known_sha256='0'*64))
        self.assertNotIn(0xF806E4,_mapping(self.folder,self.pair)[0])
    def test_caller_first_passes_inventory_file_paths(self):
        mod=ast.parse((Path(__file__).parent.parent/'app/core/analyzer_app.py').read_text(encoding='utf8'))
        calls=[x for x in ast.walk(mod) if isinstance(x,ast.Call) and
               isinstance(x.func,ast.Name) and x.func.id=='run_caller_first']
        calls=[c for c in calls if c.lineno<1000]  # ordinary Analyze Two DLLs path
        self.assertEqual(len(calls),1)
        kw={x.arg:x.value for x in calls[0].keywords}
        self.assertIsInstance(kw['known_inventory'],ast.Name)
        self.assertEqual(kw['known_inventory'].id,'known_inv_path')
        self.assertEqual(kw['target_inventory'].id,'new_inv_path')


class UploadedArchiveRegression(unittest.TestCase):
    path=Path('/mnt/data/v1580_173443_inspected')
    @unittest.skipUnless(path.is_dir(),'uploaded report folder not available')
    def test_exact_uploaded_pair_restored_mapping(self):
        p=json.loads((self.path/'dispatch_v158_review.json').read_text())['pair_identity']
        mapping,disp=_mapping(self.path,p)
        self.assertEqual(len(mapping),47)  # 48 TOML entries; 1 alias
        self.assertEqual(mapping[0x5B9030]['rva'],0x5D7FC0)
        self.assertEqual(mapping[0xF806E4]['rva'],0xFB3B04)
        self.assertEqual(len({v['rva'] for v in mapping.values()}),47)

if __name__=='__main__':unittest.main()
