import copy
import csv
import json
import tempfile
import unittest
from pathlib import Path
from tests_v110 import fixture, record
from app.analysis.automatic_recovery import evaluate
from app.analysis.rva_challenge import evaluate_challenges
from app.analysis.evidence_resolution import (_decision_rival, evaluate_resolution,
                                 write_resolution_reports, _table_evidence)
from app.analysis.focused_evidence import merge_focused_inventory, _request_id, export_focused
from app.analysis.evidence_resolution import _hard_negative_controls
from app.analysis.automatic_recovery import _index
from app.core.cache_engine import sha256


def result(rep,k,t):
    base=evaluate(rep,k,t)
    challenge=evaluate_challenges(rep,k,t,base)
    return evaluate_resolution(rep,k,t,base,challenge)


def feature(shape=1.0,strings=1,graph=0,code=None,qualified=False,complete=True,warnings=()):
    return {'shape_similarity':shape,'rare_count':strings,'graph_matched_count':graph,
       'code_match':code,'table':{'qualified':qualified},'complete':complete,
       'warnings':list(warnings),'graph_conflict_sources':[]}


class EvidenceResolution120(unittest.TestCase):
    def test_simple_exact_machine_guarded(self):
        rep,k,t=fixture();o=result(rep,k,t)
        self.assertEqual(o['summary']['guarded_proposals'],1)
        self.assertEqual(o['items'][0]['decision'],'GUARDED_AUTO_HYPOTHESIS')
        self.assertEqual(o['items'][0]['best_rva'],'0x2200')
        self.assertEqual(o['summary']['pending_groups'],1)
        self.assertEqual(o['summary']['total_competitors'],1)

    def test_missing_inventories_never_promote(self):
        rep,k,t=fixture();o=evaluate_resolution(rep,None,None,evaluate(rep),
                                evaluate_challenges(rep,None,None,evaluate(rep)))
        self.assertEqual(o['summary']['guarded_proposals'],0)
        self.assertEqual(o['inventory_mode'],'UNAVAILABLE')

    def test_rival_with_equal_strings_but_bad_shape_is_weak(self):
        lead=feature(1.0,1,0,qualified=True)
        rival=feature(.01,1,0)
        self.assertEqual(_decision_rival(lead,rival),'LARGE_SHAPE_DISAGREEMENT_WEAK_RIVAL')

    def test_rival_with_same_shape_and_strings_is_competing(self):
        lead=feature(1.0,1,0)
        rival=feature(.95,1,0)
        self.assertEqual(_decision_rival(lead,rival),'COMPETING_COMPARABLE_EVIDENCE')

    def test_rival_with_stronger_code_blocks(self):
        lead=feature(.8,3,0)
        rival=feature(.8,0,0,code='UNIQUE_BYTES')
        self.assertEqual(_decision_rival(lead,rival),'COMPARABLE_OR_STRONGER_CODE_RIVAL')

    def test_truncated_rival_creates_targeted_request_and_veto(self):
        rep,k,t=fixture();r=record(0x2400,'4'*64,strings=('S:rare',))
        r['reference_features_truncated']=True;t[2]=r
        # Artificially include a truncated candidate in the existing pool.
        rep['joint_graph_review.json']['items'][0]['ranked_candidates']=[
            {'rva':'0x2400','score':1.0}]
        o=result(rep,k,t)
        self.assertIn('0x2400',o['focused_requests']['target'])
        self.assertEqual(o['items'][0]['decision'],'NEEDS_FOCUSED_GHIDRA')
        self.assertNotEqual(o['items'][0]['decision'],'GUARDED_AUTO_HYPOTHESIS')

    def test_truncated_source_creates_source_request(self):
        rep,k,t=fixture();k[1]['reference_features_truncated']=True
        o=result(rep,k,t)
        self.assertEqual(o['focused_requests']['known'],['0x2000'])
        self.assertEqual(o['summary']['guarded_proposals'],0)

    def test_short_function_is_not_falsely_called_truncated(self):
        rep,k,t=fixture();r=record(0x2400,'4'*64,strings=('S:rare',));r['instruction_count']=3;t[2]=r
        rep['joint_graph_review.json']['items'][0]['ranked_candidates']=[
            {'rva':'0x2400','score':1.0}]
        o=result(rep,k,t)
        self.assertEqual(o['items'][0]['decision'],'UNRESOLVED_INCOMPLETE_RIVALS')
        self.assertNotIn('0x2400',o['focused_requests']['target'])
        self.assertIn('UNKNOWN_SHORT_FUNCTION_OR_WRAPPER',o['items'][0]['rival_reasons'])

    def test_late_rival_exported_to_csv(self):
        rep,k,t=fixture()
        rows=[]
        for i in range(45):
            r=0x4000+i*0x20
            t.append(record(r,format(i+900,'064x'),strings=('S:rare',)))
            rows.append({'rva':hex(r),'score':i})
        rep['joint_graph_review.json']['items'][0]['ranked_candidates']=rows
        o=result(rep,k,t)
        self.assertGreater(o['summary']['total_competitors'],40)
        with tempfile.TemporaryDirectory() as d:
            write_resolution_reports(d,o)
            with (Path(d)/'evidence_resolution_all_rivals.csv').open(encoding='utf-8-sig') as f:
                csvrows=list(csv.DictReader(f))
            self.assertEqual(len(csvrows),o['summary']['total_competitors'])
            self.assertFalse(list(Path(d).glob('*.toml')))

    def test_table_positional_still_one_family(self):
        rep,k,t=fixture()
        rep['table_crossvalidation_review.json']={'items':[{
          'source_rva':'0x2000','status':'STRUCTURAL_LEAD_REVIEW',
          'candidates':[{'target_rva':'0x2200','complete':True,'best_pair':{
             'same_center_index':True,'source_run_start_rva':'0xABCD',
             'target_run_start_rva':'0xFEDC','training':{'match':20,'conflict':0},
             'heldout':{'match':5,'conflict':0,'unmapped':1}}}]}]}
        table=_table_evidence(rep)
        self.assertEqual(len(table),1)
        self.assertTrue(table[(0x2000,0x2200)]['qualified'])
        self.assertEqual(table[(0x2000,0x2200)]['holdout_matches'],5)
        self.assertEqual(result(rep,k,t)['items'][0]['leader']['table']['source_table'],'0xABCD')

    def test_table_with_conflict_is_not_qualified(self):
        rep,_,_=fixture()
        rep['table_crossvalidation_review.json']={'items':[{'source_rva':'0x2000',
           'candidates':[{'target_rva':'0x2200','complete':True,'best_pair':{
           'same_center_index':True,'training':{'match':29,'conflict':1},
           'heldout':{'match':9,'conflict':0}}}]}]}
        self.assertFalse(_table_evidence(rep)[(0x2000,0x2200)]['qualified'])

    def test_provisional_dispatch_excluded(self):
        rep,k,t=fixture()
        o=result(rep,k,t)
        self.assertFalse(any('Dispatch' in ';'.join(x['names']) for x in o['items']))

    def test_rival_negative_shapes_not_hard_proof(self):
        self.assertEqual(_decision_rival(feature(.9,0),feature(.1,0)),
                         'LARGE_SHAPE_DISAGREEMENT_WEAK_RIVAL')

    def test_weak_short_stubs_cannot_auto_accept(self):
        self.assertEqual(_decision_rival(feature(),feature(1.0,complete=False,
            warnings=('FUNCTION_TOO_SMALL',))), 'UNKNOWN_SHORT_FUNCTION_OR_WRAPPER')

    def test_focused_overlay_success_non_mutating(self):
        row=record(0x2200,'2'*64,strings=('S:first',))
        row['reference_features_truncated']=True
        fresh=copy.deepcopy(row);fresh['reference_features_truncated']=False
        fresh['string_reference_tokens']=['S:first','S:second']
        before=copy.deepcopy(row)
        merged=merge_focused_inventory([row],[fresh],['0x2200'])
        self.assertEqual(row,before)
        self.assertEqual(merged[0]['string_reference_tokens'],['S:first','S:second'])
        self.assertFalse(merged[0]['reference_features_truncated'])

    def test_focused_overlay_refuses_changed_machine_code(self):
        row=record(0x2200,'2'*64)
        fresh=record(0x2200,'3'*64)
        with self.assertRaisesRegex(ValueError,'immutable'):
            merge_focused_inventory([row],[fresh],['0x2200'])

    def test_focused_overlay_refuses_missing_or_extra(self):
        row=record(0x2200,'2'*64)
        with self.assertRaises(ValueError):merge_focused_inventory([row],[],['0x2200'])
        with self.assertRaises(ValueError):merge_focused_inventory([row],[row],['0x2300'])

    def test_focused_overlay_refuses_lost_prior_string(self):
        row=record(0x2200,'2'*64,strings=('S:first',))
        fresh=record(0x2200,'2'*64,strings=())
        with self.assertRaisesRegex(ValueError,'lost existing'):
            merge_focused_inventory([row],[fresh],['0x2200'])

    def test_focused_overlay_refuses_degradation(self):
        row=record(0x2200,'2'*64)
        fresh=copy.deepcopy(row);fresh['reference_features_truncated']=True
        with self.assertRaisesRegex(ValueError,'degraded'):
            merge_focused_inventory([row],[fresh],['0x2200'])

    def test_focused_identity_binds_exact_requests(self):
        a=_request_id('a'*64,'b'*64,'c'*64,['0x2000'])
        b=_request_id('a'*64,'b'*64,'c'*64,['0x2000','0x2100'])
        c=_request_id('d'*64,'b'*64,'c'*64,['0x2000'])
        self.assertEqual(len(a),24)
        self.assertNotEqual(a,b)
        self.assertNotEqual(a,c)

    def test_hard_negatives_use_provisional_controls(self):
        rep,k,t=fixture()
        summary=_hard_negative_controls(_index(k),_index(t),{0x1000:0x1100})
        self.assertEqual(summary['mode'],
            'HARD_INVENTORY_DECOYS_WITH_WITHHELD_PROVISIONAL_REFERENCE')
        self.assertEqual(summary['dangerous_decoys'],0)

    def test_cached_focused_export_reuses_complete_signed_snapshot(self):
        from app.analysis.focused_evidence import _request_id
        import hashlib
        sha='a'*64
        role='target'
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);ghidra=root/'fake_ghidra';(ghidra/'support').mkdir(parents=True)
            (ghidra/'support/analyzeHeadless.bat').touch()
            from app.core.cache_engine import legacy_ghidra_cache_id
            project=root/'cache'/sha/('ghidra_'+legacy_ghidra_cache_id(ghidra));project.mkdir(parents=True)
            (project/'DLLAnalysis.gpr').write_text('test')
            (project/'DLLAnalysis.rep').mkdir()
            (project/'analysis_ok.json').write_text(json.dumps({
               'dll_sha256':sha,'dll_name':'test.dll'}))
            from app.core.cache_engine import resource_dir
            script_sha=sha256(resource_dir()/'ExportRvaFocusedEvidence.java')
            identity=_request_id(sha,None,script_sha,['0x2200'])
            folder=project/'focused_evidence_exports';folder.mkdir()
            snapshot=folder/('focused_'+identity+'.jsonl')
            snapshot.write_text(json.dumps({**record(0x2200,'2'*64),
                'inventory_schema':2})+'\n',encoding='utf-8')
            (folder/('focused_'+identity+'.meta.json')).write_text(json.dumps({
                'complete':True,'binary_sha256':sha,'ghidra_build':None,
                'script_sha256':script_sha,'addresses':['0x2200'],
                'content_sha256':sha256(snapshot),'function_count':1}))
            rows=export_focused(ghidra,root/'cache',sha,['0x2200'],root,role)
            self.assertEqual(len(rows),1)
            self.assertEqual(rows[0]['rva'],'0x2200')
            self.assertFalse((project/'app.analysis.focused_evidence.lock').exists())
            snapshot.write_text('changed',encoding='utf-8')
            with self.assertRaisesRegex(RuntimeError,'Corrupted'):
                export_focused(ghidra,root/'cache',sha,['0x2200'],root,role)

    def test_full_inventory_is_immutable_after_merging(self):
        rep,k,t=fixture();before=copy.deepcopy((k,t))
        fresh=copy.deepcopy(t[1]);fresh['direct_call_targets_truncated']=False
        merge_focused_inventory(t,[fresh],['0x2200'])
        self.assertEqual((k,t),before)

    def test_recovered_truncation_reopens_rival_comparison(self):
        rep,k,t=fixture();r=record(0x2400,'4'*64,strings=('S:rare',))
        r['reference_features_truncated']=True;t[2]=r
        rep['joint_graph_review.json']['items'][0]['ranked_candidates']=[
            {'rva':'0x2400','score':1.0}]
        before=result(rep,k,t)
        self.assertEqual(before['items'][0]['decision'],'NEEDS_FOCUSED_GHIDRA')
        fresh=copy.deepcopy(t[2]);fresh['reference_features_truncated']=False
        after=result(rep,k,merge_focused_inventory(t,[fresh],['0x2400']))
        self.assertEqual(after['focused_requests']['target'],[])
        self.assertNotEqual(after['items'][0]['decision'],'NEEDS_FOCUSED_GHIDRA')

    def test_semantic_plus_table_one_group_can_be_guarded_without_fake_independence(self):
        rep,k,t=fixture()
        k[1]=record(0x2000,'6'*64,strings=('S:uni',),semantic='c'*64)
        t[1]=record(0x2200,'5'*64,strings=('S:uni',),semantic='c'*64)
        rep['table_crossvalidation_review.json']={'items':[{
          'source_rva':'0x2000','status':'STRUCTURAL_LEAD_REVIEW',
          'candidates':[{'target_rva':'0x2200','complete':True,'best_pair':{
             'same_center_index':True,'source_run_start_rva':'0x7000',
             'target_run_start_rva':'0x8000','training':{'match':24,'conflict':0},
             'heldout':{'match':5,'conflict':0}}}]}]}
        outcome=result(rep,k,t)
        self.assertTrue(outcome['items'][0]['leader']['table']['qualified'])
        self.assertEqual(outcome['items'][0]['leader']['code_match'],'UNIQUE_SEMANTIC')
        self.assertEqual(outcome['items'][0]['decision'],'GUARDED_AUTO_HYPOTHESIS')
        self.assertIn('NOT verified',outcome['warning'])

    def test_java_script_uses_selected_functions(self):
        code=(Path(__file__).parent.parent/'ghidra_scripts/ExportRvaFocusedEvidence.java').read_text()
        self.assertIn('getFunctionAt(where)',code)
        self.assertIn('FOCUSED_INVENTORY_OK:',code)
        self.assertIn('MAX_REFERENCE_TOKENS = 8192',code)
        self.assertNotIn('getFunctions(true)',code)


if __name__=='__main__':unittest.main()
