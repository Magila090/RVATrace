"""v0.14.0: synthetic adversarial tests for the fused RVA hypothesis gate."""
import csv
import copy
import json
import tempfile
import unittest
from pathlib import Path
from app.analysis.strategy_fusion import (candidate_evidence,_call_gate,_table_gate,_table_quality,
                             analyze,load_inputs,write_reports,run_strategy_fusion)

PAIR={'known_sha256':'a'*64,'target_sha256':'b'*64}
SRC=0x12300;DST=0x45600;ALT=0x88800


def row(source=SRC,target=DST,rare=5,shape=.97,complete=True):
    return {'source_rva':hex(source),'rva':hex(target),'score':'22.0',
      'complete':str(complete),'shape_similarity':str(shape),'rare_count':str(rare),
      'graph_matched_count':'1','graph_conflict_count':'0','warnings':''}


def group(source=SRC,target=DST,callers=2,decision='RANKED_LEAD_UNCONFIRMED',
          evidence_decision='PROMISING_NOT_VALIDATED'):
    a={'source_rva':hex(source),'best_rva':hex(target),'decision':decision,
       'names':['F'],'candidate_count':1,'candidates':[]}
    c={'source_rva':hex(source),'names':['F'],'previous_best_rva':hex(target),
       'best_caller_rva':hex(target) if callers else None,'status':'CALLER_CANDIDATE_REVIEW',
       'callers':{'coverage':'COMPLETE_SOURCE_CALLS','total':callers,
                  'unknown_callee':0,'missing_offset':0,'unique_matched_callers':callers,
                  'matches':[{'rva':hex(target),'caller_count':callers,'site_count':callers,
                              'supporting_callers':[hex(0x1110+i*0x100) for i in range(callers)]}]
                          if callers else []}}
    t={'source_rva':hex(source),'status':'NO_COMPLETE_TABLE_COMPARISON',
       'leader_for_review':None,'candidates':[],'upstream_incomplete':False,'unresolved_alternative_count':0}
    e={'source_rva':hex(source),'decision':evidence_decision}
    return a,c,t,e


def doc(*groups):
    lists=[[],[],[],[]]
    for g in groups:
        for n,x in enumerate(g):lists[n].append(x)
    return {'automatic_recovery_review.json':{'items':lists[0]},
            'caller_first_review.json':{'items':lists[1]},
            'table_crossvalidation_review.json':{'items':lists[2]},
            'evidence_resolution_review.json':{'items':lists[3]},
            'rival_rows':[row(g[0]['source_rva'] and int(g[0]['source_rva'],16),
                                   int(g[0]['best_rva'],16)) for g in groups]}


def table_candidate(src_table=0x20000,target_table=0x30000,src_index=9,target_index=9,
                    train=29,holdout=10,complete=True):
    return {'target_rva':hex(DST),'complete':complete,
       'health':{'status':'COMPLETE_RUNS_AVAILABLE' if complete else 'PARTIAL'},
       'best_pair':{'source_run_start_rva':hex(src_table),'target_run_start_rva':hex(target_table),
           'source_center_index':src_index,'target_center_index':target_index,
           'same_center_index':src_index==target_index,
           'training':{'match':train,'mapped':train,'conflict':0},
           'heldout':{'match':holdout,'mapped':holdout,'conflict':0,'pool':22,'unmapped':12}}}


class StrategyFusionTests(unittest.TestCase):
    def base(self,**kwargs):
        g=group(**kwargs);return doc(g)
    def status(self,data):
        return analyze(PAIR,data)['groups'][0]['status']
    def test_two_call_with_graph_and_rare_is_guarded(self):
        self.assertEqual(self.status(self.base()),'MULTICHANNEL_CALL_HYPOTHESIS')
    def test_two_call_many_rare_no_graph_passes(self):
        d=self.base();d['rival_rows'][0]['graph_matched_count']='0'
        self.assertEqual(self.status(d),'MULTICHANNEL_CALL_HYPOTHESIS')
    def test_two_call_two_rare_no_graph_does_not_pass(self):
        d=self.base();r=d['rival_rows'][0];r['graph_matched_count']='0';r['rare_count']='2'
        self.assertEqual(self.status(d),'DIRECT_CALL_REVIEW')
    def test_one_call_not_enough(self):
        self.assertEqual(self.status(self.base(callers=1)),'DIRECT_CALL_REVIEW')
    def test_no_call_no_auto(self):
        self.assertEqual(self.status(self.base(callers=0)),'INDIRECT_CONTEXT_REVIEW')
    def test_low_shape_blocks_sparse_call(self):
        d=self.base();d['rival_rows'][0]['shape_similarity']='0.4'
        self.assertEqual(self.status(d),'DIRECT_CALL_REVIEW')
    def test_one_rare_blocks_sparse_call(self):
        d=self.base();d['rival_rows'][0]['rare_count']='1'
        self.assertEqual(self.status(d),'DIRECT_CALL_REVIEW')
    def test_unknown_callee_blocks(self):
        d=self.base();d['caller_first_review.json']['items'][0]['callers']['unknown_callee']=1
        self.assertEqual(self.status(d),'DIRECT_CALL_REVIEW')
    def test_wrong_offset_blocks(self):
        d=self.base();d['caller_first_review.json']['items'][0]['callers']['missing_offset']=1
        self.assertEqual(self.status(d),'DIRECT_CALL_REVIEW')
    def test_incomplete_source_calls_block(self):
        d=self.base();d['caller_first_review.json']['items'][0]['callers']['coverage']='INCOMPLETE_SOURCE_CALLS'
        self.assertEqual(self.status(d),'DIRECT_CALL_REVIEW')
    def test_incomplete_leader_blocks(self):
        d=self.base();d['rival_rows'][0]['complete']='False'
        self.assertEqual(self.status(d),'MISSING_COMPLETE_LEADER')
    def test_conflicting_graph_blocks(self):
        d=self.base();d['rival_rows'][0]['graph_conflict_count']='1'
        self.assertEqual(self.status(d),'DIRECT_CALL_REVIEW')
    def test_candidate_warning_blocks(self):
        d=self.base();d['rival_rows'][0]['warnings']='TRUNCATED_FEATURES'
        self.assertEqual(self.status(d),'DIRECT_CALL_REVIEW')
    def test_other_qualified_caller_blocks(self):
        d=self.base();cl=d['caller_first_review.json']['items'][0]['callers']['matches']
        cl.append({'rva':hex(ALT),'caller_count':2,'site_count':2,'supporting_callers':['0x100','0x200']})
        d['rival_rows'].append(row(target=ALT))
        self.assertEqual(self.status(d),'COMPETING_STRONG_EVIDENCE')
    def test_previous_strong_call_is_retained_despite_changed_shape(self):
        d=self.base(callers=5);d['caller_first_review.json']['items'][0]['status']='CALLER_GUARDED_HYPOTHESIS'
        d['rival_rows'][0]['shape_similarity']='0.4'
        self.assertEqual(self.status(d),'CALLER_GUARDED_RETAINED')
    def test_previous_strong_call_conflicting_call_blocks(self):
        d=self.base(callers=5);d['caller_first_review.json']['items'][0]['status']='CALLER_GUARDED_HYPOTHESIS'
        d['caller_first_review.json']['items'][0]['callers']['unknown_callee']=1
        self.assertEqual(self.status(d),'CALLER_CONFLICT_REVIEW')
    def table_scenario(self,**kwargs):
        d=self.base(callers=0)
        g=d['table_crossvalidation_review.json']['items'][0]
        g.update(status='STRUCTURAL_LEAD_REVIEW',leader_for_review=hex(DST))
        g['candidates']=[table_candidate(**kwargs)]
        return d
    def test_table_cohort_promotes(self):
        self.assertEqual(self.status(self.table_scenario()),'TABLE_COHORT_HYPOTHESIS')
    def test_table_holdout_small_rejected(self):
        self.assertEqual(self.status(self.table_scenario(holdout=2)),'TABLE_SUPPORT_ONLY')
    def test_table_train_small_rejected(self):
        self.assertEqual(self.status(self.table_scenario(train=6)),'TABLE_SUPPORT_ONLY')
    def test_center_mismatch_rejected(self):
        self.assertEqual(self.status(self.table_scenario(src_index=9,target_index=7)),'TABLE_SUPPORT_ONLY')
    def test_partial_run_rejected(self):
        self.assertEqual(self.status(self.table_scenario(complete=False)),'TABLE_SUPPORT_ONLY')
    def test_missing_alternative_coverage_rejected(self):
        d=self.table_scenario();d['table_crossvalidation_review.json']['items'][0]['unresolved_alternative_count']=3
        self.assertEqual(self.status(d),'TABLE_SUPPORT_ONLY')
    def test_table_does_not_override_different_leader(self):
        d=self.table_scenario();d['table_crossvalidation_review.json']['items'][0]['leader_for_review']=hex(ALT)
        self.assertEqual(self.status(d),'TABLE_SUPPORT_ONLY')
    def test_table_strong_rival_blocks(self):
        d=self.table_scenario();r=copy.deepcopy(table_candidate());r['target_rva']=hex(ALT)
        d['table_crossvalidation_review.json']['items'][0]['candidates'].append(r)
        d['rival_rows'].append(row(target=ALT))
        self.assertEqual(self.status(d),'COMPETING_STRONG_EVIDENCE')
    def test_ambiguous_remains_ambiguous(self):
        d=self.base(callers=0);d['evidence_resolution_review.json']['items'][0]['decision']='GENUINELY_AMBIGUOUS'
        self.assertEqual(self.status(d),'GENUINELY_AMBIGUOUS')
    def test_legacy_xref_does_not_auto_promote(self):
        d=self.base(callers=0)
        d['xref_rows']=[{'source_rva':hex(SRC),'target_rva':hex(DST),'hits':'100','tested':'100','misses':'0'}]
        self.assertEqual(self.status(d),'INDIRECT_CONTEXT_REVIEW')
    def test_baseline_collision_blocks_new_selection(self):
        d=self.base()
        baseline={'source_rva':'0x111','best_rva':hex(DST),'decision':'BASELINE_PRESERVED_PROVISIONAL','names':['G']}
        d['automatic_recovery_review.json']['items'].append(baseline)
        d['caller_first_review.json']['items'].append({'source_rva':'0x111'})
        self.assertEqual(self.status(d),'GLOBAL_TARGET_COLLISION')
    def test_alias_same_source_not_multiple_groups(self):
        d=self.base();d['automatic_recovery_review.json']['items'][0]['names']=['A','AliasA']
        self.assertEqual(self.status(d),'MULTICHANNEL_CALL_HYPOTHESIS')
    def test_other_group_collision_blocks_both(self):
        d=doc(group(SRC,DST,2),group(0x22200,DST,2))
        d['rival_rows'][1]['source_rva']=hex(0x22200)
        out=analyze(PAIR,d)
        self.assertEqual(out['summary']['global_collisions'],1)
        self.assertEqual([x['status'] for x in out['groups']],['GLOBAL_TARGET_COLLISION']*2)
    def test_reference_ground_truth_does_not_change_decisions(self):
        d=self.base();initial=analyze(PAIR,d)
        verified={'pair_identity':PAIR,'verified_rvas':{hex(SRC):hex(ALT)}}
        v=analyze(PAIR,d,verified)
        self.assertEqual(initial['groups'][0]['status'],v['groups'][0]['status'])
        self.assertFalse(v['external_validation'][0]['correct'])
    def test_incorrect_reference_pair_raises(self):
        d=self.base()
        with self.assertRaisesRegex(ValueError,'SHA256'):
            analyze(PAIR,d,{'pair_identity':{},'verified_rvas':{hex(SRC):hex(DST)}})
    def test_incorrect_source_groups_raise(self):
        d=self.base();d['caller_first_review.json']['items']=[]
        with self.assertRaisesRegex(ValueError,'groups'):
            analyze(PAIR,d)
    def test_csv_rival_duplicate_raises(self):
        d=self.base();d['rival_rows'].append(copy.deepcopy(d['rival_rows'][0]))
        with self.assertRaisesRegex(ValueError,'duplicate'):
            analyze(PAIR,d)
    def test_families_swap_other_slot_negative(self):
        d=doc(group(SRC,DST,0),group(0x22000,ALT,0))
        t1=d['table_crossvalidation_review.json']['items'][0]
        t2=d['table_crossvalidation_review.json']['items'][1]
        t1.update(status='STRUCTURAL_LEAD_REVIEW',leader_for_review=hex(DST))
        t2.update(status='STRUCTURAL_LEAD_REVIEW',leader_for_review=hex(ALT))
        r1=table_candidate();r2=table_candidate();r2['target_rva']=hex(ALT)
        t1['candidates']=[r1];t2['candidates']=[r2]
        d['rival_rows'][1]['rva']=hex(ALT)
        out=analyze(PAIR,d)
        self.assertEqual(out['summary']['new_table_cohorts'],2)
        self.assertEqual(out['summary']['same_family_decoys'],2)
        self.assertEqual(out['summary']['same_family_decoys_passing'],0)
    def test_family_swap_qualified_wrong_slot_blocks(self):
        d=doc(group(SRC,DST,0),group(0x22000,ALT,0))
        a,b=d['table_crossvalidation_review.json']['items']
        a.update(status='STRUCTURAL_LEAD_REVIEW',leader_for_review=hex(DST))
        b.update(status='STRUCTURAL_LEAD_REVIEW',leader_for_review=hex(ALT))
        r1=table_candidate();r2=copy.deepcopy(r1);r2['target_rva']=hex(ALT)
        a['candidates']=[r1,r2];b['candidates']=[r2]
        d['rival_rows'][1]['rva']=hex(ALT);d['rival_rows'].append(row(source=SRC,target=ALT))
        out=analyze(PAIR,d)
        self.assertTrue(out['summary']['other_qualified_decoys'] or out['summary']['same_family_decoys_passing'])
        self.assertNotIn('TABLE_COHORT_HYPOTHESIS',[x['status'] for x in out['groups'][:1]])
    def test_write_reports_does_not_mutate_inputs(self):
        d=self.base();out=analyze(PAIR,d)
        with tempfile.TemporaryDirectory() as temp:
            existing=Path(temp)/'existing.txt';existing.write_text('safe')
            names=write_reports(temp,out)
            self.assertEqual(len(names),7)
            self.assertTrue(all((Path(temp)/p).is_file() for p in names))
            self.assertEqual(existing.read_text(),'safe')
    def test_load_report_pair_mismatch(self):
        d=self.base()
        with tempfile.TemporaryDirectory() as temp:
            for name in ('automatic_recovery_review.json','caller_first_review.json',
                         'table_crossvalidation_review.json','evidence_resolution_review.json'):
                pp={'items':d[name]['items'],'pair_identity':PAIR}
                if name=='caller_first_review.json':pp['pair_identity']={'known_sha256':'f'*64,'target_sha256':'b'*64}
                (Path(temp)/name).write_text(json.dumps(pp))
            with (Path(temp)/'evidence_resolution_all_rivals.csv').open('w',newline='') as f:
                w=csv.DictWriter(f,fieldnames=d['rival_rows'][0]);w.writeheader();w.writerows(d['rival_rows'])
            with self.assertRaisesRegex(ValueError,'SHA256 pair mismatch'):
                load_inputs(temp)
    def test_complete_runner_integration(self):
        d=self.base()
        with tempfile.TemporaryDirectory() as temp:
            for name in ('automatic_recovery_review.json','caller_first_review.json',
                         'table_crossvalidation_review.json','evidence_resolution_review.json'):
                (Path(temp)/name).write_text(json.dumps({'items':d[name]['items'],'pair_identity':PAIR}))
            with (Path(temp)/'evidence_resolution_all_rivals.csv').open('w',newline='') as f:
                w=csv.DictWriter(f,fieldnames=d['rival_rows'][0]);w.writeheader();w.writerows(d['rival_rows'])
            info=run_strategy_fusion(temp)
            self.assertEqual(info['guarded_hypotheses'],1)
            self.assertEqual(info['mode'],'SAVED_EVIDENCE_ONLY_NO_GHIDRA')

if __name__=='__main__':unittest.main()

class ExtraGuardTests(unittest.TestCase):
    def test_truncated_rival_ledger_blocks(self):
        d=doc(group())
        d['evidence_resolution_review.json']['items'][0]['candidate_count']=2
        result=analyze(PAIR,d)
        self.assertEqual(result['groups'][0]['status'],'INCOMPLETE_RIVAL_LEDGER')
    def test_missing_candidate_from_full_ledger_blocks(self):
        d=doc(group())
        d['automatic_recovery_review.json']['items'][0]['candidates']=[{'rva':hex(ALT)}]
        self.assertEqual(analyze(PAIR,d)['groups'][0]['status'],'INCOMPLETE_RIVAL_LEDGER')
    def test_nan_shape_cannot_pass(self):
        d=doc(group());d['rival_rows'][0]['shape_similarity']='nan'
        self.assertEqual(analyze(PAIR,d)['groups'][0]['status'],'DIRECT_CALL_REVIEW')
    def test_thunk_source_does_not_auto_promote(self):
        d=doc(group());d['rival_rows'][0]['target_is_thunk']='True'
        self.assertEqual(analyze(PAIR,d)['groups'][0]['status'],'DIRECT_CALL_REVIEW')
