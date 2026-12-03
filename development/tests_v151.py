"""v0.15.1 adversarial tests for new independent whole-body/slot experiments."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from app.analysis.provenance_matching import (call_argument_provenance,whole_cfg_pcode,
             interface_pointer_neighborhood,compare_one,write_reports)
from app.ghidra.provenance_export import validate,SCHEMA

S=0x100;T1=0x200;T2=0x300
VT={0xA:0xAA,0xB:0xBB,0xC:0xCC,0x111:0x222,0x333:0x444,0x555:0x666}


def feature(r, calls=None, sinks=None,windows=None,completed=True):
    calls=calls if calls is not None else [(0xA,['ARG_RCX']), (0xB,['ARG_RCX','ARG_RDX']), (0xC,['ARG_R8'])]
    return {'schema':SCHEMA,'rva':hex(r),'truncated':False,'dataflow_complete':completed,
      'instruction_count':100,'reachable_instruction_count':100,'nonfunction_ref_count':2,
      'body_taint_sinks':sinks if sinks is not None else
          {'ARG_RCX':['CALL:RCX','LOAD_ADDR','BRANCH'],'ARG_RDX':['STORE_DATA'],
           'ARG_R8':['CALL:R8']},
      'call_argument_sources':[{'site_rva':hex(r+3+i*5),'offset':3+i*5,
          'callee_rva':hex(t) if t else None,
          'args':{'RCX':sorted(x),'RDX':[],'R8':[],'R9':[]}}
         for i,(t,x) in enumerate(calls)],
      'pointer_windows':windows if windows is not None else []}


def window(slot,cells):
    return {'slot_rva':hex(slot),'neighbors':[{'delta':d,'target_rva':hex(r)} for d,r in cells.items()]}

class NewAlgorithms(unittest.TestCase):
    def test_call_argument_stable_profiles(self):
        s=feature(S);target=feature(T1,[(0xAA,['ARG_RCX']), (0xBB,['ARG_RCX','ARG_RDX']), (0xCC,['ARG_R8'])])
        value,status=call_argument_provenance(s,target,VT)
        self.assertEqual(status,'OBSERVED');self.assertEqual(value['exact_profile_matches'],3)
        self.assertEqual(value['score'],1)
    def test_call_arguments_distinguish_same_callee_order(self):
        s=feature(S);good=feature(T1,[(0xAA,['ARG_RCX']), (0xBB,['ARG_RCX','ARG_RDX']), (0xCC,['ARG_R8'])])
        bad=feature(T2,[(0xAA,['ARG_R8']), (0xBB,['ARG_R8']), (0xCC,['ARG_RCX'])])
        x,_=call_argument_provenance(s,good,VT);y,_=call_argument_provenance(s,bad,VT)
        self.assertGreater(x['score'],y['score'])
    def test_same_arg_profiles_remain_ambiguous(self):
        s=feature(S);a=feature(T1,[(0xAA,['ARG_RCX']), (0xBB,['ARG_RCX','ARG_RDX']), (0xCC,['ARG_R8'])]);b=feature(T2,a['call_argument_sources'] and [(0xAA,['ARG_RCX']), (0xBB,['ARG_RCX','ARG_RDX']), (0xCC,['ARG_R8'])])
        score=compare_one(S,{T1,T2},s,{T1:a,T2:b},VT,'call_argument_provenance')
        self.assertEqual(score['status'],'AMBIGUOUS_NEW_OBSERVATIONS')
    def test_constants_alone_are_not_proof_of_arguments(self):
        s=feature(S,[(0xA,['IMM:1']), (0xB,['IMM:1']), (0xC,['IMM:1'])])
        t=feature(T1,[(0xAA,['IMM:1']), (0xBB,['IMM:1']), (0xCC,['IMM:1'])])
        self.assertIsNone(call_argument_provenance(s,t,VT)[0])
    def test_callsite_reordering_reduces_similarity(self):
        s=feature(S)
        t=feature(T1,[(0xCC,['ARG_R8']), (0xBB,['ARG_RCX','ARG_RDX']), (0xAA,['ARG_RCX'])])
        a,_=call_argument_provenance(s,feature(T1,[(0xAA,['ARG_RCX']), (0xBB,['ARG_RCX','ARG_RDX']), (0xCC,['ARG_R8'])]),VT)
        b,_=call_argument_provenance(s,t,VT)
        self.assertLess(b['score'],a['score'])
    def test_unknown_callee_is_not_match(self):
        s=feature(S,[(None,['ARG_RCX']), (None,['ARG_RDX']), (None,['ARG_R8'])])
        self.assertIsNone(call_argument_provenance(s,feature(T1),VT)[0])
    def test_two_arg_profiles_not_enough(self):
        s=feature(S,[(0xA,['ARG_RCX']),(0xB,['ARG_RDX'])]);t=feature(T1,[(0xAA,['ARG_RCX']),(0xBB,['ARG_RDX'])])
        self.assertIsNone(call_argument_provenance(s,t,VT)[0])
    def test_missing_complete_cfg_does_not_guess(self):
        s=feature(S,completed=False)
        self.assertIsNone(call_argument_provenance(s,feature(T1),VT)[0])
        self.assertIsNone(whole_cfg_pcode(s,feature(T1))[0])
    def test_cfg_sink_difference(self):
        s=feature(S);same=feature(T1)
        different=feature(T2,sinks={'ARG_RCX':['CALL:RDX'],'ARG_R9':['RETURN_RAX']})
        a,_=whole_cfg_pcode(s,same);b,_=whole_cfg_pcode(s,different)
        self.assertEqual(a['score'],1.0)
        self.assertLess(b['score'],a['score'])
    def test_absent_cfg_sinks(self):
        self.assertIsNone(whole_cfg_pcode(feature(S,sinks={}),feature(T1))[0])
    def test_cfg_sink_missing_target(self):
        self.assertIsNone(whole_cfg_pcode(feature(S),feature(T1,sinks={}))[0])
    def test_pointer_neighbor_valid_vt_anchors(self):
        s=feature(S,windows=[window(0x1000,{-1:0x111,0:S,1:0x333,2:0x555})])
        t=feature(T1,windows=[window(0x2000,{-1:0x222,0:T1,1:0x444,2:0x666})])
        obs,status=interface_pointer_neighborhood(s,t,VT)
        self.assertEqual(status,'OBSERVED');self.assertEqual(obs['matched_neighbors'],3)
        self.assertEqual(obs['conflicted_neighbors'],0)
    def test_wrong_slot_fails_to_match(self):
        s=feature(S,windows=[window(0x1000,{-1:0x111,0:S,1:0x333,2:0x555})])
        t=feature(T1,windows=[window(0x2000,{-1:0x444,0:T1,1:0x222,2:0x666})])
        obs,status=interface_pointer_neighborhood(s,t,VT)
        self.assertIsNone(obs);self.assertEqual(status,'TOO_FEW_MATCHING_NEIGHBOR_SLOTS')
    def test_swap_hard_negative_competition(self):
        s=feature(S,windows=[window(0x1000,{-1:0x111,1:0x333,2:0x555})])
        correct=feature(T1,windows=[window(0x2000,{-1:0x222,1:0x444,2:0x666})])
        rival=feature(T2,windows=[window(0x2010,{-1:0x666,1:0x222,2:0x444})])
        result=compare_one(S,{T1,T2},s,{T1:correct,T2:rival},VT,'interface_pointer_neighborhood')
        self.assertEqual(result['leader_rva'],hex(T1).upper().replace('0X','0x'))
        self.assertNotEqual(result['status'],'DISTINGUISHED_NEW_STATIC_EVIDENCE') # rival lacks complete comparable neighbors
    def test_truncated_pointer_set_is_not_proof(self):
        s=feature(S,windows=[window(0x1000,{-1:0x111,1:0x333})]);s['nonfunction_ref_count']=60
        t=feature(T1,windows=[window(0x2000,{-1:0x222,1:0x444})])
        self.assertEqual(interface_pointer_neighborhood(s,t,VT)[1],'TRUNCATED_POINTER_REFERENCE_SET')
    def test_table_unanchored_no_positive(self):
        s=feature(S,windows=[window(0x1000,{-1:0x9999,1:0x8888})]);t=feature(T1,windows=[window(0x2000,{-1:0x222,1:0x444})])
        self.assertIsNone(interface_pointer_neighborhood(s,t,VT)[0])
    def test_partial_candidate_coverage_no_false_promote(self):
        s=feature(S);target=feature(T1,[(0xAA,['ARG_RCX']), (0xBB,['ARG_RCX','ARG_RDX']), (0xCC,['ARG_R8'])])
        rank=compare_one(S,{T1,T2},s,{T1:target},VT,'call_argument_provenance')
        self.assertEqual(rank['status'],'PARTIAL_EVIDENCE_UNRESOLVED')
        self.assertFalse(rank['auto_approved'])
    def test_tie_no_auto_promote(self):
        s=feature(S);target=feature(T1)
        rank=compare_one(S,{T1,T2},s,{T1:target,T2:feature(T2)},VT,'whole_cfg_pcode')
        self.assertEqual(rank['status'],'AMBIGUOUS_NEW_OBSERVATIONS')
    def test_only_two_candidates_fully_covered(self):
        s=feature(S);a=feature(T1);b=feature(T2,sinks={'ARG_RCX':['CALL:RDX'],'ARG_R9':['RETURN_RAX']})
        rank=compare_one(S,{T1,T2},s,{T1:a,T2:b},VT,'whole_cfg_pcode')
        self.assertEqual(rank['status'],'DISTINGUISHED_NEW_STATIC_EVIDENCE')
        self.assertFalse(rank['auto_approved'])
    def test_full_coverage_required(self):
        s=feature(S);a=feature(T1);b=feature(T2,sinks={'ARG_RCX':['CALL:RDX']})
        rank=compare_one(S,{T1,T2},s,{T1:a,T2:b},VT,'whole_cfg_pcode')
        self.assertEqual(rank['status'],'PARTIAL_EVIDENCE_UNRESOLVED')
    def test_validation_missing_record(self):
        with self.assertRaises(ValueError):validate([], [S])
    def test_validation_good(self):
        self.assertEqual(len(validate([feature(S)],[S])),1)
    def test_validation_bad_offset(self):
        bad=feature(S);bad['call_argument_sources'][0]['offset']='bad'
        with self.assertRaises(ValueError):validate([bad],[S])
    def test_validation_bad_windows(self):
        bad=feature(S);bad['pointer_windows']=[window(0x1000,{7:0x111})]
        with self.assertRaises(ValueError):validate([bad],[S])
    def test_validation_truncated_inconsistent(self):
        bad=feature(S);bad['truncated']=True
        with self.assertRaises(ValueError):validate([bad],[S])
    def test_write_readonly_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            original=Path(tmp)/'original.toml';original.write_text('old')
            doc={'schema':'x','method_reports':{k:[] for k in ('call_argument_provenance','whole_cfg_pcode','interface_pointer_neighborhood')},'comparison':[]}
            write_reports(tmp,doc)
            self.assertEqual(original.read_text(),'old')
            self.assertTrue((Path(tmp)/'experimental_v151_summary.csv').is_file())

if __name__=='__main__':unittest.main()
