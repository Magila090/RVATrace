"""Adversarial tests: v0.15.2 must distinguish only observed full-coverage data.

No existing TOML is modified, and no static score becomes ground truth.
"""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from app.analysis.multi_method_recovery import rva
from app.ghidra.deep_dataflow_export import validate,SCHEMA
from app.analysis.deep_dataflow_matching import (canonical_args,ordered_callsite_profile,
   operation_specific_pcode,wide_interface_table,_methods_for_group,write_reports,METHODS)

VT={0xA:0xAA,0xB:0xBB,0xC:0xCC,0xD:0xDD,0xE:0xEE,
    0x111:0x222,0x333:0x444,0x555:0x666,0x777:0x888}

def f(r,callees=(0xA,0xB,0xC,0xD,0xE),constants=(1,2,3,4,5),deep=None,window=None):
    calls=[]
    for i,(callee,value) in enumerate(zip(callees,constants)):
        calls.append({'site_rva':hex(r+16+8*i),'offset':16+8*i,
          'callee_rva':hex(callee) if callee else None,
          'args':{'RCX':['ARG_RCX'],'RDX':['IMM:'+hex(value)[2:]],
                  'R8':['ARG_R8'],'R9':[]}})
    return {'schema':SCHEMA,'rva':hex(r),'dataflow_complete':True,'truncated':False,
      'instruction_count':100,'reachable_instruction_count':100,'nonfunction_ref_count':1,
      'call_argument_sources':calls,'body_taint_sinks':{},
      'pointer_span':48,'pointer_windows':window if window is not None else [],
      'deep_flow':deep if deep is not None else {'total':30,'capped':False,
        'tokens':{'ARG_RCX|P2|K1':10,'ARG_RDX|P3':10,'ARG_R8|P4':10},
        'bigrams':{'ARG_RCX|P2|K1>ARG_RDX|P3':10,'ARG_RDX|P3>ARG_R8|P4':10}}}

def w(slot,neighbors):
    return {'slot_rva':hex(slot),'neighbors':[{'delta':k,'target_rva':hex(v)} for k,v in neighbors.items()]}

class CallsiteExperiments(unittest.TestCase):
    def test_canonical_small_immediates(self):
        self.assertEqual(canonical_args({'args':{'RCX':['ARG_RCX','IMM:8','IMM:8'],
                    'RDX':['IMM:fffffffffffffff0','IMM:100','IMM:7f']}}),
                    (('ARG_RCX','IMM:8'),('IMM:7f',),(),()))
    def test_missing_bad_tag_does_not_crash(self):
        self.assertEqual(canonical_args({'args':{'RCX':[None,[],5,'ARG_RDX']}})[0],('ARG_RDX',))
    def test_full_callsite_match(self):
        a=f(0x100);b=f(0x200,(0xAA,0xBB,0xCC,0xDD,0xEE))
        ev,status=ordered_callsite_profile(a,b,VT)
        self.assertEqual(status,'OBSERVED')
        self.assertEqual(ev['matched_vt_calls'],5)
        self.assertEqual(ev['exact_callsite_profiles'],5)
        self.assertEqual(ev['score'],1)
    def test_changed_immediate_is_observed(self):
        a=f(0x100);b=f(0x200,(0xAA,0xBB,0xCC,0xDD,0xEE),(1,7,3,4,5))
        ev,_=ordered_callsite_profile(a,b,VT)
        self.assertEqual(ev['matched_vt_calls'],5)
        self.assertEqual(ev['exact_callsite_profiles'],4)
        self.assertLess(ev['score'],1)
    def test_changed_argument_is_observed(self):
        a=f(0x100);b=f(0x200,(0xAA,0xBB,0xCC,0xDD,0xEE))
        b['call_argument_sources'][2]['args']['RCX']=['ARG_RDX']
        ev,_=ordered_callsite_profile(a,b,VT)
        self.assertLess(ev['score'],1)
    def test_reordered_callees_weaken_alignment(self):
        a=f(0x100);b=f(0x200,(0xEE,0xDD,0xCC,0xBB,0xAA))
        ev,_=ordered_callsite_profile(a,b,VT)
        self.assertLess(ev['coverage'],.5)
    def test_single_call_wrapper_not_approved(self):
        a=f(0x100,(0xA,),(8,));b=f(0x200,(0xAA,),(8,))
        self.assertIsNone(ordered_callsite_profile(a,b,VT)[0])
    def test_unmapped_call_not_a_match(self):
        a=f(0x100,(0x999,0x998,0x997),(1,2,3));b=f(0x200,(0xAA,0xBB,0xCC))
        self.assertIsNone(ordered_callsite_profile(a,b,VT)[0])
    def test_incomplete_export_not_a_match(self):
        a=f(0x100);b=f(0x200)
        b['dataflow_complete']=False
        self.assertIsNone(ordered_callsite_profile(a,b,VT)[0])
    def test_callsite_competitors_and_tie(self):
        a=f(0x100);one=f(0x200,(0xAA,0xBB,0xCC,0xDD,0xEE));two=f(0x300,(0xAA,0xBB,0xCC,0xDD,0xEE))
        g={'source_rva':'0x100','candidates':[{'rva':'0x200'},{'rva':'0x300'}]}
        result=_methods_for_group(g,a,{0x200:one,0x300:two},VT,METHODS[0])
        self.assertEqual(result['status'],'AMBIGUOUS_OR_LOW_MARGIN')
        self.assertFalse(result['auto_approved'])
    def test_missing_rival_cannot_auto_promote(self):
        a=f(0x100);b=f(0x200,(0xAA,0xBB,0xCC,0xDD,0xEE))
        g={'source_rva':'0x100','candidates':[{'rva':'0x200'},{'rva':'0x300'}]}
        result=_methods_for_group(g,a,{0x200:b},VT,METHODS[0])
        self.assertEqual(result['status'],'PARTIAL_EVIDENCE_UNRESOLVED')
    def test_wide_margin_full_competitor_coverage(self):
        a=f(0x100);b=f(0x200,(0xAA,0xBB,0xCC,0xDD,0xEE));c=f(0x300,(0xC,0xD,0xE,0xA,0xB))
        g={'source_rva':'0x100','candidates':[{'rva':'0x200'},{'rva':'0x300'}]}
        result=_methods_for_group(g,a,{0x200:b,0x300:c},VT,METHODS[0])
        self.assertEqual(result['status'],'AMBIGUOUS_OR_LOW_MARGIN') # <6 source calls
        self.assertEqual(result['leader_rva'],'0x200')
    def test_no_false_exact_lead_from_two_identical(self):
        a=f(0x100,tuple([0xA,0xB,0xC,0xD,0xE]*2),tuple(range(10)))
        b=f(0x200,tuple([0xAA,0xBB,0xCC,0xDD,0xEE]*2),tuple(range(10)))
        c=copy.deepcopy(b);c['rva']='0x300'
        g={'source_rva':'0x100','candidates':[{'rva':'0x200'},{'rva':'0x300'}]}
        result=_methods_for_group(g,a,{0x200:b,0x300:c},VT,METHODS[0])
        self.assertEqual(result['status'],'AMBIGUOUS_OR_LOW_MARGIN')

class DetailedPcodeExperiments(unittest.TestCase):
    def test_exact_flow_events(self):
        a=f(0x100);b=f(0x200)
        val,status=operation_specific_pcode(a,b)
        self.assertEqual(status,'OBSERVED');self.assertEqual(val['score'],1)
    def test_opcode_specific_change_distinguishes(self):
        a=f(0x100);b=f(0x200)
        b['deep_flow']['tokens']['ARG_RCX|P2|K1']=4
        val,_=operation_specific_pcode(a,b)
        self.assertLess(val['score'],1)
    def test_ordered_bigram_distinguishes_same_tokens(self):
        a=f(0x100);b=f(0x200)
        b['deep_flow']['bigrams']={'ARG_R8|P4>ARG_RDX|P3':10}
        val,_=operation_specific_pcode(a,b)
        self.assertLess(val['ordered_bigram_similarity'],1)
    def test_missing_full_export_fails(self):
        a=f(0x100);a.pop('deep_flow')
        self.assertEqual(operation_specific_pcode(a,f(0x200))[1],'REQUIRES_V152_GHIDRA_EXPORT')
    def test_capped_opcode_events_do_not_promote(self):
        a=f(0x100);a['deep_flow']['capped']=True
        self.assertEqual(operation_specific_pcode(a,f(0x200))[1],'CAPPED_OPCODE_EVENTS')
    def test_too_few_opcode_events_do_not_promote(self):
        a=f(0x100);a['deep_flow']['total']=2
        self.assertEqual(operation_specific_pcode(a,f(0x200))[1],'INSUFFICIENT_OPCODE_EVENTS')

class WideTableExperiments(unittest.TestCase):
    def _old(self):
        return f(0x100,window=[w(0x1000,{-32:0x111,-8:0x333,0:0x100,4:0x555,45:0x777})])
    def _new(self):
        return f(0x200,window=[w(0x2000,{-32:0x222,-8:0x444,0:0x200,4:0x666,45:0x888})])
    def test_wide_span_beyond_six(self):
        val,status=wide_interface_table(self._old(),self._new(),VT)
        self.assertEqual(status,'OBSERVED')
        self.assertEqual(val['matched_unique_neighbors'],4)
    def test_wrong_table_slot_does_not_match(self):
        new=self._new()
        for cell in new['pointer_windows'][0]['neighbors']:
            cell['delta']+=1
        self.assertEqual(wide_interface_table(self._old(),new,VT)[1],'TOO_FEW_MATCHED_TABLE_ANCHORS')
    def test_same_filler_repeated_excluded(self):
        old=f(0x100,window=[w(0x1000,{-2:0x111,-1:0x111,0:0x100,1:0x111,2:0x111})])
        new=f(0x200,window=[w(0x2000,{-2:0x222,-1:0x222,0:0x200,1:0x222,2:0x222})])
        self.assertEqual(wide_interface_table(old,new,VT)[1],'TOO_FEW_DISTINCT_VT_TABLE_ANCHORS')
    def test_missing_table_window_is_not_disproof(self):
        self.assertEqual(wide_interface_table(self._old(),f(0x200),VT)[1],'NO_MAPPED_POINTER_SLOTS')
    def test_partial_reference_set_cannot_promote(self):
        old=self._old();old['nonfunction_ref_count']=100
        self.assertEqual(wide_interface_table(old,self._new(),VT)[1],'TRUNCATED_REFERENCES')

class ExportValidationTests(unittest.TestCase):
    def test_deep_schema_all_fields(self):
        self.assertEqual(len(validate([f(0x100)],[0x100])),1)
    def test_missing_deep_fields(self):
        doc=f(0x100);doc.pop('deep_flow')
        with self.assertRaisesRegex(ValueError,'incomplete'):
            validate([doc],[0x100])
    def test_invalid_delta(self):
        doc=f(0x100,window=[w(0x1000,{49:0x222})])
        with self.assertRaisesRegex(ValueError,'neighborhood'):
            validate([doc],[0x100])
    def test_wrong_span(self):
        doc=f(0x100);doc['pointer_span']=6
        with self.assertRaisesRegex(ValueError,'incomplete'):
            validate([doc],[0x100])
    def test_corrupt_op_counts(self):
        doc=f(0x100);doc['deep_flow']['tokens']['X']=-1
        with self.assertRaisesRegex(ValueError,'P-code'):
            validate([doc],[0x100])
    def test_no_toml_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            original=Path(tmp)/'settings.toml';original.write_text('DO NOT CHANGE')
            report={'comparison':[],'method_reports':{method:[] for method in METHODS}}
            write_reports(tmp,report)
            self.assertEqual(original.read_text(),'DO NOT CHANGE')
            self.assertTrue((Path(tmp)/'experimental_v152_summary.csv').is_file())

if __name__=='__main__':unittest.main()
