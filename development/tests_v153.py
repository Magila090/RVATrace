"""v0.15.3 regression and hard-negative tests (no real Ghidra required)."""
import copy
import csv
import json
import tempfile
import unittest
from pathlib import Path

from app.analysis.interface_owner_matching import (distinct_anchor_pairs,examine_interface,_owner_anchor,
                              _call_alignment,run)
from app.ghidra.interface_owner_export import (_validate,request_sets,load_saved,SCHEMA)


class TableSlotTests(unittest.TestCase):
    vt={0x10:0x110,0x20:0x120,0x30:0x130,0x40:0x140,0x50:0x150}
    a={'slot_rva':'0x300','neighbors':[{'delta':i,'target_rva':hex((i+1)*0x10)} for i in range(5)]}
    b={'slot_rva':'0x500','neighbors':[{'delta':i,'target_rva':hex(0x110+i*0x10)} for i in range(5)]}
    def test_exact_five_unique(self):
        x=distinct_anchor_pairs(self.a,self.b,self.vt)
        self.assertEqual(x['exact_slot_anchors'],5)
        self.assertEqual(x['usable_unique_anchors'],5)
    def test_same_table_wrong_slot_rejected(self):
        wrong={'slot_rva':'0x508','neighbors':[{'delta':i-1,'target_rva':hex(0x110+i*0x10)} for i in range(5)]}
        x=distinct_anchor_pairs(self.a,wrong,self.vt)
        self.assertEqual(x['exact_slot_anchors'],0)
        self.assertEqual(x['wrong_slot_best_shift'],-1)
        self.assertEqual(x['wrong_slot_shifted_anchors'],5)
    def test_repeated_filler_not_unique(self):
        old={'slot_rva':'0x300','neighbors':[{'delta':i,'target_rva':'0x10'} for i in range(16)]}
        new={'slot_rva':'0x500','neighbors':[{'delta':i,'target_rva':'0x110'} for i in range(16)]}
        x=distinct_anchor_pairs(old,new,self.vt)
        self.assertEqual(x['usable_unique_anchors'],0)
        self.assertEqual(x['exact_slot_anchors'],0)
        self.assertEqual(x['repeated_source_mapped_entries'],16)
    def test_same_target_collision_excluded(self):
        vt={0x10:0x110,0x20:0x110}
        old={'slot_rva':'0x300','neighbors':[{'delta':0,'target_rva':'0x10'},{'delta':1,'target_rva':'0x20'}]}
        new={'slot_rva':'0x500','neighbors':[{'delta':0,'target_rva':'0x110'},{'delta':1,'target_rva':'0x110'}]}
        self.assertEqual(distinct_anchor_pairs(old,new,vt)['usable_unique_anchors'],0)
    def test_other_offset_without_exact_not_positive(self):
        wrong={'slot_rva':'0x500','neighbors':[{'delta':i+20,'target_rva':hex(0x110+i*0x10)} for i in range(5)]}
        x=distinct_anchor_pairs(self.a,wrong,self.vt)
        self.assertEqual(x['exact_slot_anchors'],0)
        self.assertEqual(x['wrong_slot_shifted_anchors'],5)
    def test_correct_exact_window_status(self):
        x,status=examine_interface({'pointer_windows':[self.a]},{'pointer_windows':[self.b]},self.vt)
        self.assertEqual(status,'DISTINCT_EXACT_SLOT_CONTEXT')
    def test_unknown_no_window(self):
        x,status=examine_interface({'pointer_windows':[self.a]},{'pointer_windows':[]},self.vt)
        self.assertIsNone(x)
        self.assertEqual(status,'NO_POINTER_WINDOW')
    def test_no_silent_owner_without_export(self):
        x,_=examine_interface({'pointer_windows':[self.a]},{'pointer_windows':[self.b]},self.vt)
        self.assertNotIn('owner_evidence',x)
    def test_owner_exact_and_shifted_distinguished(self):
        old={'owner_code_refs':[{'owner_rva':'0x10','delta':-5}, {'owner_rva':'0x20','delta':12}]}
        new={'owner_code_refs':[{'owner_rva':'0x110','delta':-5},{'owner_rva':'0x120','delta':8}]}
        x=_owner_anchor(old,new,self.vt)
        self.assertEqual(x['same_slot_owner_count'],1)
        self.assertEqual(x['matching_owner_count'],2)
        self.assertEqual(x['different_offset_owner_rvas'],['0x120'])
    def test_owner_no_vt_support(self):
        x=_owner_anchor({'owner_code_refs':[{'owner_rva':'0x777','delta':0}]},
                        {'owner_code_refs':[{'owner_rva':'0x110','delta':0}]},self.vt)
        self.assertEqual(x['matching_owner_count'],0)
    def test_supports_v153_windows(self):
        a={**self.a,'owner_code_refs':[],'owner_refs_truncated':False}
        b={**self.b,'owner_code_refs':[],'owner_refs_truncated':False}
        x,status=examine_interface({'pointer_slots':[a]},{'pointer_slots':[b]},self.vt)
        self.assertEqual(x['exact_slot_anchors'],5)
        self.assertIn('owner_evidence',x)


class ArgsTests(unittest.TestCase):
    vt={0x10:0x110,0x20:0x120,0x30:0x130}
    def seq(self,calls):
        return {'truncated':False,'dataflow_complete':True,'call_argument_sources':calls}
    def call(self,callee,offset,arg):
        return {'callee_rva':hex(callee),'site_rva':hex(offset),'offset':offset,
            'args':{'RCX':[arg],'RDX':[],'R8':[],'R9':[]}}
    def test_differing_arg_is_diagnostic(self):
        a=self.seq([self.call(0x10,10,'ARG_RCX')]);b=self.seq([self.call(0x110,10,'ARG_RDX')])
        x=_call_alignment(a,b,self.vt)
        self.assertEqual(x['different_profiles'],1)
        self.assertEqual(x['conflicts'][0]['different_registers'],['RCX'])
    def test_matching_args_positive_observation(self):
        a=self.seq([self.call(0x10,10,'ARG_RCX')]);b=self.seq([self.call(0x110,10,'ARG_RCX')])
        x=_call_alignment(a,b,self.vt)
        self.assertEqual(x['exact_profiles'],1)
        self.assertEqual(x['different_profiles'],0)
    def test_unmapped_calls_not_negatives(self):
        a=self.seq([self.call(0x10,10,'ARG_RCX'),self.call(0x999,20,'ARG_R8')]);b=self.seq([self.call(0x110,10,'ARG_RCX')])
        self.assertEqual(_call_alignment(a,b,self.vt)['unmapped_or_unaligned'],0)
    def test_unmatched_vt_calls_counted(self):
        a=self.seq([self.call(0x10,10,'ARG_RCX'),self.call(0x20,20,'ARG_R8')]);b=self.seq([self.call(0x110,10,'ARG_RCX')])
        self.assertEqual(_call_alignment(a,b,self.vt)['unmapped_or_unaligned'],1)
    def test_incomplete_cfg_never_approved(self):
        a=self.seq([]);b=self.seq([]);a['dataflow_complete']=False
        self.assertEqual(_call_alignment(a,b,self.vt)['status'],'INCOMPLETE_DATAFLOW')
    def test_unknown_argument_not_equivalent(self):
        a=self.seq([self.call(0x10,10,'ARG_RCX')]);b=self.seq([self.call(0x110,10,'IMM:3')])
        self.assertEqual(_call_alignment(a,b,self.vt)['different_profiles'],1)
    def test_empty_two_argument_sets_not_informative(self):
        a=self.seq([self.call(0x10,10,'IMM:fffffffffffa')]);b=self.seq([self.call(0x110,10,'IMM:ffffffffffff')])
        self.assertEqual(_call_alignment(a,b,self.vt)['informative'],0)


class ExportValidationTests(unittest.TestCase):
    def row(self):
        return {'schema':SCHEMA,'rva':'0x1000','pointer_slots':[{'slot_rva':'0x9000','scan_span':96,
            'neighbors':[{'delta':0,'target_rva':'0x1000'}], 'owner_code_refs':[],
            'owner_ref_count':0,'owner_refs_truncated':False}],
            'centers_truncated':False,'nonfunction_refs':1}
    def test_valid_record(self):
        self.assertEqual(len(_validate([self.row()],[0x1000])),1)
    def test_duplicate_entry_rejected(self):
        with self.assertRaises(ValueError):_validate([self.row(),self.row()],[0x1000])
    def test_wrong_address_rejected(self):
        with self.assertRaises(ValueError):_validate([self.row()],[0x1001])
    def test_wrong_span_rejected(self):
        r=self.row();r['pointer_slots'][0]['scan_span']=999
        with self.assertRaises(ValueError):_validate([r],[0x1000])
    def test_invalid_code_owner_rejected(self):
        r=self.row();r['pointer_slots'][0]['owner_code_refs']=[{'delta':7,'owner_rva':'garbage','site_rva':'0x90'}]
        with self.assertRaises(ValueError):_validate([r],[0x1000])
    def test_malformed_raw_pointer_rejected(self):
        r=self.row();r['pointer_slots'][0]['neighbors'][0]['target_rva']='not_hex'
        with self.assertRaises(ValueError):_validate([r],[0x1000])
    def test_missing_metadata_does_not_silently_load(self):
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp)/'experimental_interface_v153_known.jsonl').write_text('{}')
            with self.assertRaises(ValueError):load_saved(temp,{'known_sha256':'a'*64,'target_sha256':'b'*64})


class RealDataRegression(unittest.TestCase):
    folder=Path('/mnt/data/v1520_104801_inspected')
    @unittest.skipUnless(folder.exists(),'user test data unavailable')
    def test_real_results_preserve_no_approvals(self):
        data=json.loads((self.folder/'experimental_v153'/'experimental_v153_review.json').read_text()) if (self.folder/'experimental_v153'/'experimental_v153_review.json').is_file() else None
        if data is None:
            from app.analysis.interface_owner_matching import build_report
            data=build_report(self.folder)
        self.assertEqual(data['summary']['auto_approved_rvas'],0)
        self.assertEqual(data['summary']['candidate_pairs'],201)
        ticket=next(x for x in data['groups'] if x['name']=='BUpdateAppOwnershipTicket')
        self.assertEqual(ticket['best_interface_rva'],'0x74BFE0')
        self.assertGreaterEqual(ticket['exact_slot_anchors'],17)
        fs=next(x for x in data['groups'] if x['name']=='IClientRemoteStorage::FileExists')
        self.assertEqual(fs['exact_slot_anchors'],0)
        self.assertEqual(fs['interface_covered'],98)

if __name__=='__main__':unittest.main()
