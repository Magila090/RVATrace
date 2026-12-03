"""v0.15.7 adversarial provenance/ABI and SHA validation tests."""
import copy,hashlib,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from app.diagnostics.abi_origin_audit import (destructor_markers,vtable_rva,parameter_tokens,
    abi_for_pair,abi_review,run_all,TARGETS,SCHEMA,FILEEXISTS)
from app.ghidra.abi_origin_export import (_validate,request_sets,load_saved,
    SCHEMA as EX_SCHEMA,script_file)


def row(rv='0x10'):
    return {'schema':EX_SCHEMA,'rva':rv,'status':'OK','function_name':'FUN_10',
       'calling_convention':'default','signature_source':'DEFAULT',
       'prototype':'void fun(int)','return_type':'void','parameter_count':1,
       'parameters':[{'name':'p1','type':'int','storage':'RCX','length':4}],
       'is_thunk':False,'thunk_target_rva':None,'entry_instructions':[],
       'incoming_calls':1,'incoming_noncall_refs':0,'incoming_refs_scanned':1,
       'references_truncated':False,'incoming_references':[],
       'caller_witnesses':[{'caller_rva':'0x100','site_rva':'0x110','callee_rva':rv,
           'status':'CALL_PCODE_FOUND','argument_count':1,'argument_forms':['REGISTER:8'],
           'pcode_call_found':True}]}


class SourceRoleTests(unittest.TestCase):
    source='''undefined8 * FUN_13861f6f0(undefined8 *param_1,ulonglong param_2)
    {
        *param_1 = &PTR_FUN_1392a5730;
        if ((param_2 & 1) != 0) { FUN_1388888b0(param_1,8); }
        return param_1;
    }'''
    def test_four_destructor_markers(self):
        self.assertTrue(all(destructor_markers(self.source).values()))
    def test_vtable_rva_derived_from_image_base(self):
        d={'status':'OK','rva':'0x61F6F0','c_code':self.source}
        self.assertEqual(vtable_rva(d),'0x12A5730')
    def test_missing_vtable_not_constructor(self):
        self.assertFalse(destructor_markers('return param_1;')['writes_vtable'])
    def test_no_flag_not_deleting_destructor(self):
        self.assertFalse(destructor_markers('*param_1=&PTR_FUN_aa; FUN_aa(param_1,8);')['deleting_flag_test'])
    def test_method_sounding_name_not_enough(self):
        self.assertFalse(all(destructor_markers('FileExists').values()))
    def test_bad_pointer_va_does_not_create_rva(self):
        d={'status':'OK','rva':'0x61F6F0','c_code':self.source.replace('1392a5730','999999999999999')}
        self.assertIsNone(vtable_rva(d))
    def test_missing_function_rva_not_decode(self):
        self.assertIsNone(vtable_rva({'status':'OK','rva':'???','c_code':self.source}))
    def test_c_inferred_params_is_not_true_abi(self):
        self.assertEqual(len(parameter_tokens(self.source)),2)
        self.assertIsNone(parameter_tokens('no function'))


class AbiModelTests(unittest.TestCase):
    def test_inferred_count_diff_not_approval(self):
        old=row();new=row('0x20');new['parameter_count']=2
        r=abi_for_pair(0x5B9030,0x5D7FC0,old,new,None,None)
        self.assertEqual(r['abi_status'],'PARAMETER_COUNT_DIFFERS_REVIEW_CALLERS')
        self.assertFalse(r['is_abi_proven'])
        self.assertFalse(r['rejected'])
    def test_same_param_not_abi_proof(self):
        r=abi_for_pair(0x5B9030,0x5D7FC0,row(),row('0x20'),None,None)
        self.assertEqual(r['abi_status'],'INFERRED_PARAMETER_COUNT_SAME_NOT_ABI_PROOF')
        self.assertFalse(r['is_abi_proven'])
    def test_no_export_keeps_unknown(self):
        r=abi_for_pair(0x5B9030,0x5D7FC0,None,None,None,None)
        self.assertEqual(r['abi_status'],'REQUIRES_ABI_GHIDRA_EXPORT')
        self.assertFalse(r['rejected'])
    def test_failed_ghidra_record_keeps_unknown(self):
        old=row();old.update(status='ERROR')
        r=abi_for_pair(0x5B9030,0x5D7FC0,old,row('0x20'),None,None)
        self.assertEqual(r['abi_status'],'REQUIRES_ABI_GHIDRA_EXPORT')
    def test_real_callsite_witness_recorded(self):
        r=abi_for_pair(0x5B9030,0x5D7FC0,row(),row('0x20'),None,None)
        self.assertEqual(r['source_callers_argc'],{1:1})
        self.assertEqual(r['target_callers_argc'],{1:1})
    def test_failure_or_missing_pcode_not_argc(self):
        old=row();old['caller_witnesses'][0].update(pcode_call_found=False,status='CALLER_DECOMPILATION_FAILED')
        r=abi_for_pair(0x5B9030,0x5D7FC0,old,row('0x20'),None,None)
        self.assertFalse(r['source_callers_argc'])


class ExportIntegrityTests(unittest.TestCase):
    def test_good_record(self):
        self.assertIn(0x10,_validate([row()],{0x10:[]}))
    def test_bad_shape_rejected(self):
        x=row();x['parameter_count']=2
        with self.assertRaises(ValueError):_validate([x],{0x10:[]})
    def test_duplicate_rejected(self):
        with self.assertRaises(ValueError):_validate([row(),row()],{0x10:[]})
    def test_wrong_rva_rejected(self):
        with self.assertRaises(ValueError):_validate([row()],{0x20:[]})
    def test_error_not_equivalence(self):
        x={'schema':EX_SCHEMA,'rva':'0x10','status':'ERROR','message':'failed'}
        self.assertIn(0x10,_validate([x],{0x10:[]}))
    def test_oversized_witness_rejected(self):
        x=row();x['caller_witnesses']*=7
        with self.assertRaises(ValueError):_validate([x],{0x10:[]})
    def test_bad_witness_site_rejected(self):
        x=row();x['caller_witnesses'][0]['site_rva']='invalid'
        with self.assertRaises(ValueError):_validate([x],{0x10:[]})
    def test_wrong_sha_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);fn=p/'experimental_abi_origin_v157_known.jsonl'
            fn.write_text(json.dumps(row())+'\n')
            meta={'schema':EX_SCHEMA,'binary_sha256':'a'*64,'complete':True,
              'script_sha256':hashlib.sha256(script_file().read_bytes()).hexdigest(),
              'addresses':['0x10'],'count':1,'sha256':'0'*64}
            (p/'experimental_abi_origin_v157_known.meta.json').write_text(json.dumps(meta))
            with self.assertRaises(ValueError):load_saved(p,{'known_sha256':'a'*64,'target_sha256':'b'*64})
    def test_no_cache_is_explicit_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=load_saved(tmp,{'known_sha256':'a'*64,'target_sha256':'b'*64})
            self.assertFalse(d['known']);self.assertFalse(d['target'])


class SourceArchiveTests(unittest.TestCase):
    base=Path('/mnt/data/v156_153529_inspected')
    @unittest.skipUnless(base.is_dir(),'user v156 source data unavailable')
    def test_expected_request_set(self):
        _,old,new=request_sets(self.base)
        self.assertEqual(len(old),7);self.assertEqual(len(new),12)
        self.assertIn(0x7DA400,new)
    @unittest.skipUnless(base.is_dir(),'user v156 source data unavailable')
    def test_user_role_mismatch_not_fileexists_approval(self):
        result=run_all(self.base,progress=lambda _:None)
        self.assertEqual(result['status'],'COMPLETE')
        self.assertFalse(result['new_abi_export_present'])
        d=json.loads((self.base/'experimental_v157/fileexists_origin.json').read_text())
        self.assertEqual(d['status'],'SOURCE_ROLE_MISMATCH_REVIEW')
        self.assertEqual(d['structural_source_equivalent_candidate'],'0x63FED0')
        self.assertIsNone(d['target_method_FileExists_rva'])
        self.assertEqual(d['table_owner_evidence_count'],38)
        self.assertTrue(all(not x['wrong_candidates_rejected'] for x in d['candidates']))
    @unittest.skipUnless(base.is_dir(),'user v156 source data unavailable')
    def test_flush_has_inferred_extra_parameter_in_target_c(self):
        result=run_all(self.base,progress=lambda _:None)
        d=json.loads((self.base/'experimental_v157/abi_caller_review.json').read_text())
        row=next(x for x in d['candidates'] if x['source_rva']=='0x5B9030' and x['target_rva']=='0x5D7FC0')
        self.assertEqual((row['source_c_inferred_param_count'],row['target_c_inferred_param_count']),(2,3))
        self.assertIsNone(row['target_ghidra_param_count'])
        self.assertFalse(row['is_abi_proven'])

if __name__=='__main__':unittest.main()

class EndToEndAbiWitnessTests(unittest.TestCase):
    base=Path('/mnt/data/v156_153529_inspected')
    @unittest.skipUnless(base.is_dir(),'user v156 archive not available')
    def test_mock_export_flows_to_both_modules_without_approving_rva(self):
        from app.ghidra.abi_origin_export import request_sets
        _,old,new=request_sets(self.base)
        complete={'known':{k:row(hex(k)) for k in old},
                  'target':{k:row(hex(k)) for k in new}}
        # Simulated Ghidra classification. It is NOT real ABI evidence.
        complete['known'][0x5B9030]['parameter_count']=2
        complete['target'][0x5D7FC0]['parameter_count']=3
        with patch('app.diagnostics.abi_origin_audit.load_v157',return_value=complete):
            res=run_all(self.base,lambda _:None)
        self.assertTrue(res['new_abi_export_present'])
        self.assertEqual(res['new_verified_rvas'],0)
        self.assertEqual(res['toml_writes'],0)
        report=json.loads((self.base/'experimental_v157/abi_caller_review.json').read_text())
        flush=next(x for x in report['candidates'] if x['source_rva']=='0x5B9030' and x['target_rva']=='0x5D7FC0')
        self.assertEqual(flush['abi_status'],'PARAMETER_COUNT_DIFFERS_REVIEW_CALLERS')
        self.assertFalse(flush['is_abi_proven'])
        self.assertTrue(all(not r['rejected'] for r in report['candidates']))
        # Rebuild the real offline state for the user's next rerun.
        run_all(self.base,lambda _:None)

    @unittest.skipUnless(base.is_dir(),'user v156 archive not available')
    def test_partial_ghidra_pair_is_not_silently_reused(self):
        _,old,new=request_sets(self.base)
        a={'known':{k:row(hex(k)) for k in old},'target':{}}
        with patch('app.diagnostics.abi_origin_audit.load_v157',return_value=a):
            with self.assertRaisesRegex(ValueError,'Only one DLL'):
                run_all(self.base,lambda _:None)
