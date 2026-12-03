"""v0.15.8 integration, Dispatch no-guess, SHA-bound export, aliases."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from app.core.cache_engine import sha256
from app.analysis.dispatch_resolver import select_targets,compare_windows,choose_dispatch
from app.reports.rva_final import build_plan,write_plan,save_full_toml,_mapping
from tests_v103 import mock_pe


def win(start, tokens, center=4):
    return {'rva':f'0x{start+center:X}', 'status':'OK','exact_instruction_start':True,
            'center_index':center,'function_entry_rva':f'0x{start:X}',
            'instructions':[{'rva':f'0x{start+i:X}','token':token,'mnemonic':token.split(':')[0],
                'length':1} for i,token in enumerate(tokens)]}


class DispatchTests(unittest.TestCase):
    base=['CALL:ADDR.','MOV:R64.','TEST:R64.','JZ:ADDR.','PUSH:R64.',
          'LEA:R64.','ADD:R64.','MOV:R64:I2.','RET']
    def test_match_unique_instruction(self):
        src=win(0x1000,self.base)
        target=win(0x2000,self.base)
        outcome=compare_windows(src,{'0x2004':target},[(0x2004,'MATCHING')])
        self.assertEqual(outcome['status'],'INSTRUCTION_LEAD_REVIEW')
        self.assertEqual(outcome['selected_rva'],'0x2004')
    def test_competing_clone_abstains(self):
        src=win(0x1000,self.base)
        outcome=compare_windows(src,{'0x2004':win(0x2000,self.base),
           '0x3004':win(0x3000,self.base)},[(0x2004,'A'),(0x3004,'B')])
        self.assertIsNone(outcome['selected_rva'])
    def test_snapped_source_abstains(self):
        src=win(0x1000,self.base);src['exact_instruction_start']=False
        self.assertEqual(compare_windows(src,{},[])['status'],'SOURCE_INSTRUCTION_NOT_EXACT')
    def test_wrong_center_token_not_auto_match(self):
        src=win(0x1000,self.base)
        other=self.base.copy();other[4]='NOP'
        res=compare_windows(src,{'0x2004':win(0x2000,other)},[(0x2004,'A')])
        self.assertNotEqual(res.get('selected_rva'),'0x2004')
    def test_bounded_target_candidates(self):
        r={'matching_candidates':[{'target_function_rva':f'0x{i*0x1000:X}'} for i in range(1,60)]}
        a,overflow=select_targets(0x2000,r)
        self.assertEqual(len(a),24);self.assertTrue(overflow)
    def test_source_dispatch_identified_by_name_not_address(self):
        ref=[{'section':'0xA','name':'IClientRemoteStorage::Dispatch','old_rva':0x2000}]
        pair=choose_dispatch(ref,{'items':[{'section':'0xA'}]})
        self.assertEqual(pair[0]['old_rva'],0x2000)
        self.assertIsNone(choose_dispatch([{'section':'1','name':'FileExists'}],{}))


class ExportTestsV158(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.dir=Path(self.tmp.name)
        self.k=self.dir/'old.dll';self.t=self.dir/'new.dll';self.ref=self.dir/'src.toml'
        self.out=self.dir/'results';self.out.mkdir()
        mock_pe(self.k,{0x1010:bytes.fromhex('AA BB CC DD 00 11 22 33'),
                        0x1040:bytes.fromhex('11 22 33 44 55 66 77 88'),
                        0x1070:bytes.fromhex('48 83 EC 20 90 90 90 90')})
        mock_pe(self.t,{0x1020:bytes.fromhex('AA BB CC EE 44 11 22 33'),
                        0x1050:bytes.fromhex('11 22 33 44 55 66 77 88'),
                        0x1090:bytes.fromhex('48 83 EC 28 90 90 90 90')})
        self.ref.write_text('[0xAAAA]\nname = "Simple"\nrva = "0x1010"\nsig = "AA BB CC DD ?? 11 22 33"\n\n'
            '[0xBBBB]\nname = "AliasA"\nrva = "0x1040"\nsig = "11 22 33 44 55 66 77 88"\n\n'
            '[0xCCCC]\nname = "AliasB"\nrva = "0x1040"\nsig = "11 22 33 44 55 66 77 88"\n\n'
            '[0xDDDD]\nname = "IClientRemoteStorage::Dispatch"\nrva = "0x1070"\nsig = "48 83 EC ?? 90 90 90 90"\n')
        self.pair={'known_sha256':sha256(self.k),'target_sha256':sha256(self.t)}
        self.write('analysis_summary.json',{'known':{'sha256':self.pair['known_sha256']},
            'target':{'sha256':self.pair['target_sha256']},'toml_reference':{'entries':4}})
        import csv
        with (self.out/'reference_validation.csv').open('w',newline='',encoding='utf-8-sig') as f:
            w=csv.DictWriter(f,fieldnames=['section','name','reference_rva','signature_check']);w.writeheader()
            for sec,name,rva in [('0xAAAA','Simple','0x1010'),('0xBBBB','AliasA','0x1040'),
                ('0xCCCC','AliasB','0x1040'),('0xDDDD','IClientRemoteStorage::Dispatch','0x1070')]:
                w.writerow({'section':sec,'name':name,'reference_rva':rva,'signature_check':'SIGNATURE_MATCH'})
        self.write('matching_review.json',{'pair_identity':self.pair,'items':[
            {'section':sec,'reference_rva':src,'matching_top_rva':target}
            for sec,src,target in [('0xAAAA','0x1010','0x1020'),('0xBBBB','0x1040','0x1050'),
                 ('0xCCCC','0x1040','0x1050'),('0xDDDD','0x1070','0x1090')]]})
    def write(self,name,doc):
        (self.out/name).write_text(json.dumps(doc),encoding='utf8')
    def dispatch(self,target='0x1090'):
        self.write('dispatch_v158_review.json',{'pair_identity':self.pair,'selected_rva':target,
                 'source_rva':'0x1070','status':'INSTRUCTION_LEAD_REVIEW'})
    def test_dispatch_not_from_ordinary_matching(self):
        plan=build_plan(self.ref,self.k,self.t,self.out)
        r=next(x for x in plan['rows'] if x['section']=='0xDDDD')
        self.assertEqual(r['target_rva'],'')
        self.assertIn('DISPATCH_INSTRUCTION_SITE_NOT_VALIDATED',r['warnings'])
        self.assertFalse(plan['summary']['safe_to_write'])
    def test_complete_new_toml_and_aliases(self):
        self.dispatch()
        plan=build_plan(self.ref,self.k,self.t,self.out)
        self.assertEqual(plan['summary']['mapped'],4)
        self.assertTrue(plan['summary']['safe_to_write'])
        self.assertEqual(plan['rows'][0]['new_sig'],'AA BB CC EE ?? 11 22 33')
        self.assertEqual(plan['rows'][1]['target_rva'],plan['rows'][2]['target_rva'])
        srcdata=self.ref.read_bytes()
        with self.assertRaises(ValueError):save_full_toml(plan,self.dir/'no.toml',approved=False)
        dest=self.dir/'result.toml';out=save_full_toml(plan,dest,approved=True)
        self.assertEqual(self.ref.read_bytes(),srcdata)
        self.assertTrue(dest.is_file());self.assertTrue(Path(out['audit']).is_file())
        self.assertIn('0x1090',dest.read_text())
        with self.assertRaises(ValueError):save_full_toml(plan,dest,approved=True)
    def test_new_dll_mismatch_blocks(self):
        self.dispatch()
        plan=build_plan(self.ref,self.k,self.t,self.out)
        self.t.write_bytes(self.t.read_bytes()+b'changed')
        with self.assertRaisesRegex(ValueError,'SHA-256'):
            save_full_toml(plan,self.dir/'modified.toml',approved=True)
    def test_wrong_pair_strategy_ignored(self):
        self.write('strategy_fusion_review.json',{'pair_identity':{'known_sha256':'0'*64,
            'target_sha256':'f'*64},'baseline_proposals':[{'source_rva':'0x1010','best_rva':'0x1111'}]})
        self.dispatch()
        plan=build_plan(self.ref,self.k,self.t,self.out)
        self.assertEqual(plan['rows'][0]['target_rva'],'0x1020')
    def test_pair_bound_strategy_from_json_not_csv(self):
        self.dispatch()
        self.write('strategy_fusion_review.json',{'pair_identity':self.pair,
            'baseline_proposals':[{'source_rva':'0x1010','best_rva':'0x1020'}],
            'groups':[]})
        (self.out/'strategy_fusion_all_46_preview.csv').write_text(
            'source_rva,candidate_rva\n0x1010,0x1100\n',encoding='utf-8')
        plan=build_plan(self.ref,self.k,self.t,self.out)
        self.assertEqual(plan['rows'][0]['target_rva'],'0x1020')
    def test_report_available_without_full_mapping(self):
        plan=build_plan(self.ref,self.k,self.t,self.out)
        path=write_plan(plan)
        self.assertTrue(path.exists())
        self.assertTrue((self.out/'rva_final_v158_review.json').exists())
        with self.assertRaisesRegex(ValueError,'Неполный'):
            save_full_toml(plan,self.dir/'partial.toml',approved=True)
    def test_section_change_blocks(self):
        self.dispatch()
        self.ref.write_text(self.ref.read_text().replace('name = "Simple"','name = "Different"'))
        with self.assertRaisesRegex(ValueError,'секц'):
            build_plan(self.ref,self.k,self.t,self.out)

if __name__=='__main__':unittest.main()
