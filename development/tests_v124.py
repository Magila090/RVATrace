"""v0.12.4 — strict selected-register audit and no false RVA approval."""
import copy
import csv
import hashlib
from unittest.mock import patch
import json
import tempfile
import unittest
from pathlib import Path

from app.analysis.entry_argument_audit import (
    SCHEMA, _canonical, _zeroed_by_wrapper, select_argument_requests,
    validate_snapshot, build_argument_audit, write_argument_reports, export_or_load)


def transfer():
    return {'rva':'0xD27EC0','classification':'DIRECT_JUMP_WITH_SETUP','instructions':[
        {'site_rva':'0xD27EC0','mnemonic':'XOR','flow_class':'OTHER','written_registers':['R9','R9D'],
         'operands':[{'text':'R9D'},{'text':'R9D'}]},
        {'site_rva':'0xD27EC3','mnemonic':'XOR','flow_class':'OTHER','written_registers':['R8','R8D'],
         'operands':[{'text':'R8D'},{'text':'R8D'}]},
        {'site_rva':'0xD27EC6','mnemonic':'JMP','flow_class':'DIRECT_JUMP','target_rva':'0xD27B70'}]}


def requests():
    return select_argument_requests({'records':[transfer()], 'competing_function_audit':[
        {'source_rva':'0x4B73B0','rival_rva':'0xD27EC0','endpoint_rva':'0xD27B70','leader_rva':'0x4D75D0'},
        {'source_rva':'0x5BC700','rival_rva':'0xD27EC0','endpoint_rva':'0xD27B70','leader_rva':'0x5DBEF0'}]})


def entry(r,observed_r8=False,observed_r9=False):
    text=hex(r).upper().replace('X','x')
    reads=[x for x,seen in [('R8',observed_r8),('R9',observed_r9)] if seen]
    return {'schema':SCHEMA,'rva':text,'full_instruction_count':42,'scanned_instructions':1,
        'stop_reason':'FIRST_CONTROL_TRANSFER','complete':True,
        'arguments':{reg:{'read_before_first_write':reg in reads,'any_write':False,
                          'first_read_rva':text if reg in reads else None,
                          'first_write_rva':None} for reg in ('R8','R9')},
        'instructions':[{'site_rva':text,'mnemonic':'CALL','read_registers':reads,
            'written_registers':[],'recognized_zero_idiom':False}]}


def fixture_records():
    return ({int('4B73B0',16):entry(0x4B73B0,observed_r8=True),
             int('5BC700',16):entry(0x5BC700)},
            {0xD27B70:entry(0xD27B70,observed_r9=True),
             0x4D75D0:entry(0x4D75D0,observed_r8=True),
             0x5DBEF0:entry(0x5DBEF0,observed_r8=True)})


class EntryArgumentTests(unittest.TestCase):
    def test_register_aliases(self):
        for x in ('r8','R8D','R8W','r8b'):self.assertEqual(_canonical(x),'R8')
        for x in ('r9','R9D','R9W','r9b'):self.assertEqual(_canonical(x),'R9')
        self.assertIsNone(_canonical('R10D'))
    def test_zero_idioms_real_wrapper(self):
        self.assertEqual(_zeroed_by_wrapper(transfer()),['R8','R9'])
    def test_written_after_zero_disqualifies(self):
        t=transfer();t['instructions'].insert(2,{'mnemonic':'MOV','operands':[],
            'written_registers':['R8D']})
        self.assertEqual(_zeroed_by_wrapper(t),['R9'])
    def test_indirect_transfer_not_accepted(self):
        t=transfer();t['classification']='INDIRECT_TRANSFER'
        self.assertEqual(_zeroed_by_wrapper(t),[])
    def test_non_zero_xor_disqualifies(self):
        t=transfer();t['instructions'][0]['operands'][1]['text']='R8D'
        self.assertEqual(_zeroed_by_wrapper(t),['R8'])
    def test_requests_shared_endpoint_exported_once(self):
        d=requests()
        self.assertEqual(d['known'],[0x4B73B0,0x5BC700])
        self.assertEqual(d['target'],[0x4D75D0,0x5DBEF0,0xD27B70])
        self.assertEqual(len(d['involved']),2)
    def test_no_requests_no_ghidra(self):
        self.assertEqual(export_or_load(None,None,'a'*64,[],[],'.','known')[1]['mode'],'NO_ENTRY_REQUESTS')
    def test_valid_snapshot(self):
        doc=entry(0x1000,observed_r8=True)
        self.assertEqual(len(validate_snapshot([doc],[0x1000],[{'rva':'0x1000','instruction_count':42}])),1)
    def test_detects_wrong_binary_entry(self):
        doc=entry(0x1000)
        with self.assertRaises(ValueError):
            validate_snapshot([doc],[0x1001],[{'rva':'0x1000','instruction_count':42}])
    def test_detects_wrong_instruction_count(self):
        doc=entry(0x1000)
        with self.assertRaisesRegex(ValueError,'mismatch'):
            validate_snapshot([doc],[0x1000],[{'rva':'0x1000','instruction_count':41}])
    def test_detects_fake_read(self):
        doc=entry(0x1000)
        doc['arguments']['R8']['read_before_first_write']=True
        with self.assertRaisesRegex(ValueError,'without site'):
            validate_snapshot([doc],[0x1000],[{'rva':'0x1000','instruction_count':42}])
    def test_detects_false_complete_body(self):
        doc=entry(0x1000);doc['stop_reason']='END_OF_FUNCTION_BODY'
        with self.assertRaisesRegex(ValueError,'Partial'):
            validate_snapshot([doc],[0x1000],[{'rva':'0x1000','instruction_count':42}])
    def test_detects_missing_first_site(self):
        doc=entry(0x1000);doc['instructions'][0]['site_rva']='0x1001'
        with self.assertRaisesRegex(ValueError,'does not start'):
            validate_snapshot([doc],[0x1000],[{'rva':'0x1000','instruction_count':42}])
    def test_detects_duplicate(self):
        doc=entry(0x1000)
        with self.assertRaises(ValueError):
            validate_snapshot([doc,copy.deepcopy(doc)],[0x1000],[{'rva':'0x1000','instruction_count':42}])
    def test_detects_incorrect_prefix_limit(self):
        doc=entry(0x1000);doc['stop_reason']='PREFIX_LIMIT_REACHED'
        with self.assertRaisesRegex(ValueError,'termination'):
            validate_snapshot([doc],[0x1000],[{'rva':'0x1000','instruction_count':42}])
    def test_audit_reports_risk_without_auto_exclusion(self):
        k,t=fixture_records()
        r=build_argument_audit({'known_sha256':'a'*64,'target_sha256':'b'*64},
            requests(),k,t,{'mode':'TEST'},{'mode':'TEST'})
        self.assertEqual(len(r['comparisons']),2)
        self.assertEqual(r['comparisons'][0]['status'],'OBSERVED_ENTRY_REGISTER_COLLAPSE_RISK')
        self.assertEqual(r['comparisons'][0]['source_entry_reads'],['R8'])
        self.assertEqual(r['comparisons'][1]['status'],'NO_DISCRIMINATING_SOURCE_PREFIX_READ')
        self.assertEqual(r['summary']['new_excluded_rivals'],0)
        self.assertEqual(r['summary']['new_approved_rvas'],0)
        with tempfile.TemporaryDirectory() as temp:
            paths=write_argument_reports(temp,r)
            self.assertTrue(all((Path(temp)/p).is_file() for p in paths))
            self.assertEqual(len(json.loads((Path(temp)/paths[0]).read_text())['comparisons']),2)
            with (Path(temp)/paths[1]).open(encoding='utf-8-sig',newline='') as f:
                self.assertEqual(len(list(csv.DictReader(f))),2)
    def test_missing_endpoint_is_incomplete(self):
        k,t=fixture_records();t.pop(0xD27B70)
        r=build_argument_audit({},requests(),k,t,{}, {})
        self.assertTrue(all(x['status']=='INSUFFICIENT_VERIFIED_RECORDS' for x in r['comparisons']))
    def test_cache_rejects_checksum_mismatch(self):
        from app.analysis.entry_argument_audit import _read, sha256
        from app.core.cache_engine import atomic_json
        import app.analysis.entry_argument_audit as mod
        with tempfile.TemporaryDirectory() as root:
            project=Path(root);folder=project/'entry_argument_exports';folder.mkdir()
            source=Path(__file__).parent.parent/'ghidra_scripts/ExportEntryArgumentUse.java'
            sha='a'*64;build='fake-build';script_sha=sha256(source);names=['0x1000']
            payload={'schema':SCHEMA,'binary_sha256':sha,'ghidra_build':build,
                     'script_sha256':script_sha,'addresses':names}
            key=hashlib.sha256(json.dumps(payload,sort_keys=True).encode()).hexdigest()[:24]
            path=folder/('entry_'+key+'.jsonl');meta=folder/('entry_'+key+'.meta.json')
            path.write_text(json.dumps(entry(0x1000))+'\n',encoding='utf-8')
            atomic_json(meta,{**payload,'complete':True,'count':1,
                              'content_sha256':sha256(path)})
            inv=[{'rva':'0x1000','instruction_count':42}]
            with patch('app.analysis.entry_argument_audit._projects',return_value=(project,{},build)):
                actual,info=mod.export_or_load(None,root,sha,[0x1000],inv,root,'known')
                self.assertEqual(info['mode'],'SHA_VERIFIED_CACHE')
                self.assertIn(0x1000,actual)
                path.write_text(path.read_text(encoding='utf-8')+' {}\n',encoding='utf-8')
                with self.assertRaisesRegex(RuntimeError,'corrupt'):
                    mod.export_or_load(None,root,sha,[0x1000],inv,root,'known')
    def test_known_and_target_separate_sha256_keys(self):
        from app.analysis.entry_argument_audit import SCHEMA as schema
        self.assertEqual(schema,SCHEMA)
        r=requests()
        self.assertNotEqual(r['known'],r['target'])
        self.assertNotIn(0xD27EC0,r['known'])
    def test_bad_write_claim_is_rejected(self):
        doc=entry(0x1000);doc['arguments']['R8']['any_write']=True
        doc['arguments']['R8']['first_write_rva']='0x1000'
        with self.assertRaisesRegex(ValueError,'no matching P-code'):
            validate_snapshot([doc],[0x1000],[{'rva':'0x1000','instruction_count':42}])
    def test_missing_read_in_pcode_is_rejected(self):
        doc=entry(0x1000,observed_r8=True)
        doc['instructions'][0]['read_registers']=[]
        with self.assertRaisesRegex(ValueError,'no matching P-code'):
            validate_snapshot([doc],[0x1000],[{'rva':'0x1000','instruction_count':42}])
    def test_unknown_input_never_auto_dismisses(self):
        r=build_argument_audit({},requests(),{}, {}, {},{})
        self.assertEqual(r['summary']['complete_comparisons'],0)
        self.assertTrue(all(not x['candidate_excluded'] and not x['rva_auto_approved'] for x in r['comparisons']))

if __name__=='__main__':unittest.main()
