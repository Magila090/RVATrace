"""v0.12.5: integrity, false-positive resistance, exports and no false approval."""
import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from app.analysis.argument_flow_call_audit import (SCHEMA, select_flow_requests, validate_snapshot,
    build_flow_audit, write_flow_reports, export_or_load, SETUPS)


def argument_audit():
    return {'comparisons':[
        {'source_rva':'0x4B73B0','rival_rva':'0xD27EC0',
         'leader_rva':'0x4D75D0','endpoint_rva':'0xD27B70',
         'forced_zero_registers':['R8','R9'],'status':'OBSERVED_ENTRY_REGISTER_COLLAPSE_RISK'},
        {'source_rva':'0x5BC700','rival_rva':'0xD27EC0',
         'leader_rva':'0x5DBEF0','endpoint_rva':'0xD27B70',
         'forced_zero_registers':['R8','R9'],'status':'OBSERVED_ENTRY_REGISTER_COLLAPSE_RISK'}]}


def rec(r, r8_sinks=(),r9_sinks=(),calls=(),count=55):
    rv='0x%X'%r
    return {'schema':SCHEMA,'rva':rv,'full_instruction_count':count,'complete':True,
        'entry_flow':{'scanned_instructions':2,'stop_reason':'FIRST_CONTROL_TRANSFER',
            'sinks':{'R8':list(r8_sinks),'R9':list(r9_sinks)},
            'sites':[{'site_rva':rv,'mnemonic':'MOV'},
                     {'site_rva':'0x%X'%(r+2),'mnemonic':'CALL'}]},
        'callers':{'direct_callsite_count':len(calls),'truncated':False,
            'sites':[{'site_rva':'0x%X'%(r+100+i),
                'caller_rva':'0x%X'%(r+200+i),'r8_setup':a,'r9_setup':b}
                for i,(a,b) in enumerate(calls)]}}


class ArgumentFlowAuditTests(unittest.TestCase):
    def test_two_source_three_target_requests(self):
        r=select_flow_requests(argument_audit())
        self.assertEqual(len(r['known']),2)
        self.assertEqual(len(r['target']),3)
        self.assertEqual(len(r['involved']),2)
        self.assertIn(0xD27B70,r['target'])
    def test_missing_or_nonrisk_not_requested(self):
        a=argument_audit();a['comparisons'][0]['status']='NO_DISCRIMINATING_SOURCE_PREFIX_READ'
        self.assertEqual(len(select_flow_requests(a)['involved']),1)
        self.assertFalse(select_flow_requests({'comparisons':[]})['known'])
    def test_valid_report(self):
        x=rec(0x1234,r8_sinks=['MEMORY_STORE_DATA'],calls=[('EXPLICIT_NONZERO_CONSTANT','EXPLICIT_ZERO')])
        v=validate_snapshot([x],[0x1234],[{'rva':'0x1234','instruction_count':55}])
        self.assertIn(0x1234,v)
    def test_wrong_sha_rva_rejected(self):
        x=rec(0x1234)
        with self.assertRaisesRegex(ValueError,'Unexpected'):
            validate_snapshot([x],[0x5678],[{'rva':'0x1234','instruction_count':55}])
    def test_instruction_count_rejected(self):
        with self.assertRaisesRegex(ValueError,'instruction count'):
            validate_snapshot([rec(0x1234)],[0x1234],[{'rva':'0x1234','instruction_count':56}])
    def test_missing_entry_rejected(self):
        x=rec(0x1234);x['entry_flow']['sites'][0]['site_rva']='0x1235'
        with self.assertRaisesRegex(ValueError,'misses function entry'):
            validate_snapshot([x],[0x1234],[{'rva':'0x1234','instruction_count':55}])
    def test_invalid_sink_rejected(self):
        x=rec(0x1234);x['entry_flow']['sinks']['R9']=['PROVEN_SIDE_EFFECT']
        with self.assertRaisesRegex(ValueError,'taint sinks'):
            validate_snapshot([x],[0x1234],[{'rva':'0x1234','instruction_count':55}])
    def test_wrong_callsite_counts_rejected(self):
        x=rec(0x1234);x['callers']['direct_callsite_count']=1
        with self.assertRaisesRegex(ValueError,'coverage'):
            validate_snapshot([x],[0x1234],[{'rva':'0x1234','instruction_count':55}])
    def test_malformed_callsite_setup_rejected(self):
        x=rec(0x1234,calls=[('EXPLICIT_ZERO','NO_LOCAL_WRITE_OBSERVED')])
        x['callers']['sites'][0]['r8_setup']='PROVEN_CONSTANT'
        with self.assertRaisesRegex(ValueError,'setup'):
            validate_snapshot([x],[0x1234],[{'rva':'0x1234','instruction_count':55}])
    def test_callsite_count_cap(self):
        x=rec(0x1234,calls=[('EXPLICIT_ZERO','EXPLICIT_ZERO')]*48)
        x['callers']['direct_callsite_count']=75;x['callers']['truncated']=True
        v=validate_snapshot([x],[0x1234],[{'rva':'0x1234','instruction_count':55}])
        self.assertEqual(v[0x1234]['callers']['direct_callsite_count'],75)
    def test_duplicated_snapshot_rejected(self):
        x=rec(0x1234)
        with self.assertRaises(ValueError):
            validate_snapshot([x,copy.deepcopy(x)],[0x1234],[{'rva':'0x1234','instruction_count':55}])
    def test_no_auto_approval_even_with_nonzero_and_store(self):
        r=select_flow_requests(argument_audit())
        known={0x4B73B0:rec(0x4B73B0,r8_sinks=['MEMORY_STORE_DATA'],
                calls=[('EXPLICIT_NONZERO_CONSTANT','EXPLICIT_ZERO')]),
               0x5BC700:rec(0x5BC700)}
        target={r:rec(r) for r in r['target']}
        report=build_flow_audit({'known_sha256':'a'*64,'target_sha256':'b'*64},r,
                                known,target,{}, {})
        self.assertEqual(report['summary']['audited_comparisons'],2)
        self.assertEqual(report['summary']['observed_explicit_nonzero_calls'],1)
        self.assertEqual(report['comparisons'][0]['status'],'NONZERO_CALL_AND_SINK_OBSERVED_NOT_PROOF')
        self.assertEqual(report['summary']['new_approved_rvas'],0)
        self.assertTrue(all(not c['candidate_excluded'] and not c['rva_auto_approved'] for c in report['comparisons']))
        with tempfile.TemporaryDirectory() as tmp:
            paths=write_flow_reports(tmp,report)
            self.assertEqual(len(paths),4)
            self.assertTrue(all((Path(tmp)/p).is_file() for p in paths))
    def test_unknown_empty_calls_not_proof(self):
        r=select_flow_requests(argument_audit())
        report=build_flow_audit({},r,{}, {}, {}, {})
        self.assertTrue(all(x['status']=='INCOMPLETE_VERIFIED_EXPORT' for x in report['comparisons']))
        self.assertEqual(report['summary']['observed_explicit_nonzero_calls'],0)
    def test_no_ghidra_when_nothing_to_export(self):
        self.assertEqual(export_or_load(None,None,'a'*64,[],[],'.','known')[1]['mode'],'NO_FLOW_REQUESTS')
    def test_cache_sha256_rejects_tampering(self):
        from app.analysis.argument_flow_call_audit import sha256, atomic_json
        import app.analysis.argument_flow_call_audit as mod
        with tempfile.TemporaryDirectory() as tmp:
            project=Path(tmp);folder=project/'argument_flow_exports';folder.mkdir()
            sha='a'*64;build='test-build';addresses=['0x1234']
            payload={'schema':SCHEMA,'binary_sha256':sha,'ghidra_build':build,
                'script_sha256':sha256(Path(__file__).parent.parent/'ghidra_scripts/ExportArgumentFlowCalls.java'),
                'addresses':addresses}
            key=hashlib.sha256(json.dumps(payload,sort_keys=True).encode()).hexdigest()[:24]
            path=folder/('flow_'+key+'.jsonl');meta=folder/('flow_'+key+'.meta.json')
            path.write_text(json.dumps(rec(0x1234))+'\n',encoding='utf-8')
            atomic_json(meta,{**payload,'complete':True,'count':1,'content_sha256':sha256(path)})
            inventory=[{'rva':'0x1234','instruction_count':55}]
            with patch.object(mod,'_projects',return_value=(project,{},build)):
                rows,info=export_or_load(None,tmp,sha,[0x1234],inventory,tmp,'known')
                self.assertEqual(info['mode'],'SHA_VERIFIED_CACHE')
                self.assertIn(0x1234,rows)
                path.write_text(path.read_text()+'bad json\n')
                with self.assertRaisesRegex(RuntimeError,'corrupt'):
                    export_or_load(None,tmp,sha,[0x1234],inventory,tmp,'known')
    def test_prefix_limit_never_claims_complete(self):
        x=rec(0x1234);x['entry_flow']['stop_reason']='PREFIX_LIMIT_REACHED'
        with self.assertRaisesRegex(ValueError,'coverage'):
            validate_snapshot([x],[0x1234],[{'rva':'0x1234','instruction_count':55}])

if __name__=='__main__':unittest.main()
