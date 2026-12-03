"""Safety and regression tests for v0.12.1 short-wrapper handling."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from tests_v110 import fixture,record,PAIR
from app.analysis.automatic_recovery import evaluate
from app.analysis.rva_challenge import evaluate_challenges
from app.analysis.evidence_resolution import _decision_rival,evaluate_resolution
from app.analysis.short_wrapper import (SCHEMA,_request_id,validate_snapshot,short_requests,
                           export_or_load,write_wrapper_reports)
from app.core.cache_engine import sha256


def sample(r=0x2400,kind='TERMINAL_NO_TRANSFER'):
    obj={'schema':SCHEMA,'rva':hex(r),'instruction_count':3,'kind':kind,
         'complete':True,'has_call':False,'has_jump':False,
         'has_indirect_transfer':False,'has_memory_store':False,
         'has_unknown_op':False,'has_return':True,
         'transfer_target_rva':None,'chain_rvas':[hex(r)],
         'endpoint_rva':hex(r),'chain_complete':True,
         'path_status':'DIRECT_RETURN_NO_CALL_OR_STORE'}
    if kind=='PURE_DIRECT_JUMP':
        obj.update(has_jump=True,has_return=False,transfer_target_rva='0x2200',
            chain_rvas=[hex(r),'0x2200'],endpoint_rva='0x2200',path_status='ENDPOINT_FOUND')
    return obj


def run(rep,k,t,records=None):
    base=evaluate(rep,k,t)
    ch=evaluate_challenges(rep,k,t,base)
    return evaluate_resolution(rep,k,t,base,ch,short_wrappers=records)


class ShortWrapper121(unittest.TestCase):
    def test_status_from_actual_short_blocker(self):
        rep,k,t=fixture();t[2]['instruction_count']=3
        rep['joint_graph_review.json']['items'][0]['ranked_candidates']=[{'rva':'0x2400','score':1}]
        b=run(rep,k,t)
        self.assertEqual(b['items'][0]['decision'],'UNRESOLVED_INCOMPLETE_RIVALS')
        self.assertEqual(short_requests(b),[0x2400])

    def test_valid_terminal(self):
        row=record(0x2400,'4'*64);row['instruction_count']=3
        o=validate_snapshot([sample()],['0x2400'],[row])
        self.assertEqual(o[0x2400]['kind'],'TERMINAL_NO_TRANSFER')

    def test_reject_fake_terminal_with_call_or_store(self):
        row=record(0x2400,'4'*64);row['instruction_count']=3
        for field in ('has_call','has_memory_store','has_jump','has_unknown_op'):
            data=sample();data[field]=True
            with self.subTest(field=field),self.assertRaisesRegex(ValueError,'Contradictory'):
                validate_snapshot([data],['0x2400'],[row])

    def test_reject_missing_or_extra_duplicate(self):
        row=record(0x2400,'4'*64);row['instruction_count']=3
        with self.assertRaises(ValueError):validate_snapshot([],['0x2400'],[row])
        with self.assertRaises(ValueError):validate_snapshot([sample(),sample()],['0x2400'],[row])
        with self.assertRaises(ValueError):validate_snapshot([sample()],['0x2400','0x2200'],[row])

    def test_reject_changed_instruction_count(self):
        row=record(0x2400,'4'*64);row['instruction_count']=4
        with self.assertRaisesRegex(ValueError,'instruction count'):
            validate_snapshot([sample()],['0x2400'],[row])

    def test_jump_endpoint_accepted_as_description_not_proof(self):
        row=record(0x2400,'4'*64);row['instruction_count']=3
        self.assertEqual(validate_snapshot([sample(kind='PURE_DIRECT_JUMP')],['0x2400'],[row])[0x2400]['endpoint_rva'],'0x2200')
        broken=sample(kind='PURE_DIRECT_JUMP');broken['has_memory_store']=True
        with self.assertRaisesRegex(ValueError,'pure-jump'):
            validate_snapshot([broken],['0x2400'],[row])

    def test_terminal_weak_only_if_independent_leader(self):
        lead={'rva':'0x2200','shape_similarity':.95,'rare_count':3,'graph_matched_count':2,
              'code_match':None,'table':{'qualified':False},'complete':True,'warnings':[]}
        rival={'rva':'0x2400','shape_similarity':.025,'rare_count':0,'graph_matched_count':0,
              'code_match':None,'table':{'qualified':False},'complete':False,
              'warnings':['FUNCTION_TOO_SMALL'],'short_wrapper':sample()}
        self.assertEqual(_decision_rival(lead,rival),'SHORT_TERMINAL_CONTEXT_DISFAVORED')
        lead['graph_matched_count']=0
        self.assertEqual(_decision_rival(lead,rival),'UNKNOWN_SHORT_TERMINAL_POSSIBLE_OPTIMIZATION')

    def test_jump_to_leader_is_competing_entry(self):
        lead={'rva':'0x2200'}
        rival={'rva':'0x2400','complete':False,'warnings':['FUNCTION_TOO_SMALL'],
               'short_wrapper':sample(kind='PURE_DIRECT_JUMP')}
        self.assertEqual(_decision_rival(lead,rival),'WRAPPER_ALIASES_LEADER_POSSIBLE_ENTRY')
        rival['short_wrapper']['endpoint_rva']='0x3100'
        self.assertEqual(_decision_rival(lead,rival),'UNKNOWN_SHORT_DIRECT_JUMP_WRAPPER')

    def test_indirect_jump_remains_unknown(self):
        rival={'rva':'0x2400','complete':False,'warnings':['FUNCTION_TOO_SMALL'],
               'short_wrapper':{'kind':'INDIRECT_TRANSFER'}}
        self.assertEqual(_decision_rival({'rva':'0x2200'},rival),'UNKNOWN_SHORT_INDIRECT_TRANSFER')

    def test_report_never_contains_toml(self):
        with tempfile.TemporaryDirectory() as td:
            r=record(0x2400,'4'*64);r['instruction_count']=3
            records=validate_snapshot([sample()],['0x2400'],[r])
            files=write_wrapper_reports(td,PAIR,records,[0x2400],{'mode':'TEST'},
                {'summary':{'guarded_proposals':1}})
            self.assertEqual(len(files),2)
            self.assertFalse(list(Path(td).glob('*.toml')))
            report=json.loads((Path(td)/'short_wrapper_review.json').read_text(encoding='utf-8'))
            self.assertEqual(report['summary']['terminal_nonforwarders'],1)

    def test_cache_key_bound_to_schema_build_script_and_addresses(self):
        a=_request_id('a'*64,'1','2',['0x2400'])
        for arg in [('b'*64,'1','2',['0x2400']),('a'*64,'3','2',['0x2400']),
                    ('a'*64,'1','5',['0x2400']),('a'*64,'1','2',['0x2400','0x2500'])]:
            self.assertNotEqual(a,_request_id(*arg))

    def test_cache_signature_and_tampering(self):
        from app.core.cache_engine import resource_dir,PROJECT_NAME
        sha='b'*64
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);project=root/'cache'/sha/'ghidra_fixture';project.mkdir(parents=True)
            (project/(PROJECT_NAME+'.gpr')).write_text('project')
            (project/(PROJECT_NAME+'.rep')).mkdir()
            (project/'analysis_ok.json').write_text(json.dumps({'dll_sha256':sha,'dll_name':'target.dll'}))
            script_sha=sha256(resource_dir()/'ExportShortWrapperSemantics.java')
            from app.analysis.short_wrapper import _snapshot_paths
            folder,path,manifest,req,script,ss,names=_snapshot_paths(project,sha,None,[0x2400])
            folder.mkdir();path.write_text(json.dumps(sample())+'\n',encoding='utf-8')
            manifest.write_text(json.dumps({'complete':True,'binary_sha256':sha,
                'ghidra_build':None,'script_sha256':script_sha,'addresses':['0x2400'],
                'content_sha256':sha256(path),'count':1}),encoding='utf-8')
            inv=record(0x2400,'4'*64);inv['instruction_count']=3
            rows,info=export_or_load(None,root/'cache',sha,[0x2400],[inv],td)
            self.assertEqual(info['mode'],'SHA_VERIFIED_CACHE')
            self.assertEqual(rows[0x2400]['kind'],'TERMINAL_NO_TRANSFER')
            path.write_text('{}\n',encoding='utf-8')
            with self.assertRaisesRegex(RuntimeError,'Corrupt/stale'):
                export_or_load(None,root/'cache',sha,[0x2400],[inv],td)

    def test_uncached_offline_no_ghidra(self):
        from app.core.cache_engine import PROJECT_NAME
        sha='b'*64
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/sha/'ghidra_fixture';p.mkdir(parents=True)
            (p/(PROJECT_NAME+'.gpr')).write_text('project')
            (p/(PROJECT_NAME+'.rep')).mkdir()
            (p/'analysis_ok.json').write_text(json.dumps({'dll_sha256':sha}))
            inv=record(0x2400,'4'*64);inv['instruction_count']=3
            rows,info=export_or_load(None,td,sha,[0x2400],[inv],td)
            self.assertEqual(rows,{})
            self.assertEqual(info['mode'],'CACHE_NOT_AVAILABLE')

    def test_pipeline_cache_audit_reopens_short_blocker_without_toml(self):
        from app.analysis.automatic_recovery import run_automatic_recovery
        rep,k,t=fixture();t[2]['instruction_count']=3
        t[2].update(body_bytes=9,cfg_blocks=1,cfg_edges=0)
        # Mimic a long original function and its strong full-size leader.
        big={'instruction_count':500,'body_bytes':2500,'cfg_blocks':40,
             'cfg_edges':60,'call_instructions':10,'branch_instructions':20}
        k[1].update(big);t[1].update(big)
        rep['joint_graph_review.json']['items'][0]['ranked_candidates']=[{'rva':'0x2400','score':1}]
        with tempfile.TemporaryDirectory() as td:
            folder=Path(td)
            for name,doc in rep.items():
                (folder/name).write_text(json.dumps(doc),encoding='utf-8')
            with patch('app.analysis.short_wrapper.export_or_load',return_value=(
                 {0x2400:sample()},{'mode':'SHA_VERIFIED_CACHE','count':1})) as mocked:
                report=run_automatic_recovery(folder,known_inventory=k,target_inventory=t,
                    cache_root=folder/'analysis_cache',progress=lambda x:None)
            self.assertTrue(mocked.called)
            self.assertEqual(report['v121_short_wrapper_count'],1)
            self.assertEqual(report['v121_short_wrapper_export'],'SHA_VERIFIED_CACHE')
            post=json.loads((folder/'evidence_resolution_review.json').read_text())
            prev=json.loads((folder/'evidence_resolution_before_wrapper.json').read_text())
            self.assertEqual(prev['items'][0]['decision'],'UNRESOLVED_INCOMPLETE_RIVALS')
            self.assertIn(post['items'][0]['decision'],
                ('GUARDED_AUTO_HYPOTHESIS','PROMISING_NOT_VALIDATED'))
            self.assertEqual(post['items'][0]['rival_reasons'].get('SHORT_TERMINAL_CONTEXT_DISFAVORED'),1)
            self.assertFalse(list(folder.glob('*.toml')))

    def test_pipeline_direct_jmp_to_leader_vetoes_promotion(self):
        rep,k,t=fixture();t[2]['instruction_count']=3
        rep['joint_graph_review.json']['items'][0]['ranked_candidates']=[{'rva':'0x2400','score':1}]
        before=run(rep,k,t)
        after=run(rep,k,t,{0x2400:sample(kind='PURE_DIRECT_JUMP')})
        self.assertEqual(before['items'][0]['decision'],'UNRESOLVED_INCOMPLETE_RIVALS')
        self.assertEqual(after['items'][0]['decision'],'GENUINELY_AMBIGUOUS')
        self.assertEqual(after['items'][0]['rival_reasons']['WRAPPER_ALIASES_LEADER_POSSIBLE_ENTRY'],1)

    def test_source_retrospection_no_full_reanalysis(self):
        code=(Path(__file__).parent.parent/'ghidra_scripts/ExportShortWrapperSemantics.java').read_text()
        self.assertIn('getFunctionAt(addr)',code)
        self.assertIn('SHORT_WRAPPER_OK:',code)
        self.assertIn('has_memory_store',code)
        self.assertNotIn('getFunctions(true)',code)
        app=(Path(__file__).parent.parent/'app/core/analyzer_app.py').read_text()
        self.assertIn('--auto-wrappers',app)

if __name__=='__main__':unittest.main()
