"""v0.12.2 targeted regression: prior focused evidence must survive wrapper reruns."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.analysis.automatic_recovery import run_automatic_recovery
from app.core.cache_engine import PROJECT_NAME, sha256, atomic_json
from app.analysis.evidence_union import load_union, _merge_overlap
from app.analysis.focused_evidence import _request_id
from app.analysis.short_call_targets import SCHEMA as CALL_SCHEMA, validate_snapshot, select_call_requests
from tests_v110 import PAIR, fixture,record
from tests_v121 import sample


def _cache(root,digest,rows):
    from app.core.cache_engine import resource_dir
    root=Path(root); project=root/digest/'ghidra_demo'
    project.mkdir(parents=True)
    (project/(PROJECT_NAME+'.gpr')).write_text('stub')
    (project/(PROJECT_NAME+'.rep')).mkdir()
    atomic_json(project/'analysis_ok.json',{'dll_sha256':digest,
                                           'ghidra_build_fingerprint':'TEST_BUILD'})
    script_sha=sha256(resource_dir()/'ExportRvaFocusedEvidence.java')
    addresses=[row['rva'] for row in rows]
    key=_request_id(digest,'TEST_BUILD',script_sha,addresses)
    folder=project/'focused_evidence_exports';folder.mkdir()
    path=folder/('focused_'+key+'.jsonl')
    path.write_text(''.join(json.dumps(row)+'\n' for row in rows),encoding='utf-8')
    manifest=folder/('focused_'+key+'.meta.json')
    atomic_json(manifest,{'complete':True,'binary_sha256':digest,
        'ghidra_build':'TEST_BUILD','script_sha256':script_sha,'addresses':addresses,
        'content_sha256':sha256(path),'function_count':len(rows)})
    return project,path,manifest


def call_record(r=0x2400):
    return {'schema':CALL_SCHEMA,'rva':hex(r),'instruction_count':3,
        'has_return_instruction':False,'has_jump_instruction':False,'complete':True,
        'instructions':[{'rva':hex(r+i),'mnemonic':m,'flow_kind':'x'}
                        for i,m in enumerate(('MOV','CALL','NOP'))],
        'calls':[{'site_rva':hex(r+1),'mnemonic':'CALL',
          'flow_is_computed':False,'direct_target_rva':'0xDEADBEEF',
          'target_function_entry_rva':None,'target_is_function_entry':False,
          'target_is_thunk':None,'target_has_no_return':None,
          'target_name_hint':None,'instruction_fallthrough_rva':hex(r+2),
          'target_resolution':'NO_FUNCTION_AT_TARGET'}]}


class EvidenceUnion122(unittest.TestCase):
    def test_old_focused_export_survives_offline_and_is_non_mutating(self):
        _,known,target=fixture()
        target[2]['reference_features_truncated']=True
        focused=copy.deepcopy(target[2]); focused['reference_features_truncated']=False
        focused['string_reference_tokens']=['S:recovered']
        old=copy.deepcopy(target)
        with tempfile.TemporaryDirectory() as tmp:
            _cache(tmp,PAIR['target_sha256'],[focused])
            k,t,info=load_union(known,target,tmp,PAIR)
            self.assertEqual(info['total_unique_overlays'],1)
            self.assertEqual(info['mode'],'SHA_VERIFIED_UNION')
            self.assertFalse(t[2]['reference_features_truncated'])
            self.assertEqual(t[2]['string_reference_tokens'],['S:recovered'])
            self.assertEqual(target,old)
            self.assertIsNot(t[2],target[2])

    def test_corrupted_snapshot_digest_rejected(self):
        _,known,target=fixture()
        with tempfile.TemporaryDirectory() as tmp:
            _,path,_=_cache(tmp,PAIR['target_sha256'],[target[2]])
            path.write_text(path.read_text()+'\n',encoding='utf-8')
            with self.assertRaisesRegex(RuntimeError,'changed'):
                load_union(known,target,tmp,PAIR)

    def test_mismatched_hash_never_overlays(self):
        _,known,target=fixture()
        invalid=copy.deepcopy(target[2]);invalid['byte_sha256']='0'*64
        with tempfile.TemporaryDirectory() as tmp:
            _cache(tmp,PAIR['target_sha256'],[invalid])
            with self.assertRaisesRegex(ValueError,'immutable'):
                load_union(known,target,tmp,PAIR)

    def test_incompatible_complete_snapshots_rejected(self):
        original={'string_reference_tokens':['S:A'],'reference_features_truncated':False,
                  'direct_call_targets':[],'direct_call_targets_truncated':False,
                  'data_reference_tokens':[]}
        other=copy.deepcopy(original);other['string_reference_tokens']=['S:B']
        with self.assertRaisesRegex(ValueError,'Contradictory'):
            _merge_overlap(original,other)

    def test_report_only_not_promoted(self):
        with tempfile.TemporaryDirectory() as temp:
            k,t,info=load_union(None,None,temp,PAIR)
            self.assertEqual((k,t),(None,None))
            self.assertEqual(info['mode'],'REPORT_ONLY_NO_INVENTORY')

    def test_report_only_pipeline_no_false_confirmation(self):
        rep,_,_=fixture()
        with tempfile.TemporaryDirectory() as td:
            folder=Path(td)
            for name,doc in rep.items():
                (folder/name).write_text(json.dumps(doc),encoding='utf-8')
            result=run_automatic_recovery(folder,progress=lambda _:None)
            self.assertEqual(result['inventory_mode'],'REPORT_ONLY')
            self.assertEqual(result['v122_union_mode'],'REPORT_ONLY_NO_INVENTORY')
            self.assertEqual(result['v120_guarded_hypotheses'],0)
            self.assertTrue((folder/'evidence_union_review.json').is_file())
            self.assertFalse(list(folder.glob('*.toml')))

    def test_different_project_sha_not_used(self):
        _,known,target=fixture()
        with tempfile.TemporaryDirectory() as tmp:
            _cache(tmp,'f'*64,[target[2]])
            _,t,info=load_union(known,target,tmp,PAIR)
            self.assertEqual(info['total_unique_overlays'],0)
            self.assertEqual(t,target)

    def test_pipeline_reuses_recovered_features_during_wrapper_rescore(self):
        rep,k,t=fixture()
        rival=record(0x2400,'4'*64,strings=('S:old',))
        rival['instruction_count']=3
        rival['reference_features_truncated']=True
        t[2]=rival
        rep['joint_graph_review.json']['items'][0]['ranked_candidates']=[{'rva':'0x2400','score':1}]
        new_t=copy.deepcopy(t)
        new_t[2]['reference_features_truncated']=False
        new_t[2]['string_reference_tokens']=['S:old','S:recovered']
        with tempfile.TemporaryDirectory() as td:
            folder=Path(td)
            for name,doc in rep.items():
                (folder/name).write_text(json.dumps(doc),encoding='utf-8')
            status={'schema':'dll_analyzer_evidence_union_v122_v1',
                    'mode':'SHA_VERIFIED_UNION','total_unique_overlays':1,
                    'roles':{},'before_decisions':{},'after_decisions':{}}
            with patch('app.analysis.evidence_union.load_union',return_value=(k,new_t,status)),\
                 patch('app.analysis.short_wrapper.export_or_load',return_value=(
                     {0x2400:sample()},{'mode':'SHA_VERIFIED_CACHE','count':1})):
                result=run_automatic_recovery(folder,known_inventory=k,
                    target_inventory=t,cache_root=folder/'cache',progress=lambda _:None)
            final=json.loads((folder/'evidence_resolution_review.json').read_text())
            self.assertEqual(result['v122_union_rows'],1)
            self.assertEqual(result['v121_short_wrapper_count'],1)
            self.assertNotIn('0x2400',final['focused_requests']['target'])
            self.assertEqual(final['summary']['short_wrapper_records_used'],1)
            self.assertEqual(final['evidence_union']['total_unique_overlays'],1)
            self.assertNotIn('NEEDS_FOCUSED_GHIDRA',
                {i['decision'] for i in final['items']})
            self.assertFalse(list(folder.glob('*.toml')))


class CallTarget122(unittest.TestCase):
    def test_unknown_direct_target_is_not_equivalence_proof(self):
        row=record(0x2400,'4'*64);row['instruction_count']=3
        wrap={0x2400:{'instruction_count':3,'has_call':True,'complete':True}}
        result=validate_snapshot([call_record()],[0x2400],[row],wrap)
        self.assertEqual(result[0x2400]['calls'][0]['target_resolution'],'NO_FUNCTION_AT_TARGET')
        self.assertIsNone(result[0x2400]['calls'][0]['target_has_no_return'])
        self.assertEqual(select_call_requests(wrap),[0x2400])

    def test_reject_missing_call(self):
        row=record(0x2400,'4'*64);row['instruction_count']=3
        doc=call_record();doc['calls']=[]
        with self.assertRaisesRegex(ValueError,'at least one CALL'):
            validate_snapshot([doc],[0x2400],[row],{0x2400:{'instruction_count':3,'has_call':True}})

    def test_reject_wrong_site(self):
        row=record(0x2400,'4'*64);row['instruction_count']=3
        doc=call_record();doc['calls'][0]['site_rva']='0x9999'
        with self.assertRaisesRegex(ValueError,'absent'):
            validate_snapshot([doc],[0x2400],[row],{0x2400:{'instruction_count':3,'has_call':True}})

    def test_reject_claimed_indirect_direct_target(self):
        row=record(0x2400,'4'*64);row['instruction_count']=3
        doc=call_record();doc['calls'][0]['target_resolution']='INDIRECT_OR_UNKNOWN'
        with self.assertRaisesRegex(ValueError,'Unknown CALL'):
            validate_snapshot([doc],[0x2400],[row],{0x2400:{'instruction_count':3,'has_call':True}})

    def test_reject_count_mismatch_and_unexpected_rva(self):
        row=record(0x2400,'4'*64);row['instruction_count']=4
        with self.assertRaises(ValueError):
            validate_snapshot([call_record()],[0x2400],[row],{0x2400:{'instruction_count':4,'has_call':True}})
        with self.assertRaises(ValueError):
            validate_snapshot([call_record()],[0x2500],[row],{0x2400:{'instruction_count':3,'has_call':True}})

    def test_select_calls_only_for_complete_short_functions(self):
        data={0x10:{'has_call':True,'complete':True,'instruction_count':3},
              0x20:{'has_call':False,'complete':True,'instruction_count':3},
              0x30:{'has_call':True,'complete':False,'instruction_count':3},
              0x40:{'has_call':True,'complete':True,'instruction_count':12}}
        self.assertEqual(select_call_requests(data),[0x10])

    def test_cli_flags_connected(self):
        app=(Path(__file__).parent.parent/'app/core/analyzer_app.py').read_text(encoding='utf-8')
        self.assertIn('--auto-call-targets',app)
        self.assertIn('call_ghidra=a.ghidra if a.auto_call_targets else None',app)
        js=(Path(__file__).parent.parent/'ghidra_scripts/ExportShortCallTargets.java').read_text(encoding='utf-8')
        self.assertIn('SHORT_CALL_TARGET_OK:',js)
        self.assertIn('hasNoReturn()',js)
        self.assertNotIn('getFunctions(true)',js)

if __name__=='__main__':unittest.main()
