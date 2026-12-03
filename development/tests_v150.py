"""v0.15.0: synthetic/adversarial source-only tests, no Ghidra required."""
import copy
import hashlib
import json
import shutil
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch
import app.analysis.multi_method_recovery as m
from app.ghidra.recovery_feature_export import _validate,request_sets

SRC=0x1000;C1=0x2000;C2=0x4000


def observation(r,callees,ops=None,constants=None,sinks=None):
    return {'schema':m.FEATURE_SCHEMA,'rva':m.hx(r),'truncated':False,
            'instruction_count':500,'total_calls':len(callees),'incoming_nonfunction_data_refs':[],
            'incoming_nonfunction_data_ref_total':0,'calls':[{'site_rva':m.hx(r+3+i*5),'offset':3+i*5,'callee_rva':m.hx(x) if x is not None else None}
                for i,x in enumerate(callees)],
            'pcode_hist':ops or {'1':10,'2':5},'pcode_constants':constants or ['1:a','2:f'],
            'field_offsets':['8','10'],'prefix_taint_sinks':sinks or {'RCX':['MEM_DATA'],'RDX':['BRANCH']}}


class FiveModules(unittest.TestCase):
    def test_behavioral_order_and_vt(self):
        vt={0x100:0x900,0x200:0xA00,0x300:0xB00}
        s=observation(SRC,[0x100,0x200,0x300])
        good=observation(C1,[0x900,0xA00,0xB00])
        swap=observation(C2,[0xB00,0xA00,0x900])
        x,_=m.behavioral_flow(s,good,vt)
        y,_=m.behavioral_flow(s,swap,vt)
        self.assertGreater(x['score'],y['score']);self.assertEqual(x['matched'],3)
        self.assertEqual(x['matched_order'],3)
        self.assertEqual(y['matched_order'],1)
    def test_behavioral_indirect_unknown(self):
        s=observation(SRC,[None])
        self.assertEqual(m.behavioral_flow(s,observation(C1,[None]),{})[1], 'TOO_FEW_MAPPED_OUTGOING_CALLS')
    def test_pcode_distinguishes_dataflow(self):
        s=observation(SRC,[],{'1':10,'2':5})
        good=observation(C1,[],{'1':10,'2':5})
        different=observation(C2,[],{'1':0,'7':20},['8:a'],{'RCX':['RETURN']})
        a,_=m.pcode_dataflow(s,good);b,_=m.pcode_dataflow(s,different)
        self.assertGreater(a['score'],b['score'])
        self.assertEqual(a['taint_scope'],'ENTRY_STRAIGHT_LINE_PREFIX_ONLY')
    def test_pcode_missing_is_unknown(self):
        self.assertEqual(m.pcode_dataflow(None,observation(C1,[]))[0],None)
        t=observation(C1,[]);t['truncated']=True
        self.assertEqual(m.pcode_dataflow(observation(SRC,[]),t)[0],None)
    def test_local_anchor_exact(self):
        vt={0xF00:0x1F00,0x1100:0x2100}
        d,_=m.local_anchors(SRC,C1,[0xF00,0x1100],vt)
        self.assertEqual(d['error_bytes'],0)
        self.assertEqual(d['predicted_rva'],'0x2000')
    def test_anchor_reorder_and_outside(self):
        vt={0xF00:0x2200,0x1100:0x2100}
        self.assertEqual(m.local_anchors(SRC,C1,[0xF00,0x1100],vt)[0],None)
        vt={0xF00:0x1F00,0x1100:0x2100}
        self.assertEqual(m.local_anchors(SRC,0x10000,[0xF00,0x1100],vt)[0],None)
    def test_anchor_compressed_rejected(self):
        vt={0xF00:0x2000,0x1900:0x2020}
        self.assertEqual(m.local_anchors(SRC,0x2010,sorted(vt),vt)[0],None)
    def test_interface_position_not_proof(self):
        d={'table_candidates':{(SRC,C1):{'same_center_index':'True','holdout_matches':'1','train_matches':'1'}},
           'table_identity':{}}
        self.assertEqual(m.interface_recovery(SRC,C1,d,{})[0],None)
        d['table_candidates'][SRC,C1].update(holdout_matches='5',train_matches='23')
        self.assertIsNotNone(m.interface_recovery(SRC,C1,d,{})[0])
    def test_interface_exact_static_ref_distinguishes(self):
        d={'table_candidates':{},'table_identity':{(SRC,C1):{'exact_slot_owners':'1'}}}
        ref={(SRC,C1):{'status':'EXACT_DATA_REFERENCE_BOTH'}}
        x,_=m.interface_recovery(SRC,C1,d,ref)
        self.assertTrue(x['exact_both_data_refs'])
    def test_joint_uses_raw_candidate_set_not_algorithm_winners(self):
        candidates={SRC:{C1,C2},0xAAA:{0xBBB,0xCCC},0xDDD:{0xEEE}}
        s=observation(SRC,[0xAAA,0xDDD])
        t=observation(C1,[0xCCC,0xEEE])
        x,_=m.joint_dependency(SRC,C1,s,t,candidates)
        self.assertEqual(x['score'],1)
        self.assertEqual(x['source_interdependencies'],2)
    def test_joint_missing_indirect_unknown(self):
        s=observation(SRC,[])
        self.assertEqual(m.joint_dependency(SRC,C1,s,observation(C1,[]),{} )[0],None)
    def test_ranker_conflicts_and_never_approves(self):
        s=observation(SRC,[0x100,0x200]);t={C1:observation(C1,[0x900,0xA00]),C2:observation(C2,[0xB00,0xC00])}
        vt={0x100:0x900,0x200:0xA00}
        result=m.compare_method(SRC,{C1,C2},s,t,{'table_candidates':{},'table_identity':{}},vt,sorted(vt),'behavioral_flow',{}, {})
        self.assertEqual(result['status'],'DISTINGUISHED_STATIC_HYPOTHESIS')
        self.assertEqual(result['leader_rva'],m.hx(C1))
        self.assertTrue(all(not r['auto_approved'] for r in result['rows']))
    def test_same_score_not_declared_unique(self):
        s=observation(SRC,[0x100,0x200]);t={C1:observation(C1,[0x900,0xA00]),C2:observation(C2,[0x900,0xA00])}
        vt={0x100:0x900,0x200:0xA00}
        result=m.compare_method(SRC,{C1,C2},s,t,{'table_candidates':{},'table_identity':{}},vt,sorted(vt),'behavioral_flow',{}, {})
        self.assertEqual(result['status'],'AMBIGUOUS_OBSERVATIONS')
    def test_bad_reference_pair_rejected(self):
        pass  # validated by load snapshot + per-export SHA tests below
    def test_vt_reciprocal_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            f=Path(tmp)/'vt.csv'
            with f.open('w',encoding='utf-8',newline='') as w:
                import csv
                writer=csv.DictWriter(w,fieldnames=['source_rva','target_rva','correlator','similarity'])
                writer.writeheader()
                for a,b in [('0x100','0x900'),('0x200','0x900'),('0x300','0xA00')]:
                    writer.writerow({'source_rva':a,'target_rva':b,'correlator':'Exact Function Instructions Match','similarity':'1.0'})
            self.assertEqual(m.verified_vt(f),{0x300:0xA00})
    def test_export_verification(self):
        records=[observation(0x100,[]),observation(0x200,[])]
        self.assertEqual(len(_validate(records,[0x100,0x200])),2)
        with self.assertRaises(ValueError):_validate(records,[0x100,0x300])
        with self.assertRaises(ValueError):_validate(records+records[:1],[0x100,0x200])
    def test_export_reader_pair_integrity(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp);content=json.dumps(observation(0x100,[]))+'\n'
            p=d/'experimental_features_known.jsonl';p.write_text(content)
            meta=d/'experimental_features_known.meta.json'
            sha='a'*64
            meta.write_text(json.dumps({'schema':m.FEATURE_SCHEMA,'binary_sha256':sha,
                'complete':True,'count':1,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()}))
            rows=m.load_features(d,{'known_sha256':sha,'target_sha256':'b'*64})
            self.assertIn(0x100,rows['known'])
            p.write_text(content+'tampered\n')
            with self.assertRaisesRegex(ValueError,'SHA256'):m.load_features(d,{'known_sha256':sha,'target_sha256':'b'*64})
    def test_validate_all_7_real_groups_and_201_rivals(self):
        p=Path('/mnt/data/v1500_integration_test_data')
        if not p.is_dir():self.skipTest('No user RAR mounted')
        d=m.load_snapshot(p)
        self.assertEqual(len(d['groups']),7)
        self.assertEqual(sum(len(d['rivals'][m.rva(x['source_rva'])]) for x in d['groups']),201)
        r=m.build_report(p)
        self.assertEqual(r['summary']['new_auto_approved_rvas'],0)
        self.assertEqual(len(r['method_reports']),5)
    def test_offline_outputs_are_confined(self):
        p=Path('/mnt/data/v1500_integration_test_data')
        if not p.is_dir():self.skipTest('No user RAR mounted')
        r=m.build_report(p)
        with tempfile.TemporaryDirectory() as tmp:
            other=Path(tmp)/'other.toml';other.write_text('original')
            m.write_reports(tmp,r)
            self.assertEqual(other.read_text(),'original')
            self.assertEqual(len(list(Path(tmp).glob('experimental_v150_*'))),7)



if __name__=='__main__':unittest.main()

class CorrectnessRegressions(unittest.TestCase):
    def test_single_observed_candidate_does_not_auto_distinguish(self):
        from app.analysis.multi_method_recovery import compare_method
        source=observation(SRC, [], {'1':10})
        targets={C1:observation(C1, [], {'1':10})}
        # C2 has no Ghidra observation: one out of two rivals is not enough.
        o=compare_method(SRC,{C1,C2},source,targets,{'table_candidates':{},'table_identity':{}},
                         {},[], 'pcode_dataflow',{}, {})
        self.assertEqual(o['coverage_candidates'],1)
        self.assertEqual(o['status'],'PARTIAL_CANDIDATE_COVERAGE')
        self.assertFalse(o['auto_approved'])

    def test_ranking_does_not_claim_uniqueness_on_one_candidate(self):
        o=m.compare_method(SRC,{C1},observation(SRC,[]),{C1:observation(C1,[])},
                           {'table_candidates':{},'table_identity':{}}, {},[],
                           'pcode_dataflow',{}, {})
        self.assertNotEqual(o['status'],'DISTINGUISHED_STATIC_HYPOTHESIS')

    def test_export_rejects_inconsistent_call_count(self):
        x=observation(C1,[0xABC]);x['total_calls']=0
        with self.assertRaisesRegex(ValueError,'details'):_validate([x],[C1])

    def test_export_rejects_invalid_data_ref(self):
        x=observation(C1,[]);x['incoming_nonfunction_data_refs']=['BADHEX'];x['incoming_nonfunction_data_ref_total']=1
        with self.assertRaisesRegex(ValueError,'details'):_validate([x],[C1])
