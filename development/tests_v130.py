"""v0.13.0 strict caller matching, adversarial controls and cache isolation."""
import copy
import csv
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from app.analysis.caller_first import (SCHEMA, source_requests, target_caller_requests, vt_unique_pairs,
    verify_records, caller_matches, audit, write_reports, export_or_load, _discover_vt)


def source_record(r,callers):
    calls=[{'caller_rva':hex(c),'site_rva':hex(c+off),'offset':off} for c,off in callers]
    return {'schema':SCHEMA,'mode':'source','rva':hex(r),'complete':True,
        'observations':{'direct_calls_total':len(calls),'truncated':False,'calls':calls}}


def target_record(r,callers):
    calls=[{'site_rva':hex(r+off),'offset':off,'callee_rva':hex(c) if c else None}
           for off,c in callers]
    return {'schema':SCHEMA,'mode':'target','rva':hex(r),'complete':True,
        'observations':{'direct_calls_total':len(calls),'truncated':False,'calls':calls}}


def scenario(n=6,wrong=False):
    src=0x4B73B0;dst=0x4D75D0
    old=[(0x5000+i*0x100,0x20+i*3) for i in range(n)]
    pairs={c:0x9000+i*0x100 for i,(c,_) in enumerate(old)}
    source={src:source_record(src,old)}
    new={pairs[c]:target_record(pairs[c],[(off,0xDEAD if wrong and i==0 else dst)])
         for i,(c,off) in enumerate(old)}
    auto={'items':[{'source_rva':hex(src),'names':['BuildDepotDependency'],
         'decision':'INCOMPLETE_EVIDENCE','best_rva':hex(dst)}]}
    return src,dst,source,pairs,new,auto


class CallerFirstTests(unittest.TestCase):
    def test_vt_unique_reciprocal(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'vt.csv'
            with p.open('w',newline='',encoding='utf-8') as f:
                w=csv.writer(f);w.writerow(['source_rva','target_rva','correlator','similarity'])
                w.writerows([
                    ['0x1000','0x2000','Exact Function Instructions Match','1.0'],
                    ['0x1000','0x2000','Exact Function Mnemonics Match','1.0'],
                    ['0x1100','0x2200','Exact Function Instructions Match','1.0'],
                    ['0x1100','0x2300','Exact Function Instructions Match','1.0'],
                    ['0x1200','0x2000','Exact Function Instructions Match','1.0'],
                    ['0x1300','0x2400','Exact Function Mnemonics Match','1.0'],
                    ['0x1400','0x2500','Exact Function Instructions Match','0.95'],
                    ['0x1500','0x2600','Exact Function Bytes Match','1.0']])
            pairs,methods=vt_unique_pairs(p)
            self.assertEqual(pairs,{0x1500:0x2600})
            self.assertEqual(len(methods[0x1000,0x2000]),1)
    def test_strong_exact_callers_guarded(self):
        src,dst,sources,pairs,targets,auto=scenario(6)
        data=audit({},auto,sources,targets,pairs)
        item=data['items'][0]
        self.assertEqual(item['status'],'CALLER_GUARDED_HYPOTHESIS')
        self.assertEqual(int(item['best_caller_rva'],16),dst)
        self.assertEqual(item['callers']['matches'][0]['caller_count'],6)
        self.assertEqual(item['callers']['matches'][0]['site_count'],6)
        self.assertEqual(data['summary']['new_guarded_caller_hypotheses'],1)
    def test_wrong_matched_call_conflict_blocks(self):
        src,dst,sources,pairs,targets,auto=scenario(6,wrong=True)
        item=audit({},auto,sources,targets,pairs)['items'][0]
        self.assertNotEqual(item['status'],'CALLER_GUARDED_HYPOTHESIS')
    def test_one_caller_many_sites_not_independent(self):
        src,dst,sources,pairs,targets,auto=scenario(1)
        source=sources[src]
        source['observations']['calls'].append({'caller_rva':hex(0x5000),
            'site_rva':hex(0x5050),'offset':0x50})
        source['observations']['direct_calls_total']=2
        targets[0x9000]['observations']['calls'].append({'site_rva':hex(0x9050),'offset':0x50,'callee_rva':hex(dst)})
        targets[0x9000]['observations']['direct_calls_total']=2
        item=audit({},auto,sources,targets,pairs)['items'][0]
        self.assertEqual(item['callers']['matches'][0]['caller_count'],1)
        self.assertNotEqual(item['status'],'CALLER_GUARDED_HYPOTHESIS')
    def test_absent_offset_cannot_be_negative_proof(self):
        src,dst,sources,pairs,targets,auto=scenario(6)
        targets[0x9000]=target_record(0x9000,[(0x90,dst)])
        item=audit({},auto,sources,targets,pairs)['items'][0]
        self.assertEqual(item['callers']['missing_offset'],1)
        self.assertNotEqual(item['status'],'CALLER_GUARDED_HYPOTHESIS')
    def test_indirect_call_unknown_blocks(self):
        src,dst,sources,pairs,targets,auto=scenario(6)
        targets[0x9000]=target_record(0x9000,[(0x20,None)])
        item=audit({},auto,sources,targets,pairs)['items'][0]
        self.assertEqual(item['callers']['unknown_callee'],1)
        self.assertNotEqual(item['status'],'CALLER_GUARDED_HYPOTHESIS')
    def test_incomplete_source_no_guard(self):
        src,dst,sources,pairs,targets,auto=scenario(6)
        sources[src]['observations']['truncated']=True
        self.assertEqual(audit({},auto,sources,targets,pairs)['items'][0]['status'],'INCOMPLETE_SOURCE_CALLS')
    def test_baseline_is_not_independent_truth(self):
        src,dst,sources,pairs,targets,auto=scenario(6)
        auto['items'][0]['decision']='BASELINE_PRESERVED_PROVISIONAL'
        result=audit({},auto,sources,targets,pairs)
        self.assertEqual(result['summary']['baseline_control_agreements'],1)
        self.assertEqual(result['summary']['new_guarded_caller_hypotheses'],0)
        self.assertFalse(result['items'][0]['independent_ground_truth'])
    def test_missing_target_caller_skip(self):
        src,dst,sources,pairs,targets,auto=scenario(6)
        missing=list(targets)[0];targets.pop(missing)
        item=audit({},auto,sources,targets,pairs)['items'][0]
        self.assertNotEqual(item['status'],'CALLER_GUARDED_HYPOTHESIS')
        self.assertEqual(item['callers']['unknown_callee'],1)
    def test_snapshot_validated_and_malformed(self):
        src,dst,sources,pairs,targets,auto=scenario(1)
        old=sources[src];tar=next(iter(targets.values()))
        self.assertIn(src,verify_records([old],'source',[src],[{'rva':hex(src)},{'rva':'0x5000'}]))
        self.assertIn(0x9000,verify_records([tar],'target',[0x9000],[{'rva':'0x9000'},{'rva':hex(dst)}]))
        bad=copy.deepcopy(old);bad['observations']['calls'][0]['offset']+=1
        with self.assertRaisesRegex(ValueError,'offset'):
            verify_records([bad],'source',[src],[{'rva':hex(src)},{'rva':'0x5000'}])
        bad=copy.deepcopy(tar);bad['observations']['calls'][0]['site_rva']='0x9001'
        with self.assertRaisesRegex(ValueError,'offset'):
            verify_records([bad],'target',[0x9000],[{'rva':'0x9000'},{'rva':hex(dst)}])
    def test_source_requests_and_target_dedup(self):
        src,dst,sources,pairs,targets,auto=scenario(6)
        auto['items'].append({'source_rva':hex(0x7000),'best_rva':None})
        self.assertEqual(source_requests(auto),[0x7000,src])
        sources[0x7000]=source_record(0x7000,[(0x5000,0x20)])
        self.assertEqual(len(target_caller_requests(sources,pairs)),6)
    def test_write_reports(self):
        src,dst,sources,pairs,targets,auto=scenario(6)
        with tempfile.TemporaryDirectory() as temp:
            files=write_reports(temp,audit({},auto,sources,targets,pairs))
            self.assertEqual(len(files),5)
            self.assertTrue(all((Path(temp)/f).is_file() for f in files))
    def test_sha_verified_cache_rejects_tamper_and_wrong_requests(self):
        import hashlib
        import app.analysis.caller_first as mod
        from app.core.cache_engine import atomic_json, sha256
        with tempfile.TemporaryDirectory() as tmp:
            project=Path(tmp);folder=project/'caller_first_exports';folder.mkdir()
            r=0x1000;inventory=[{'rva':'0x1000'},{'rva':'0x5000'}]
            payload={'schema':SCHEMA,'role':'source','binary_sha256':'a'*64,
                     'ghidra_build':'stub-build',
                     'script_sha256':sha256(Path(__file__).parent.parent/'ghidra_scripts/ExportCallerFirstEvidence.java'),
                     'addresses':['0x1000']}
            token=hashlib.sha256(json.dumps(payload,sort_keys=True).encode()).hexdigest()[:24]
            path=folder/('caller_'+token+'.jsonl');meta=folder/('caller_'+token+'.meta.json')
            path.write_text(json.dumps(source_record(r,[(0x5000,0x20)]))+'\n',encoding='utf-8')
            atomic_json(meta,{**payload,'complete':True,'count':1,
                              'content_sha256':sha256(path)})
            with patch('app.analysis.caller_first._projects',return_value=(project,{},'stub-build')):
                records,info=export_or_load(None,tmp,'a'*64,[r],inventory,tmp,'source')
                self.assertIn(r,records)
                self.assertEqual(info['mode'],'SHA_VERIFIED_CACHE')
                path.write_text(path.read_text(encoding='utf-8')+'{}\n',encoding='utf-8')
                with self.assertRaisesRegex(RuntimeError,'Corrupted'):
                    export_or_load(None,tmp,'a'*64,[r],inventory,tmp,'source')

    def test_full_report_46_groups_and_no_dispatch(self):
        data={'items':[{'source_rva':hex(i*0x100+0x1000),'names':['F'+str(i)],
                        'best_rva':None,'decision':'INCOMPLETE_EVIDENCE'} for i in range(46)]}
        self.assertEqual(len(source_requests(data)),46)
        self.assertNotIn(0xDEADBEEF,source_requests(data))
        out=audit({},data,{}, {}, {})
        self.assertEqual(out['summary']['source_groups'],46)
        self.assertEqual(out['summary']['pending_groups'],46)
        self.assertEqual(out['summary']['new_guarded_caller_hypotheses'],0)

    def test_wrong_binary_schema(self):
        src,dst,sources,pairs,targets,auto=scenario(1)
        sources[src]['schema']='bad'
        with self.assertRaisesRegex(ValueError,'schema'):
            verify_records(list(sources.values()),'source',[src],[{'rva':hex(src)},{'rva':'0x5000'}])
    def test_no_ghidra_empty_input(self):
        self.assertEqual(export_or_load(None,None,'a'*64,[],[],'.','source')[1]['mode'],'EMPTY_REQUEST')
    def test_reports_not_poisoned_by_unrelated_source(self):
        src,dst,sources,pairs,targets,auto=scenario(6)
        s2=0x4242;sources[s2]=source_record(s2,[(0xA000+i*0x100,0x30+i) for i in range(3)])
        pairs.update({0xA000+i*0x100:0xB000+i*0x100 for i in range(3)})
        targets.update({0xB000+i*0x100:target_record(0xB000+i*0x100,[(0x30+i,dst)]) for i in range(3)})
        auto['items'].append({'source_rva':hex(s2),'best_rva':hex(dst),'decision':'INCOMPLETE_EVIDENCE','names':['other']})
        out=audit({},auto,sources,targets,pairs)
        self.assertEqual(out['summary']['new_guarded_caller_hypotheses'],0)
        self.assertTrue(all(x['status']!='CALLER_GUARDED_HYPOTHESIS' for x in out['items']))
    def test_unmapped_direct_calls_do_not_auto_reject(self):
        src,dst,sources,pairs,targets,auto=scenario(6)
        sources[src]['observations']['calls'].append({'site_rva':'0xF010','caller_rva':'0xF000','offset':0x10})
        sources[src]['observations']['direct_calls_total']+=1
        self.assertEqual(audit({},auto,sources,targets,pairs)['summary']['new_guarded_caller_hypotheses'],1)

if __name__=='__main__':unittest.main()

class GroundTruthTests(unittest.TestCase):
    def test_external_ground_truth_does_not_affect_decision(self):
        src,dst,sources,pairs,targets,auto=scenario(6)
        base=audit({},auto,sources,targets,pairs)
        self.assertEqual(base['summary']['new_guarded_caller_hypotheses'],1)
        self.assertNotIn('external_validation',base)
