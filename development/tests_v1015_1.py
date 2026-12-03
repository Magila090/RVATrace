"""v0.10.15.1 regression: 27-Pcode diagnostic, ambiguity, cached rescore."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from app.core.cache_engine import sha256,resource_dir
from app.analysis.owner_flow_verify import (
    evidence_score,evaluate_flows,write_owner_flow_report,owner_requests,request_text,
    _read_previous_validated_cache,rescore_owner_flow_from_cache)
from app.analysis.table_usage_verify import _request_text as table_request_text
from tests_v1013 import selection,reference,table
from tests_v1015 import flow


def short_27(owner,tag,site):
    obj=flow(owner,tag,site,number=60)
    obj['pcode_tokens']=obj['pcode_tokens'][:27]
    obj['pcode_count_exported']=27
    return obj


def fixture_table_export(folder,role,binary_sha,table_req,refs):
    fn=Path(folder)/role/'table_use_exports'/'table_uses_fake.jsonl'
    fn.parent.mkdir(parents=True,exist_ok=True)
    rows=[table(k,refs.get(k,[]),slots=n) for k,n in table_req.items()]
    fn.write_text(''.join(json.dumps(r)+'\n' for r in rows),encoding='utf-8')
    meta={'complete':True,'schema':1,'binary_sha256':binary_sha,'program_name':'steamclient64.dll',
          'exporter_sha256':sha256(resource_dir()/'ExportTableUseContext.java'),
          'request_sha256':hashlib.sha256(table_request_text(table_req).encode()).hexdigest(),
          'output_sha256':sha256(fn),'row_count':len(rows),'ghidra_fingerprint':'mock'}
    fn.with_suffix('.meta.json').write_text(json.dumps(meta))
    return str(fn)


def fixture_owner_export(folder,role,binary_sha,records):
    fn=Path(folder)/role/'owner_flow_exports'/'owner_flow_fake.jsonl'
    fn.parent.mkdir(parents=True,exist_ok=True)
    fn.write_text(''.join(json.dumps(r)+'\n' for r in records.values()),encoding='utf-8')
    requests={o:[s['site_rva'] for s in row['sites']] for o,row in records.items()}
    meta={'complete':True,'schema':1,'binary_sha256':binary_sha,'program_name':'steamclient64.dll',
          'exporter_sha256':sha256(resource_dir()/'ExportOwnerFlow.java'),
          'request_sha256':hashlib.sha256(request_text(requests).encode()).hexdigest(),
          'output_sha256':sha256(fn),'row_count':len(records),'ghidra_fingerprint':'mock'}
    fn.with_suffix('.meta.json').write_text(json.dumps(meta))
    return str(fn)


class OwnerFlowHotfixTests(unittest.TestCase):
    def test_real_length_27_pcode_is_comparable(self):
        a=short_27('0x8000','A','0x8020')
        b=short_27('0xA000','A','0xA020')
        score=evidence_score(a,b)
        self.assertTrue(score['diagnostic_scored'])
        self.assertTrue(score['comparable'])
        self.assertEqual(score['independent_score'],1.0)
        self.assertEqual(score['reason'],'COMPARABLE')

    def test_repetitive_tokens_cannot_count_as_valid_owner(self):
        a=short_27('0x8000','A','0x8020');b=short_27('0xA000','A','0xA020')
        a['pcode_tokens']=['COPY:2:TMP:REG']*27
        b['pcode_tokens']=['COPY:2:TMP:REG']*27
        metric=evidence_score(a,b)
        self.assertTrue(metric['diagnostic_scored'])
        self.assertFalse(metric['comparable'])
        self.assertEqual(metric['reason'],'INSUFFICIENT_FEATURE_DIVERSITY')

    def test_all_36_owners_equal_cannot_be_approved(self):
        sel=selection()
        src={'0x1000':table('0x1000',[reference(0,'0x8000')])}
        targets={}
        flows={}
        refs_a=[];refs_b=[]
        for i in range(36):
            addr='0x'+format(0xA000+i*0x100,'X')
            refs=(refs_a if i<18 else refs_b)
            refs.append(reference(i%18,addr))
            flows[addr]=short_27(addr,'A','0x'+format(int(addr,16)+32,'X'))
        targets['0x2000']=table('0x2000',refs_a)
        targets['0x3000']=table('0x3000',refs_b)
        review=evaluate_flows(sel,src,targets,{'0x8000':short_27('0x8000','A','0x8020')},flows)
        audit=review['owner_comparisons'][0]
        self.assertEqual(audit['comparable_candidates'],36)
        self.assertEqual(audit['diagnostically_scored_candidates'],36)
        self.assertEqual(audit['top_tied_candidates'],36)
        self.assertEqual(audit['distinct_full_code_scores'],1)
        self.assertEqual(audit['decision'],'INDISTINGUISHABLE_OWNER_CONTEXT')
        self.assertEqual(review['summary']['automatic_approvals'],0)
        self.assertEqual(review['summary']['owner_leads'],0)
        self.assertTrue(all(x['status']=='NO_NEW_DISTINGUISHING_OWNER_FLOW' for x in review['items']))

    def test_missing_target_is_not_blended_with_short_code(self):
        sel=selection()
        src={'0x1000':table('0x1000',[reference(0,'0x8000')])}
        dst={'0x2000':table('0x2000',[reference(0,'0xA000')]),
             '0x3000':table('0x3000',[reference(0,'0xB000')])}
        flows={'0xA000':short_27('0xA000','A','0xA020'),
               '0xB000':short_27('0xB000','A','0xB020')}
        flows['0xB000']['status']='DECOMPILATION_FAILED'
        result=evaluate_flows(sel,src,dst,{'0x8000':short_27('0x8000','A','0x8020')},flows)
        audit=result['owner_comparisons'][0]
        self.assertEqual(audit['unavailable_exports'],1)
        self.assertEqual(audit['decision'],'INCOMPLETE_TARGET_OWNER_COVERAGE')

    def test_new_report_names_do_not_overwrite_original(self):
        sel=selection();s={'0x1000':table('0x1000',[reference(0,'0x8000')])}
        d={'0x2000':table('0x2000',[reference(0,'0xA000')]),
           '0x3000':table('0x3000',[reference(0,'0xB000')])}
        report=evaluate_flows(sel,s,d,{'0x8000':short_27('0x8000','A','0x8020')},
            {'0xA000':short_27('0xA000','A','0xA020'),
             '0xB000':short_27('0xB000','B','0xB020')})
        with tempfile.TemporaryDirectory() as tmp:
            original=Path(tmp,'owner_flow_review.json');original.write_text('keep me')
            result=write_owner_flow_report(tmp,report,prefix='owner_flow_recheck')
            self.assertEqual(original.read_text(),'keep me')
            self.assertEqual(len(result['files']),4)
            self.assertTrue(Path(tmp,'owner_flow_recheck_owner_candidates.csv').exists())

    def test_cache_integrity_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            sha='1'*64
            table_req={'0x1000':100}
            path=fixture_table_export(tmp,'known',sha,table_req,{})
            info={'path':path}
            result,_=_read_previous_validated_cache(info,table_req,'known','table',
                                                    sha,'steamclient64.dll')
            self.assertEqual(len(result),1)
            Path(path).write_text(Path(path).read_text()+'\n',encoding='utf-8')
            with self.assertRaisesRegex(ValueError,'SHA-256'):
                _read_previous_validated_cache(info,table_req,'known','table',sha,'steamclient64.dll')

    def test_offline_rescore_reads_old_cache_no_ghidra(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)
            sel=selection()
            known_ref={'0x1000':[reference(0,'0x8000')]}
            target_ref={'0x2000':[reference(0,'0xA000')],
                        '0x3000':[reference(0,'0xB000')]}
            kpath=fixture_table_export(folder,'known','1'*64,sel['known_requests'],known_ref)
            tpath=fixture_table_export(folder,'target','2'*64,sel['target_requests'],target_ref)
            kflow={'0x8000':short_27('0x8000','A','0x8020')}
            tflow={'0xA000':short_27('0xA000','A','0xA020'),
                   '0xB000':short_27('0xB000','A','0xB020')}
            kowner=fixture_owner_export(folder,'known','1'*64,kflow)
            towner=fixture_owner_export(folder,'target','2'*64,tflow)
            summary={'known':{'sha256':'1'*64,'path':r'C:\foo\steamclient64.dll'},
                     'target':{'sha256':'2'*64,'path':r'C:\bar\steamclient64.dll'},
                     'outputs':[]}
            (folder/'analysis_summary.json').write_text(json.dumps(summary))
            (folder/'table_usage_requests.json').write_text(json.dumps(sel))
            prov={'known_export':{'path':kpath},'target_export':{'path':tpath}}
            (folder/'table_usage_review.json').write_text(json.dumps({'schema':1,
                'pair_identity':sel['pair_identity'],'provenance':prov}))
            prov={'known_owner_flow':{'path':kowner},'target_owner_flow':{'path':towner}}
            (folder/'owner_flow_review.json').write_text(json.dumps({'schema':1,
                'pair_identity':sel['pair_identity'],'summary':{'source_owners':1},
                'provenance':prov}))
            # Do not patch or invoke any Ghidra subprocess.
            result=rescore_owner_flow_from_cache(folder,progress=lambda _:None)
            self.assertEqual(result['comparable_owner_pairs'],2)
            self.assertEqual(result['owner_leads'],0)
            self.assertTrue((folder/'owner_flow_recheck_review.json').exists())
            self.assertTrue((folder/'owner_flow_review.json').exists())
            self.assertEqual(json.loads((folder/'analysis_summary.json').read_text())
                             ['owner_flow_recheck']['status'],'ok')
            review=json.loads((folder/'owner_flow_recheck_review.json').read_text())
            self.assertEqual(review['owner_comparisons'][0]['decision'],
                             'INDISTINGUISHABLE_OWNER_CONTEXT')

if __name__=='__main__':unittest.main()
