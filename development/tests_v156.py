"""v0.15.6 request/caching/failure-isolation evidence integrity tests."""
import copy,hashlib,json,tempfile,unittest
from pathlib import Path
from app.ghidra.targeted_decompiler_export import (_request_payload,_validate,request_sets,
                                        load_saved,SCHEMA,script_file)
from app.diagnostics.decompiler_audit_common import _weighted_jaccard,compare_decomp
from app.diagnostics.decompiler_audit import run_all


def sample(rv='0x10',sites=None,**changes):
    if sites is None:sites=[]
    rec={'schema':SCHEMA,'rva':rv,'requested_sites':sites,'status':'OK',
       'pcode_ops':120,'pcode_truncated':False,'instruction_truncated':False,
       'c_truncated':False,'c_code':'void f(){ return; }',
       'opcodes':{'CALL':4,'STORE':2,'LOAD':6,'INT_ADD':7},
       'small_constants':{'1':2},'field_offsets':{'16':3},
       'outgoing_calls':{'0x1000':2,'0x2000':2},'call_sites':[],
       'sites':[],'instruction_count':40,'direct_calls':4,'indirect_calls':0,
       'loads':6,'stores':2,'branches':1,'returns':1}
    rec.update(changes);return rec


class ExportShapeTests(unittest.TestCase):
    def test_valid_full_record(self):
        self.assertEqual(len(_validate([sample()],{0x10:[]})),1)
    def test_valid_negative_result_not_approval(self):
        row=sample(status='DECOMPILATION_FAILED',message='timeout')
        self.assertEqual(_validate([row],{0x10:[]})[0x10]['status'],'DECOMPILATION_FAILED')
    def test_missing_result_rejected(self):
        with self.assertRaises(ValueError):_validate([],{0x10:[]})
    def test_wrong_rva_rejected(self):
        with self.assertRaises(ValueError):_validate([sample()],{0x20:[]})
    def test_duplicate_result_rejected(self):
        with self.assertRaises(ValueError):_validate([sample(),sample()],{0x10:[]})
    def test_wrong_sites_rejected(self):
        with self.assertRaises(ValueError):_validate([sample(sites=['0x30'])],{0x10:[0x31]})
    def test_incomplete_field_rejected(self):
        row=sample();row.pop('opcodes')
        with self.assertRaises(ValueError):_validate([row],{0x10:[]})
    def test_long_decompiled_pseudocode_rejected(self):
        with self.assertRaises(ValueError):_validate([sample(c_code='x'*24001)],{0x10:[]})
    def test_bad_pcode_truncation_rejected(self):
        with self.assertRaises(ValueError):_validate([sample(pcode_truncated='no')],{0x10:[]})
    def test_nonallowed_status_rejected(self):
        with self.assertRaises(ValueError):_validate([sample(status='VERIFIED')],{0x10:[]})
    def test_request_roundtrip_contains_sites(self):
        self.assertEqual(_request_payload({0x5B9030:[0x5B9555,0x5B9AD0]}),
                         '0x5B9030|0x5B9555,0x5B9AD0\n')
    def test_request_empty_sites(self):
        self.assertEqual(_request_payload({0x10:[]}), '0x10|\n')
    def test_missing_export_not_false_success(self):
        with tempfile.TemporaryDirectory() as d:
            value=load_saved(d,{'known_sha256':'a'*64,'target_sha256':'b'*64})
            self.assertFalse(value['known']);self.assertFalse(value['target'])
    def test_missing_second_side_preserved_for_suite_diagnostic(self):
        with tempfile.TemporaryDirectory() as d:
            # load_saved validates one side, run_all must reject partial pair.
            meta={'schema':SCHEMA,'binary_sha256':'a'*64,'complete':True,
                  'script_sha256':hashlib.sha256(script_file().read_bytes()).hexdigest(),
                  'request_sites':{'0x10':[]},'count':1}
            blob=(json.dumps(sample())+'\n').encode()
            (Path(d)/'experimental_decomp_v156_known.jsonl').write_bytes(blob)
            meta['sha256']=hashlib.sha256(blob).hexdigest()
            (Path(d)/'experimental_decomp_v156_known.meta.json').write_text(json.dumps(meta))
            data=load_saved(d,{'known_sha256':'a'*64,'target_sha256':'b'*64})
            self.assertEqual(len(data['known']),1);self.assertFalse(data['target'])
    def test_sha_mismatch_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            meta={'schema':SCHEMA,'binary_sha256':'a'*64,'complete':True,
                  'script_sha256':hashlib.sha256(script_file().read_bytes()).hexdigest(),
                  'request_sites':{'0x10':[]},'count':1,'sha256':'0'*64}
            (Path(d)/'experimental_decomp_v156_known.jsonl').write_text(json.dumps(sample())+'\n')
            (Path(d)/'experimental_decomp_v156_known.meta.json').write_text(json.dumps(meta))
            with self.assertRaises(ValueError):load_saved(d,{'known_sha256':'a'*64,'target_sha256':'b'*64})


class DecompComparisonTests(unittest.TestCase):
    def test_no_export_never_rejects(self):
        self.assertTrue(compare_decomp(None,sample(),{})['not_a_rejection'])
    def test_failed_decompile_never_rejects(self):
        self.assertEqual(compare_decomp(sample(status='DECOMPILATION_FAILED'),sample(),{})['status'],
                         'DECOMPILATION_UNAVAILABLE')
    def test_full_equal_histograms(self):
        d=compare_decomp(sample(),sample('0x20'),{0x1000:0x1000,0x2000:0x2000})
        self.assertEqual(d['pcode_similarity'],1)
        self.assertEqual(d['call_anchor_coverage'],1)
    def test_call_anchor_disagrees_without_proving_wrong(self):
        b=sample('0x20',outgoing_calls={'0x9999':10})
        d=compare_decomp(sample(),b,{0x1000:0x1000,0x2000:0x2000})
        self.assertEqual(d['call_anchor_coverage'],0)
        self.assertIn('not',d['note'])
    def test_incomplete_pcode_flag(self):
        result=compare_decomp(sample(pcode_truncated=True),sample('0x20'),{})
        self.assertEqual(result['status'],'OBSERVED_INCOMPLETE')
    def test_c_code_truncation_not_hidden(self):
        result=compare_decomp(sample(c_truncated=True),sample('0x20'),{})
        self.assertIn('c_truncated',result['missing_whole_body_coverage'])
    def test_only_one_has_constant(self):
        self.assertEqual(_weighted_jaccard({'1':1},{}),0)
    def test_unknown_on_both_sides_not_perfect_score(self):
        self.assertIsNone(_weighted_jaccard({},{}))
    def test_field_offsets_weak(self):
        r=compare_decomp(sample(),sample('0x20',field_offsets={'32':3}),{})
        self.assertEqual(r['field_offset_similarity'],0)
        self.assertIsNone(r.get('confirmed_rva'))


class RealUserArchiveTests(unittest.TestCase):
    base=Path('/mnt/data/v155_132314_inspected')
    @unittest.skipUnless(base.is_dir(),'user v155 archive not in container')
    def test_full_requests(self):
        _,old,new=request_sets(self.base)
        self.assertEqual(len(old),10)
        self.assertGreaterEqual(len(new),35)
        self.assertLessEqual(len(new),80)
        self.assertEqual(len([x for x in old if x in (0x61F6F0,0x72C7A0,0x82C680,0x5B9030,0x59C910,0x5E3740,0x9D84D0)]),7)
        self.assertIn(0x7DA400,new)
        self.assertEqual(len(old[0x5B9030]),11)
    @unittest.skipUnless(base.is_dir(),'user v155 archive not in container')
    def test_previous_module_preserved(self):
        result=run_all(self.base,lambda *_:None)
        self.assertEqual(result['status'],'COMPLETE')
        self.assertFalse(result['decompiler_export_available'])
        self.assertEqual(result['requested_functions'],51)
        self.assertEqual(result['new_verified_rvas'],0)
        f=json.loads((self.base/'experimental_v156/fileexists.json').read_text())
        self.assertEqual(len(f['candidates']),98)
        self.assertTrue(all(x['rejected'] is False for x in f['candidates']))
    @unittest.skipUnless(base.is_dir(),'user v155 archive not in container')
    def test_four_modules_separate(self):
        result=run_all(self.base,lambda *_:None)
        self.assertEqual(set(result['module_statuses']),{'fileexists','tickets','flush','strong'})
        self.assertTrue((self.base/'experimental_v156/flush_candidates.csv').is_file())
        self.assertTrue((self.base/'experimental_v156/suite_review.json').is_file())
        self.assertTrue((self.base/'experimental_v156/CHECKLIST_RU.txt').is_file())

if __name__=='__main__':unittest.main()


class EndToEndSyntheticExportTests(unittest.TestCase):
    base=Path('/mnt/data/v155_132314_inspected')

    @unittest.skipUnless(base.is_dir(),'user v155 results unavailable')
    def test_all_four_modules_read_verified_form_synthetic_input(self):
        import shutil
        from unittest.mock import patch
        from app.diagnostics.decompiler_audit import run_all
        _,old,new=request_sets(self.base)
        values={'known':{},'target':{}}
        # Create artificial, non-ground-truth decompilation observations;
        # validation of the pipeline must not promote these to real RVAs.
        for side,mapping in (('known',old),('target',new)):
            for r,sites in mapping.items():
                values[side][r]=sample(hex(r).replace('0x','0x').upper().replace('0X','0x'),
                    [hex(s).upper().replace('0X','0x') for s in sites])
        with tempfile.TemporaryDirectory() as d:
            dest=Path(d)/'saved'
            shutil.copytree(self.base,dest,ignore=shutil.ignore_patterns('experimental_v156','experimental_v156_data'))
            with patch('app.diagnostics.decompiler_audit.load_saved',return_value=values):
                result=run_all(dest,lambda *_:None)
            self.assertEqual(result['status'],'COMPLETE')
            self.assertTrue(result['decompiler_export_available'])
            self.assertEqual(result['decompiled_functions'],len(old)+len(new))
            doc=json.loads((dest/'experimental_v156/suite_review.json').read_text())
            self.assertEqual(doc['new_verified_rvas'],0)
            self.assertEqual(set(result['module_statuses']),{'fileexists','tickets','flush','strong'})
            self.assertEqual(set(result['module_statuses'].values()),{'OBSERVED'})
            f=json.loads((dest/'experimental_v156/fileexists.json').read_text())
            self.assertEqual(len(f['candidates']),98)
            self.assertTrue(all(not x['rejected'] for x in f['candidates']))
            self.assertEqual(f['groups'][0]['total_candidates'],98)
            fl=json.loads((dest/'experimental_v156/flush.json').read_text())
            self.assertEqual(len(fl['candidates']),8)
            self.assertGreaterEqual(fl['groups'][0]['decomp_observed'],8)

    @unittest.skipUnless(base.is_dir(),'user v155 results unavailable')
    def test_one_module_crash_does_not_destroy_other_reports(self):
        import shutil
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as d:
            dest=Path(d)/'saved';shutil.copytree(self.base,dest,ignore=shutil.ignore_patterns('experimental_v156','experimental_v156_data'))
            with patch('app.diagnostics.decompiler_audit_fileexists.run',side_effect=RuntimeError('synthetic failure')):
                results=run_all(dest,lambda *_:None)
            self.assertEqual(results['status'],'PARTIAL_FAILURE')
            self.assertTrue((dest/'experimental_v156/flush.json').is_file())
            self.assertTrue((dest/'experimental_v156/tickets.json').is_file())
            self.assertTrue((dest/'experimental_v156/strong.json').is_file())
            self.assertEqual(json.loads((dest/'experimental_v156/fileexists.json').read_text())['status'],'ERROR')
