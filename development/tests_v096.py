"""v0.9.6 regression tests — real VT anchor CSV schema, synthetic XREF and cache."""
import csv
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.analysis import call_xref
from app.diagnostics.deep_quality import matching_hash
from app.diagnostics.xref_quality import evaluate_xref_quality


def node(rva, incoming=(), outgoing=(), status='OK', kind='FUNCTION_START'):
    return {'schema': 1, 'rva': rva, 'status': status,
            'function_entry_rva': rva, 'address_kind': kind,
            'incoming': sorted(incoming, key=lambda x:int(x,16)),
            'outgoing': sorted(outgoing, key=lambda x:int(x,16)),
            'incoming_total': len(incoming), 'outgoing_total': len(outgoing)}


class XrefTests(unittest.TestCase):
    def write_vt(self, path, rows):
        with Path(path).open('w',newline='',encoding='utf-8') as f:
            w = csv.DictWriter(f, fieldnames=['source_md5', 'target_md5', 'correlator',
                                               'source_rva', 'target_rva',
                                               'similarity', 'confidence'])
            w.writeheader()
            for src, dst, method in rows:
                w.writerow({'source_md5':'a'*32, 'target_md5':'b'*32,
                            'correlator':method, 'source_rva':src, 'target_rva':dst,
                            'similarity':'1.000', 'confidence':'10.000'})

    def test_anchor_unique_and_protect_ambiguous_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            csvpath = Path(tmp)/'vt.csv'
            rows = [('0x1000', '0x2000','Exact Function Bytes Match'),
                    ('0x1100', '0x2000','Exact Function Bytes Match'),  # collision, neither kept
                    ('0x1200', '0x2200','Exact Function Bytes Match'),
                    ('0x1300', '0x2300','Exact Function Instructions Match'),
                    ('0x1500', '0x2500','Exact Function Bytes Match'),
                    ('0x500', '0x2501','Exact Function Bytes Match'), # ambiguous source
                    ('0x1300', '0x2300','Exact Function Mnemonics Match')]
            self.write_vt(csvpath, rows)
            anchors, meta = call_xref.load_vt_anchors(csvpath, ['0x500'], 'a'*32, 'b'*32)
            self.assertNotIn('0x1000', anchors)
            self.assertNotIn('0x1100', anchors)
            self.assertNotIn('0x500', anchors)
            self.assertEqual(anchors['0x1200'], {'target':'0x2200','tier':'BYTES'})
            self.assertEqual(anchors['0x1300']['tier'], 'INSTRUCTIONS')
            self.assertEqual(meta['bytes_anchors'], 2)
            self.assertEqual(meta['instruction_anchors'], 1)
            with self.assertRaisesRegex(ValueError, 'другим DLL'):
                call_xref.load_vt_anchors(csvpath, [], 'c'*32, 'b'*32)

    def test_call_graph_separates_byte_identical_candidates(self):
        # Code signatures of target A/B intentionally identical (not part of this
        # test). Only caller/callee anchors distinguish actual truth B.
        anchors = {'0x1100':{'target':'0x2100','tier':'BYTES'},
                   '0x1200':{'target':'0x2200','tier':'INSTRUCTIONS'},
                   '0x1300':{'target':'0x2300','tier':'BYTES'}}
        source = node('0x5000',incoming=['0x1100','0x1200'], outgoing=['0x1300'])
        wrong = node('0x6000',incoming=['0x2400','0x2401'],outgoing=['0x2402'])
        true = node('0x7000',incoming=['0x2100','0x2200'], outgoing=['0x2300'])
        a = call_xref.compare_xrefs(source,wrong,anchors)
        b = call_xref.compare_xrefs(source,true,anchors)
        self.assertEqual(a['total_misses'],3)
        self.assertEqual(b['total_hits'],3)
        self.assertEqual(a['score'],0)
        self.assertEqual(b['score'],1)
        matching={'items':[{'section':'F', 'name':'F', 'reference_rva':'0x5000',
                            'original_candidate_count':2,'location_status':'FUNCTION_START',
                            'matching_top_rva':'0x6000', 'matching_candidates':[
                                {'target_function_rva':'0x6000','matching_rank':1},
                                {'target_function_rva':'0x7000','matching_rank':2}]}]}
        selection=call_xref.select_deep_targets(matching)
        report=call_xref.build_xref_review(matching, selection, {'0x5000':source},
                                {'0x6000':wrong,'0x7000':true},anchors,
                                {'status':'ok','bytes_anchors':2,'instruction_anchors':1})
        self.assertEqual(report['items'][0]['xref_top_rva'],'0x7000')
        self.assertEqual(report['items'][0]['decision'],'CONTEXT_DIFFERENCE_REVIEW')
        self.assertTrue(report['items'][0]['xref_differs_from_matching_top'])
        with tempfile.TemporaryDirectory() as d:
            status=call_xref.write_xref_review(d,selection,report,{}, {})
            self.assertEqual(status['candidate_rows'],2)
            with (Path(d)/'xref_candidates.csv').open(encoding='utf-8-sig') as f:
                self.assertEqual(sum(1 for _ in f),3)
        truth={'schema':'dll_analyzer_ground_truth_v1','cases':[
            {'section':'F','target_rvas':['0x7000']}]}
        q,_=evaluate_xref_quality(matching,report,truth)
        self.assertEqual(q['prior_top1_correct_on_comparable'],0)
        self.assertEqual(q['xref_top1_correct_on_comparable'],1)

    def test_no_anchor_does_not_produce_fake_match(self):
        s=node('0x1000', incoming=['0x1100'])
        t=node('0x2000', incoming=['0x2100'])
        diag=call_xref.compare_xrefs(s,t,{})
        self.assertEqual(diag['status'],'NO_ANCHOR_EVIDENCE')
        self.assertIsNone(diag['score'])
        self.assertEqual(call_xref.compare_xrefs(s,{**t,'status':'TRUNCATED'}, {})['status'],
                         'INCOMPLETE_EXPORT')
        self.assertEqual(call_xref.compare_xrefs(s,{**t,'address_kind':'INTERIOR_FUNCTION'}, {})['status'],
                         'INTERIOR_LOCATION_REVIEW')

    def test_no_self_validation(self):
        source=node('0x3000', incoming=['0x3000','0x1100'])
        target=node('0x4000', incoming=['0x4000','0x2200'])
        anchors={'0x3000':{'target':'0x4000','tier':'BYTES'},
                 '0x1100':{'target':'0x2200','tier':'BYTES'}}
        self.assertEqual(call_xref.compare_xrefs(source,target,anchors)['total_tested'],1)

    def test_export_validates_rows_and_checksums(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/'rows.jsonl'
            row=node('0x1000',outgoing=['0x1020','0x1030'])
            path.write_text(json.dumps(row)+'\n',encoding='utf-8')
            self.assertEqual(len(call_xref._load_export(path,['0x1000'])),1)
            path.write_text(json.dumps({**row,'outgoing':['0x1030','0x1020']})+'\n')
            with self.assertRaisesRegex(ValueError,'unique / ordered'):
                call_xref._load_export(path,['0x1000'])
            path.write_text(json.dumps(row)+'\n'+json.dumps(row)+'\n')
            with self.assertRaisesRegex(ValueError,'duplicate'):
                call_xref._load_export(path,['0x1000'])

    def test_persistent_cache_reuse_and_new_selection(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)
            (path/'ExportSelectedXrefs.java').write_text('fake script')
            ghidra=path/'ghidra';(ghidra/'support').mkdir(parents=True)
            (ghidra/'support'/'analyzeHeadless').write_text('fake')
            project={'project_dir':str(path/'project'), 'sha256':'c'*64,
                     'program_name':'source.dll'}
            Path(project['project_dir']).mkdir()
            calls=[]
            def pretend(cmd, log, progress, required_marker=None):
                self.assertEqual(required_marker,'XREF_EXPORT_OK:')
                dest=Path(cmd[cmd.index('-postScript')+2])
                requests=Path(cmd[cmd.index('-postScript')+3]).read_text().splitlines()
                calls.append(requests)
                dest.write_text(''.join(json.dumps(node(r))+'\n' for r in requests))
            with patch.object(call_xref,'resource_dir',return_value=path),\
                 patch.object(call_xref,'execute',side_effect=pretend):
                a,ma=call_xref.prepare_selected_xrefs(ghidra,project,['0x200','0x100'],path,'known')
                self.assertFalse(ma['cache_hit'])
                b,mb=call_xref.prepare_selected_xrefs(ghidra,project,['0x100','0x200'],path,'known')
                self.assertTrue(mb['cache_hit'])
                self.assertEqual(a,b)
                self.assertEqual(len(calls),1)
                _,mc=call_xref.prepare_selected_xrefs(ghidra,project,['0x100'],path,'known')
                self.assertFalse(mc['cache_hit'])
                self.assertEqual(len(calls),2)
                Path(ma['path']).write_text('corrupted\n')
                with self.assertRaisesRegex(RuntimeError,'повреждён'):
                    call_xref.prepare_selected_xrefs(ghidra,project,['0x100','0x200'],path,'known')

    def test_quality_provenance_and_subset(self):
        m={'items':[{'section':'A','matching_top_rva':'0x2000'}]}
        x={'matching_sha256':matching_hash(m),
           'items':[{'section':'A', 'xref_top_rva':None, 'comparable_candidates':0,
                     'candidates':[{'target_rva':'0x2000'}]}]}
        truth={'schema':'dll_analyzer_ground_truth_v1',
               'cases':[{'section':'A','target_rvas':['0x2000']}]}
        quality,_=evaluate_xref_quality(m,x,truth)
        self.assertEqual(quality['comparable_cases'],0)
        self.assertIsNone(quality['accuracy_on_comparable'])
        with self.assertRaisesRegex(ValueError,'другому'):
            evaluate_xref_quality({'items':[]},x,truth)


if __name__=='__main__':
    unittest.main()
