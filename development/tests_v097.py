"""v0.9.7 regression: data pointer arrays, string refs, caching and quality."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.analysis import data_xref
from app.diagnostics.data_quality import evaluate_data_quality
from app.analysis.deep_cfg import select_deep_targets


def slot(at, neighbors, kind='POINTER_ARRAY_CANDIDATE'):
    return {'slot_rva':at, 'section':'.rdata', 'kind':kind,
            'raw_detected':True, 'ghidra_reference':False,
            'neighbors':[{'offset':k,'rva':v} for k,v in sorted(neighbors.items())]}


def sample(rva, slots=(), strings=(), status='OK', kind='FUNCTION_START'):
    return {'schema':1,'rva':rva,'status':status,'address_kind':kind,
            'function_entry_rva':rva,'pointer_size':8,'scan_complete':True,
            'table_slots_total':len(slots),'table_slots':list(slots),
            'data_refs_total':len(strings),'data_refs':[
                {'kind':'STRING','digest':digest,'data_rva':'0x900','section':'.rdata',
                 'data_type':'string'} for digest in strings]}


class DataTests(unittest.TestCase):
    def setUp(self):
        self.anchors={'0x1100':{'target':'0x2100','tier':'BYTES'},
                      '0x1200':{'target':'0x2200','tier':'INSTRUCTIONS'}}
        self.s=sample('0x5000',[slot('0x10100',{-2:'0x1100',-1:'0x1200',0:'0x5000'})])
        self.right=sample('0x7000',[slot('0x20100',{-2:'0x2100',-1:'0x2200',0:'0x7000'})])
        self.wrong=sample('0x6000',[slot('0x30100',{-2:'0x2300',-1:'0x2400',0:'0x6000'})])

    def test_pointer_table_separates_identical_code(self):
        right=data_xref.compare_data(self.s,self.right,self.anchors)
        wrong=data_xref.compare_data(self.s,self.wrong,self.anchors)
        self.assertEqual(right['status'],'DATA_CONTEXT_REVIEW')
        self.assertEqual(right['score'],1.0)
        self.assertEqual(wrong['score'],0.0)
        self.assertEqual(right['table']['hits'],2)
        matching={'items':[{'section':'Case','name':'Case','reference_rva':'0x5000',
                             'original_candidate_count':2,'location_status':'FUNCTION_START',
                             'matching_top_rva':'0x6000',
                             'matching_candidates':[
                                {'target_function_rva':'0x6000','matching_rank':1},
                                {'target_function_rva':'0x7000','matching_rank':2}]}]}
        sel=select_deep_targets(matching)
        report=data_xref.build_data_review(matching,sel,{'0x5000':self.s},
                                            {'0x6000':self.wrong,'0x7000':self.right},
                                            self.anchors,{'status':'ok'})
        row=report['items'][0]
        self.assertEqual(row['data_top_rva'],'0x7000')
        self.assertEqual(row['decision'],'DATA_DIFFERENCE_REVIEW')
        self.assertTrue(row['data_differs_from_matching_top'])
        truth={'schema':'dll_analyzer_ground_truth_v1','cases':[
            {'section':'Case','target_rvas':['0x7000']}]}
        quality,_=evaluate_data_quality(matching,report,truth)
        self.assertEqual(quality['prior_top1_correct_on_comparable'],0)
        self.assertEqual(quality['data_top1_correct_on_comparable'],1)
        with tempfile.TemporaryDirectory() as tmp:
            result=data_xref.write_data_review(tmp,sel,report,{}, {})
            self.assertEqual(result['candidate_rows'],2)
            self.assertTrue((Path(tmp)/'data_candidates.csv').is_file())
            self.assertTrue((Path(tmp)/'data_review.json').is_file())

    def test_string_hashes_and_missing_evidence(self):
        a='a'*64;b='b'*64;c='c'*64
        source=sample('0x5000',strings=[a,b])
        right=sample('0x7000',strings=[a,b])
        wrong=sample('0x6000',strings=[a,c])
        self.assertEqual(data_xref.compare_data(source,right,{})['score'],1.0)
        self.assertEqual(data_xref.compare_data(source,wrong,{})['score'],.5)
        self.assertEqual(data_xref.compare_data(source,sample('0x6000'),{})['score'],0)
        self.assertEqual(data_xref.compare_data(self.s,self.right,{})['status'],
                         'NO_DISCRIMINATING_EVIDENCE')
        self.assertEqual(data_xref.compare_data(self.s,{**self.right,'status':'TRUNCATED'},self.anchors)['status'],
                         'INCOMPLETE_EXPORT')
        self.assertEqual(data_xref.compare_data(self.s,{**self.right,'address_kind':'INTERIOR_FUNCTION'},self.anchors)['status'],
                         'INTERIOR_LOCATION_REVIEW')
        self.assertEqual(data_xref.compare_data(None,self.right,self.anchors)['status'],'MISSING_EXPORT')

    def test_export_strict_validation(self):
        with tempfile.TemporaryDirectory() as temp:
            out=Path(temp)/'data.jsonl'
            out.write_text(json.dumps(self.s)+'\n',encoding='utf-8')
            self.assertEqual(data_xref._validate_export(out,['0x5000'])['0x5000']['status'],'OK')
            bad={**self.s,'table_slots': [slot('0x10100',{-2:'0x1100',0:'0x5000'}),
                                          slot('0x10100',{0:'0x5000'})],
                 'table_slots_total':2}
            out.write_text(json.dumps(bad)+'\n')
            with self.assertRaisesRegex(ValueError,'not unique'):
                data_xref._validate_export(out,['0x5000'])
            out.write_text(json.dumps(self.s)+'\n'+json.dumps(self.s)+'\n')
            with self.assertRaisesRegex(ValueError,'duplicate'):
                data_xref._validate_export(out,['0x5000'])

    def test_cache_and_checksum(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            (root/'ExportSelectedDataXrefs.java').write_text('fake export')
            home=root/'ghidra';(home/'support').mkdir(parents=True)
            (home/'support'/'analyzeHeadless').write_text('fake')
            project={'project_dir':str(root/'proj'),'sha256':'a'*64,'program_name':'sample.dll'}
            (root/'proj').mkdir()
            count=[]
            def pretend(cmd, log, progress, required_marker=None):
                self.assertEqual(required_marker,'DATA_XREF_EXPORT_OK:')
                partial=Path(cmd[cmd.index('-postScript')+2]);req=Path(cmd[cmd.index('-postScript')+3])
                ids=req.read_text().splitlines();count.append(ids)
                partial.write_text(''.join(json.dumps(sample(x))+'\n' for x in ids),encoding='utf-8')
            with patch.object(data_xref,'resource_dir',return_value=root),\
                 patch.object(data_xref,'execute',side_effect=pretend):
                a,meta=data_xref.prepare_selected_data(home,project,['0x200','0x100'],root,'known')
                self.assertFalse(meta['cache_hit'])
                b,meta2=data_xref.prepare_selected_data(home,project,['0x100','0x200'],root,'known')
                self.assertTrue(meta2['cache_hit']);self.assertEqual(a,b)
                self.assertEqual(len(count),1)
                _,meta3=data_xref.prepare_selected_data(home,project,['0x100'],root,'known')
                self.assertFalse(meta3['cache_hit']);self.assertEqual(len(count),2)
                Path(meta['path']).write_text('bad-cache')
                with self.assertRaisesRegex(RuntimeError,'Повреждён кэш'):
                    data_xref.prepare_selected_data(home,project,['0x100','0x200'],root,'known')


if __name__=='__main__':
    unittest.main()
