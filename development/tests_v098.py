"""v0.9.8 regression: full candidate selection, full pointer runs, cache, ties, quality."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import app.analysis.table_alignment as ta
from app.diagnostics.table_quality import evaluate_table_quality


def slot(address, center, neighbors, complete=True):
    elements={**neighbors,0:center}
    offsets=sorted(elements)
    assert offsets == list(range(offsets[0],offsets[-1]+1))
    return {'slot_rva':address,'section':'.rdata',
            'kind':'POINTER_ARRAY_CANDIDATE','raw_detected':True,
            'ghidra_reference':False,'run_start_rva':hex(int(address,16)+8*offsets[0]),
            'run_end_rva':hex(int(address,16)+8*offsets[-1]),
            'run_slots':len(offsets),'run_complete':complete,
            'left_complete':complete,'right_complete':True,
            'neighbors':[{'offset':k,'rva':v} for k,v in sorted(elements.items())]}


def sample(rva,slots=None,status='OK'):
    return {'schema':2,'rva':rva,'status':status,'address_kind':'FUNCTION_START',
            'function_entry_rva':rva,'pointer_size':8,'scan_complete':True,
            'table_slots_total':len(slots or []),'table_slots':slots or [],
            'data_refs_total':0,'data_refs':[]}


def matching(length=97):
    return {'items':[{'section':'Case','name':'FileExists','reference_rva':'0x5000',
                      'original_candidate_count':length,'location_status':'FUNCTION_START',
                      'matching_top_rva':'0x6000',
                      'matching_candidates':[{'target_function_rva':hex(0x6000+i*16),
                                              'matching_rank':i+1} for i in range(length)]}]}


class TableTests(unittest.TestCase):
    def setUp(self):
        self.anchors={hex(0x1000+i*16):{'target':hex(0x2000+i*16),'tier':'BYTES'}
                      for i in range(1,11)}
        src={i:hex(0x1000+i*16) for i in range(1,11)}
        right={i:hex(0x2000+i*16) for i in range(1,11)}
        wrong={i:hex(0x3000+i*16) for i in range(1,11)}
        self.src=sample('0x5000',[slot('0x9000','0x5000',src)])
        self.good=sample('0x7000',[slot('0xA000','0x7000',right)])
        self.bad=sample('0x6000',[slot('0xB000','0x6000',wrong)])

    def test_selects_all_candidates_not_8(self):
        m=matching(97)
        sel=ta.select_table_targets(m)
        self.assertEqual(len(sel['target_rvas']),97)
        self.assertEqual(sel['entries'][0]['total_union_candidates'],97)
        self.assertTrue(sel['all_candidates_selected'])
        self.assertEqual(sel['entries'][0]['target_rvas'][-1],hex(0x6000+96*16).upper().replace('0X','0x'))
        large=matching(ta.MAX_SELECTION+1)
        with self.assertRaisesRegex(ValueError,'Exceeded safe selection'):
            ta.select_table_targets(large)

    def test_far_slots_discriminate_when_close_six_are_identical(self):
        # Old v0.9.7 checked offsets only -6..+6.  Farther offsets are decisive.
        middle={i:hex(0x2000+i*16) for i in range(1,7)}
        right={i:hex(0x2000+i*16) for i in range(1,11)}
        wrong={**middle,**{i:hex(0x3000+i*16) for i in range(7,11)}}
        src=self.src
        good=sample('0x7000',[slot('0xA000','0x7000',right)])
        bad=sample('0x6000',[slot('0xB000','0x6000',wrong)])
        a=ta.align_table_runs(src,good,self.anchors)
        b=ta.align_table_runs(src,bad,self.anchors)
        self.assertEqual((a['table_hits'],a['table_tested']),(10,10))
        self.assertEqual((b['table_hits'],b['table_tested']),(6,10))
        self.assertTrue(a['comparable'])

    def test_ties_do_not_produce_unique_leader(self):
        m=matching(2)
        selection=ta.select_table_targets(m)
        a=sample('0x6000',[slot('0xB000','0x6000',
                                  {i:hex(0x2000+i*16) for i in range(1,11)})])
        b=sample('0x6010',[slot('0xC000','0x6010',
                                  {i:hex(0x2000+i*16) for i in range(1,11)})])
        report=ta.build_table_review(m,selection,{'0x5000':self.src},
                                     {'0x6000':a,'0x6010':b},self.anchors,{'status':'ok'})
        item=report['items'][0]
        self.assertEqual(item['decision'],'TABLE_TIE')
        self.assertIsNone(item['unique_table_leader'])
        self.assertEqual(item['tied_best_count'],2)
        stats,_=evaluate_table_quality(m,report,{'schema':'dll_analyzer_ground_truth_v1',
                                                  'cases':[{'section':'Case','target_rvas':['0x6010']}]})
        self.assertEqual(stats['leader_cases'],0)
        self.assertEqual(stats['abstentions'],1)

    def test_incomplete_run_is_not_scored(self):
        trunc=sample('0x7000',[slot('0xA000','0x7000',
                             {i:hex(0x2000+i*16) for i in range(1,11)},complete=False)])
        self.assertEqual(ta.align_table_runs(self.src,trunc,self.anchors)['status'],
                         'TRUNCATED_TABLE_RUN')
        self.assertIsNone(ta.align_table_runs(self.src,trunc,self.anchors)['table_fraction'])

    def test_export_validation_and_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            exporter=root/'ExportTableAlignment.java';exporter.write_text('fake')
            home=root/'ghidra';(home/'support').mkdir(parents=True)
            (home/'support'/'analyzeHeadless').write_text('fake')
            proj=root/'proj';proj.mkdir()
            project={'project_dir':str(proj),'sha256':'f'*64,'program_name':'dummy.dll'}
            got=[]
            def pretend(cmd,log,progress,required_marker=None):
                self.assertEqual(required_marker,'TABLE_ALIGNMENT_EXPORT_OK:')
                index=cmd.index('-postScript')
                path=Path(cmd[index+2]);rvas=Path(cmd[index+3]).read_text().splitlines()
                got.append(rvas)
                path.write_text(''.join(json.dumps(sample(r))+'\n' for r in rvas),encoding='utf-8')
            with patch.object(ta,'resource_dir',return_value=root),\
                 patch.object(ta,'execute',side_effect=pretend):
                x,info=ta.prepare_table_export(home,project,['0x100','0x200'],root,'known')
                self.assertFalse(info['cache_hit']);self.assertEqual(len(got),1)
                _,again=ta.prepare_table_export(home,project,['0x200','0x100'],root,'known')
                self.assertTrue(again['cache_hit']);self.assertEqual(len(got),1)
                Path(info['path']).write_text('corrupt',encoding='utf-8')
                with self.assertRaisesRegex(RuntimeError,'checksum'):
                    ta.prepare_table_export(home,project,['0x100','0x200'],root,'known')
            path=root/'bad.jsonl'
            bad=sample('0x5000',[slot('0x9000','0x5000',{1:'0x1100'})])
            bad['table_slots'][0]['neighbors'][0]['rva']='0xBAD'
            path.write_text(json.dumps(bad)+'\n')
            with self.assertRaisesRegex(ValueError,'Run center'):
                ta._validate_export(path,['0x5000'])

    def test_generated_csv_and_independent_truth(self):
        m=matching(2)
        s=ta.select_table_targets(m)
        new=sample('0x6010',[slot('0xA000','0x6010',
                                 {i:hex(0x2000+i*16) for i in range(1,11)})])
        report=ta.build_table_review(m,s,{'0x5000':self.src},
                  {'0x6000':self.bad,'0x6010':new},self.anchors,{'status':'test'})
        self.assertEqual(report['items'][0]['unique_table_leader'],'0x6010')
        with tempfile.TemporaryDirectory() as td:
            result=ta.write_table_review(td,s,report,{}, {})
            self.assertEqual(result['candidate_rows'],2)
            self.assertEqual(len(Path(td,'table_candidates.csv').read_text(encoding='utf-8-sig').splitlines()),3)
        truth={'schema':'dll_analyzer_ground_truth_v1',
               'cases':[{'section':'Case','target_rvas':['0x6010']}]}
        q,_=evaluate_table_quality(m,report,truth)
        self.assertEqual(q['baseline_top1_correct_on_leader_subset'],0)
        self.assertEqual(q['table_top1_correct_on_leader_subset'],1)


if __name__=='__main__':
    unittest.main()
