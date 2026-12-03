"""v0.9.5 regression tests: selection, independent synthetic CFG truth, cache integrity."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.analysis import deep_cfg


def sample_function(rva, tokens, blocks=(3,3,3), edges=((0,1),(1,2))):
    entries = []
    pos = 0
    for i, n in enumerate(blocks):
        chosen = tokens[pos:pos+n]; pos += n
        entries.append({'id':i, 'rva': '0x{:X}'.format(int(rva,16)+i*16),
                        'tokens':chosen, 'mnemonics':[t.split(':')[0] for t in chosen],
                        'successors':[v for u,v in edges if u==i]})
    return {'schema':1,'rva':rva,'status':'OK','address_kind':'FUNCTION_START',
            'blocks':entries,'edges':[list(e) for e in edges]}


class DeepCFGTests(unittest.TestCase):
    def test_selection_bounded_and_distinct_alias(self):
        c = [{'target_function_rva':'0x{:X}'.format(0x500+i), 'matching_rank':i+1}
             for i in range(15)]
        root = {'items':[
            {'section':'A','name':'A','reference_rva':'0x123',
             'original_candidate_count':10,'location_status':'FUNCTION_START',
             'matching_top_rva':'0x500','matching_candidates':c},
            {'section':'B','name':'B','reference_rva':'0x123',
             'original_candidate_count':10,'location_status':'FUNCTION_START',
             'matching_top_rva':'0x500','matching_candidates':c},
            {'section':'C','name':'C','reference_rva':'0x456',
             'original_candidate_count':1,'location_status':'FUNCTION_START',
             'matching_candidates':c[:1]},
        ]}
        selected = deep_cfg.select_deep_targets(root, max_per_entry=4)
        self.assertEqual(len(selected['entries']), 2)
        self.assertEqual(len(selected['known_rvas']), 1)
        self.assertEqual(len(selected['target_rvas']), 4)
        self.assertEqual(selected['entries'][0]['total_union_candidates'],15)

    def test_independent_truth_structural_ranking(self):
        # Truth selected BEFORE algorithm runs: known corresponds to "correct".
        tokens=['PUSH:R.', 'MOV:R.R.', 'CMP:R.I9.', 'JZ:ADDR.', 'CALL:ADDR.',
                'ADD:R.I1.', 'MOV:R.R.', 'RET:', 'NOP:']
        source=sample_function('0x1000',tokens)
        truth=sample_function('0x2000',tokens)
        impostor=sample_function('0x3000',
                                 ['PUSH:R.','MOV:R.R.','CMP:R.I9.','JZ:ADDR.',
                                  'NOP:', 'RET:', 'ADD:R.I1.', 'MOV:R.R.', 'CALL:ADDR.'],
                                 edges=((0,2),(1,2)))
        self.assertGreater(deep_cfg.compare_cfg(source, truth)['score'],
                           deep_cfg.compare_cfg(source, impostor)['score'])
        matching={'items':[{'section':'Test','name':'Test', 'reference_rva':'0x1000',
                            'matching_top_rva':'0x3000','original_candidate_count':2,
                            'matching_candidates':[
                               {'target_function_rva':'0x3000', 'matching_rank':1,'diagnostic_score':50},
                               {'target_function_rva':'0x2000', 'matching_rank':2,'diagnostic_score':40}]}]}
        selected=deep_cfg.select_deep_targets(matching)
        report=deep_cfg.build_deep_review(matching,selected,{'0x1000':source},
                                         {'0x3000':impostor, '0x2000':truth})
        self.assertEqual(report['items'][0]['deep_top_rva'], '0x2000')
        self.assertEqual(report['items'][0]['baseline_top'], '0x3000')
        self.assertTrue(report['items'][0]['deep_changed_top'])
        with tempfile.TemporaryDirectory() as d:
            status=deep_cfg.write_deep_review(d,selected,report)
            self.assertEqual(status['status'],'ok')
            with open(Path(d)/'deep_candidates.csv',encoding='utf-8-sig') as fp:
                self.assertEqual(sum(1 for _ in fp),3)

    def test_low_information_not_ranked(self):
        a=sample_function('0xA00',['RET:'],blocks=(1,),edges=())
        b=sample_function('0xB00',['RET:'],blocks=(1,),edges=())
        self.assertEqual(deep_cfg.compare_cfg(a,b)['status'],'LOW_INFORMATION')

    def test_incomplete_export_not_scored(self):
        a=sample_function('0xA00',['MOV:R.R.']*9)
        b={'schema':1,'rva':'0xB00','status':'TRUNCATED'}
        result=deep_cfg.compare_cfg(a,b)
        self.assertEqual(result['status'],'INCOMPLETE_EXPORT')
        self.assertIsNone(result['score'])

    def test_cache_reuse_mismatch_and_new_selection(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            script=root/'ExportSelectedCFG.java'; script.write_text('synthetic exporter')
            ghidra=root/'ghidra'; ghidra.mkdir()
            (ghidra/'support').mkdir()
            (ghidra/'support'/'analyzeHeadless').write_text('stub')
            project={'project_dir':str(root/'project'), 'sha256':'a'*64,
                     'program_name':'known.dll'}
            Path(project['project_dir']).mkdir()
            hits=[]
            def fake_exec(cmd, logfile, progress, required_marker=None):
                self.assertIn('DEEP_CFG_OK:',required_marker)
                output=Path(cmd[cmd.index('-postScript')+2])
                requests=Path(cmd[cmd.index('-postScript')+3]).read_text(encoding='ascii').splitlines()
                hits.append(requests)
                output.write_text(''.join(json.dumps({'schema':1,'rva':r,
                                  'status':'NOT_FUNCTION'})+'\n' for r in requests))
            with patch.object(deep_cfg,'resource_dir',return_value=root), \
                 patch.object(deep_cfg,'execute',side_effect=fake_exec):
                a,meta=deep_cfg.prepare_selected_export(ghidra,project,['0x100','0x200'],root,'known')
                self.assertFalse(meta['cache_hit'])
                b,meta=deep_cfg.prepare_selected_export(ghidra,project,['0x200','0x100'],root,'known')
                self.assertTrue(meta['cache_hit'])
                self.assertEqual(a,b)
                self.assertEqual(len(hits),1)
                c,meta2=deep_cfg.prepare_selected_export(ghidra,project,['0x100','0x300'],root,'known')
                self.assertEqual(len(hits),2)
                self.assertNotEqual(meta2['path'],meta['path'])
                Path(meta['path']).write_text('bad\n')
                with self.assertRaisesRegex(RuntimeError,'checksum'):
                    deep_cfg.prepare_selected_export(ghidra,project,['0x100','0x200'],root,'known')

    def test_independent_ground_truth_deep_quality(self):
        from app.diagnostics.deep_quality import evaluate_deep_quality
        from app.diagnostics.deep_quality import matching_hash
        base={'items':[{'section':'Test','matching_top_rva':'0x3000'}]}
        deep={'matching_sha256':matching_hash(base),'items':[
            {'section':'Test','deep_top_rva':'0x2000','comparable_candidates':2,
             'candidates':[{'target_rva':'0x2000'},{'target_rva':'0x3000'}]}]}
        truth={'schema':'dll_analyzer_ground_truth_v1','cases':[
            {'section':'Test','target_rvas':['0x2000']} ]}
        summary, rows=evaluate_deep_quality(base,deep,truth)
        self.assertEqual(summary['prior_top1_correct_on_comparable'],0)
        self.assertEqual(summary['deep_top1_correct_on_comparable'],1)
        self.assertEqual(summary['comparable_cases'],1)
        altered={'items':[{'section':'Test','matching_top_rva':'0x2000'}]}
        with self.assertRaisesRegex(ValueError,'не относится'):
            evaluate_deep_quality(altered,deep,truth)

    def test_reject_missing_duplicate_rows(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'bad.jsonl'
            path.write_text(json.dumps({'schema':1,'rva':'0x100','status':'NOT_FUNCTION'})+'\n')
            with self.assertRaisesRegex(ValueError,'Missing selected RVAs'):
                deep_cfg._load_export(path,['0x100','0x200'])
            with self.assertRaisesRegex(ValueError,'duplicate'):
                path.write_text(path.read_text()*2)
                deep_cfg._load_export(path,['0x100'])


if __name__ == '__main__':
    unittest.main()
