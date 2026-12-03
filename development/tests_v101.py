"""Synthetic independent fixtures: balanced offsets and instruction windows."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from app.analysis.local_alignment import AlignmentModel
from app.analysis.interior_alignment import (select_interior_targets, compare_interior_window,
                                validate_window_export, write_interior_review,
                                build_interior_review, prepare_instruction_export)


def anchors(left=10,right=10,delta=0x10,point=0x5000,step=0x10):
    return [{'source':x, 'target':x+delta,'delta':delta,'tier':'BYTES'}
            for x in ([point-step*i for i in range(1,left+1)] +
                      [point+step*i for i in range(1,right+1)])]


def make_window(base, tokens, center, status='OK'):
    return {'schema':1,'status':status,'rva':'0x%X'%(base+center),
            'actual_center_rva':'0x%X'%(base+center), 'function_entry_rva':'0x%X'%base,
            'center_index':center, 'before_count':center,'after_count':len(tokens)-center-1,
            'instructions':[{'rva':'0x%X'%(base+i),'token':x,
                             'mnemonic':x.split(':')[0], 'length':1}
                            for i,x in enumerate(tokens)]}


class TestLocalV101(unittest.TestCase):
    def test_expand_until_both_sides_support(self):
        # The nearest eight anchors have only one right anchor.
        point=0x5000
        a=anchors(left=11,right=3,point=point)
        p=AlignmentModel(a).predict(point)
        self.assertEqual(p['status'],'TWO_SIDED_STABLE')
        self.assertGreaterEqual(p['right_anchors'],2)
        self.assertEqual(p['expected_rva'],'0x5010')

    def test_nearest_offset_boundary_must_not_be_overridden(self):
        a=anchors(left=12,right=0,delta=0x10)
        a+=anchors(left=0,right=12,delta=-0x120)
        p=AlignmentModel(a).predict(0x5000)
        self.assertEqual(p['status'],'OFFSET_BOUNDARY')
        self.assertIsNone(p['expected_rva'])

    def test_cannot_cross_offset_boundary_to_fetch_second_right(self):
        a=anchors(left=12,right=1,delta=0x10)
        a += [{'source':0x5020,'target':0x5020-0x120,'delta':-0x120,'tier':'BYTES'}]
        p=AlignmentModel(a).predict(0x5000)
        self.assertNotEqual(p['status'],'TWO_SIDED_STABLE')
        self.assertEqual(p['right_anchors'],1)
        self.assertEqual(p['boundary_right_rva'],'0x5020')


class TestInstructionV101(unittest.TestCase):
    def setUp(self):
        self.tokens = ['OP%d:R64:I%d.' % (i, i) for i in range(27)]
        self.source=make_window(0x2000,self.tokens,12)

    def test_hint_controls_selection_not_hardcoded_name(self):
        matching={'items':[{'section':'idA', 'name':'Other', 'reference_rva':'0x200C',
            'location_status':'FUNCTION_START', 'matching_top_rva':'0x300C',
            'matching_candidates':[{'target_function_rva':'0x300C'}]}]}
        local={'items':[{'section':'idA','interior_hint':True,
            'local_prediction':{'expected_rva':'0x300C'}}]}
        selected=select_interior_targets(matching,local)
        self.assertEqual(selected['known_rvas'],['0x200C'])
        self.assertEqual(selected['target_rvas'],['0x300C'])

    def test_identical_context_can_rank_precise_instruction(self):
        true = make_window(0x3000,self.tokens,12)
        decoy_tokens = self.tokens.copy()
        for i in range(4,23):decoy_tokens[i]='WRONG%d' % i
        decoy = make_window(0x4000,decoy_tokens,12)
        result=compare_interior_window(self.source,{'0x300C':true,'0x400C':decoy},'0x300C')
        self.assertEqual(result['decision'],'INSTRUCTION_CONTEXT_REVIEW')
        self.assertEqual(result['preferred_rva'],'0x300C')
        self.assertGreater(result['top_score']['matched'],14)

    def test_can_locate_instruction_adjacent_to_shifted_prediction(self):
        # The forecast addresses an earlier instruction. The correct instruction
        # is four bytes later; we evaluate every start in the exported window.
        changed=make_window(0x3000,['NOP']*4+self.tokens,16)
        changed['rva']='0x300C';changed['status']='SNAPPED'
        result=compare_interior_window(self.source,{'0x300C':changed},'0x300C')
        self.assertEqual(result['preferred_rva'],'0x3010')
        self.assertEqual(result['decision'],'INSTRUCTION_CONTEXT_REVIEW')

    def test_crossing_ghidra_function_boundary_is_explicit(self):
        known=dict(self.source)
        known['cross_function_before']=5
        new=make_window(0x3000,self.tokens,12)
        result=compare_interior_window(known,{'0x300C':new})
        self.assertEqual(result['decision'],'BOUNDARY_CROSSING_CONTEXT_REVIEW')

    def test_identical_clones_force_abstention(self):
        first=make_window(0x3000,self.tokens,12)
        second=make_window(0x4000,self.tokens,12)
        result=compare_interior_window(self.source,{'0x300C':first,'0x400C':second},'0x300C')
        self.assertEqual(result['decision'],'AMBIGUOUS_INSTRUCTION_CONTEXT')
        self.assertIsNone(result['preferred_rva'])

    def test_short_no_information_forces_abstention(self):
        simple=make_window(0x3000,['NOP','RET'],0)
        source=make_window(0x2000,['NOP','RET'],0)
        result=compare_interior_window(source,{'0x3000':simple},'0x3000')
        self.assertEqual(result['decision'],'LOW_DISCRIMINATION')

    def test_source_not_instruction(self):
        bad={'schema':1,'rva':'0x2000','status':'NOT_INSTRUCTION'}
        result=compare_interior_window(bad,{'0x300C':make_window(0x3000,self.tokens,12)})
        self.assertEqual(result['decision'],'SOURCE_INSTRUCTION_UNAVAILABLE')

    def test_export_validation_rejects_duplicate_and_bad_center(self):
        w=make_window(0x3000,self.tokens,12)
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'windows.jsonl'
            path.write_text(json.dumps(w)+'\n'+json.dumps(w)+'\n')
            with self.assertRaises(ValueError):validate_window_export(path,['0x300C'])
            w['center_index']=4
            path.write_text(json.dumps(w)+'\n')
            with self.assertRaises(ValueError):validate_window_export(path,['0x300C'])

    def test_reports_from_fixture(self):
        matching={'items':[{'section':'idA','name':'ANY','reference_rva':'0x200C',
            'location_status':'FUNCTION_START','matching_top_rva':'0x300C',
            'matching_candidates':[{'target_function_rva':'0x300C'}]}]}
        local={'items':[{'section':'idA','interior_hint':True,
            'local_prediction':{'expected_rva':'0x300C'}}]}
        selection=select_interior_targets(matching,local)
        review=build_interior_review(selection,{'0x200C':self.source},
                    {'0x300C':make_window(0x3000,self.tokens,12)})
        with tempfile.TemporaryDirectory() as tmp:
            result=write_interior_review(tmp,selection,review)
            self.assertEqual(result['status'],'ok')
            self.assertTrue((Path(tmp)/'interior_summary.csv').is_file())
            self.assertEqual(json.loads((Path(tmp)/'interior_review.json').read_text())['items'][0]['preferred_rva'],'0x300C')

    def test_cache_rejects_wrong_checksum_and_reuses_valid_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            ghidra=root/'ghidra';(ghidra/'support').mkdir(parents=True)
            (ghidra/'support'/'analyzeHeadless').write_text('')
            project={'sha256':'ab'*32,'project_dir':str(root/'project'), 'program_name':'known.dll'}
            (root/'project').mkdir()
            rows=self.source
            def emulate(cmd,log,progress,required_marker=None):
                output=Path(cmd[cmd.index('-postScript')+2]);output.write_text(json.dumps(rows)+'\n',encoding='utf-8')
            with patch('app.analysis.interior_alignment.execute',emulate),\
                 patch('app.analysis.interior_alignment.ghidra_build_fingerprint',return_value='x'):
                _,first=prepare_instruction_export(ghidra,project,['0x200C'],root,'known')
                self.assertFalse(first['cache_hit'])
                _,second=prepare_instruction_export(ghidra,project,['0x200C'],root,'known')
                self.assertTrue(second['cache_hit'])
                Path(first['path']).write_text('corrupt')
                with self.assertRaises(RuntimeError):
                    prepare_instruction_export(ghidra,project,['0x200C'],root,'known')


if __name__=='__main__':unittest.main()
