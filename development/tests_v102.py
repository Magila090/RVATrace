"""Regression tests for provisional short instruction-context proposals."""
import json
import tempfile
import unittest
from pathlib import Path
from app.analysis.interior_alignment import compare_interior_window, build_interior_review, write_interior_review


def window(start, tokens, center=0, rva=None, status='OK'):
    return dict(schema=1, rva=rva or f'0x{start+center:X}', status=status,
                actual_center_rva=f'0x{start+center:X}',
                function_entry_rva=f'0x{start:X}', center_index=center,
                before_count=center, after_count=len(tokens)-center-1,
                instructions=[dict(rva=f'0x{start+i:X}',token=token,
                                   mnemonic=token.split(':')[0],length=1)
                              for i,token in enumerate(tokens)])


TOKENS=['PUSH:R64.','MOV:R64:I2.','LEA:R64:I_LARGE.','CALL:ADDR.',
        'TEST:R64:R64.','JNZ:ADDR.']


class ShortSequencePolicy(unittest.TestCase):
    def setUp(self):
        self.source=window(0x2000,TOKENS)
        self.true=window(0x3000,TOKENS)

    def test_six_of_six_produces_local_review_proposal(self):
        result=compare_interior_window(self.source,{'0x3000':self.true},'0x3000')
        self.assertEqual(result['decision'],'SHORT_CONTEXT_CANDIDATE_REVIEW')
        self.assertEqual(result['preferred_rva'],'0x3000')
        self.assertEqual(result['top_score']['matched'],6)
        self.assertFalse(result['global_uniqueness_checked'])
        self.assertTrue(result['provisional_only'])
        self.assertEqual(result['selection_scope'],'SELECTED_TARGET_WINDOWS_ONLY')

    def test_identical_clone_fails_even_when_other_clone_far_from_prediction(self):
        result=compare_interior_window(self.source,
            {'0x3000':self.true,'0x9000':window(0x9000,TOKENS)},'0x3000')
        self.assertEqual(result['decision'],'AMBIGUOUS_SHORT_CONTEXT')
        self.assertIsNone(result['preferred_rva'])

    def test_weak_repeated_tokens_fail(self):
        source=window(0x2000,['NOP']*6)
        result=compare_interior_window(source,{'0x3000':window(0x3000,['NOP']*6)},'0x3000')
        self.assertEqual(result['decision'],'LOW_DISCRIMINATION')
        self.assertIsNone(result['preferred_rva'])

    def test_missing_target_coverage_fails(self):
        partial=window(0x3000,TOKENS[:5])
        result=compare_interior_window(self.source,{'0x3000':partial},'0x3000')
        self.assertEqual(result['decision'],'LOW_DISCRIMINATION')
        self.assertIsNone(result['preferred_rva'])

    def test_far_local_prediction_fails(self):
        result=compare_interior_window(self.source,{'0x3000':self.true},'0x4000')
        self.assertEqual(result['decision'],'LOW_DISCRIMINATION')

    def test_missing_local_prediction_fails(self):
        result=compare_interior_window(self.source,{'0x3000':self.true})
        self.assertEqual(result['decision'],'LOW_DISCRIMINATION')

    def test_target_limit_disables_short_proposal(self):
        result=compare_interior_window(self.source,{'0x3000':self.true},'0x3000',target_limit_hit=True)
        self.assertEqual(result['decision'],'LOW_DISCRIMINATION')
        self.assertIsNone(result['preferred_rva'])

    def test_invalid_second_window_disables_short_proposal(self):
        result=compare_interior_window(self.source,
            {'0x3000':self.true,'0x7000':dict(status='NOT_INSTRUCTION')},'0x3000')
        self.assertEqual(result['decision'],'LOW_DISCRIMINATION')

    def test_snapped_center_fails_short_proposal(self):
        snapped=window(0x3000,TOKENS,status='SNAPPED')
        result=compare_interior_window(self.source,{'0x3000':snapped},'0x3000')
        self.assertEqual(result['decision'],'LOW_DISCRIMINATION')

    def test_boundary_crossing_fails_short_proposal(self):
        source=dict(self.source,cross_function_after=1)
        result=compare_interior_window(source,{'0x3000':self.true},'0x3000')
        self.assertEqual(result['decision'],'LOW_DISCRIMINATION')

    def test_competing_near_match_fails_short_proposal(self):
        near=TOKENS.copy();near[-1]='JNE:ADDR.'
        result=compare_interior_window(self.source,
            {'0x3000':self.true,'0x4000':window(0x4000,near)},'0x3000')
        self.assertNotEqual(result['decision'],'SHORT_CONTEXT_CANDIDATE_REVIEW')
        self.assertIsNone(result['preferred_rva'])

    def test_review_output_contains_scope_and_decision(self):
        selection={'schema':1,'entries':[dict(section='unit',name='Unit',source_rva='0x2000',
            target_windows=['0x3000'],local_prediction='0x3000',target_limit_hit=False)]}
        review=build_interior_review(selection,{'0x2000':self.source},{'0x3000':self.true})
        with tempfile.TemporaryDirectory() as folder:
            write_interior_review(folder,selection,review)
            output=json.loads((Path(folder)/'interior_review.json').read_text())
            self.assertEqual(output['items'][0]['decision'],'SHORT_CONTEXT_CANDIDATE_REVIEW')
            self.assertFalse(output['items'][0]['global_uniqueness_checked'])
            summary=(Path(folder)/'interior_summary.csv').read_text(encoding='utf-8-sig')
            self.assertIn('SHORT_CONTEXT_CANDIDATE_REVIEW',summary)
            self.assertIn('SELECTED_TARGET_WINDOWS_ONLY',summary)


if __name__=='__main__':unittest.main()
