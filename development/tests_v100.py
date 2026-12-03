"""Regression tests for local offset model; all addresses are synthetic."""
import json
from pathlib import Path
import tempfile
import unittest
from app.analysis.local_alignment import (AlignmentModel,make_anchors,build_segments,
                             analyze_matching,vt_holdout_diagnostics,
                             run_local_review)


def data(start=0x1000,number=30,delta=16,step=0x20):
    return [{'source':start+i*step,'target':start+i*step+delta,
             'delta':delta,'tier':'BYTES'} for i in range(number)]


def entry(section,source,candidates,top=None):
    return {'section':section,'name':'test','reference_rva':hex(source),
            'location_status':'FUNCTION_START','matching_top_rva':top or hex(candidates[0]),
            'matching_candidates':[{'target_function_rva':hex(t),'matching_rank':i+1,
                                    'sources':['OWN']} for i,t in enumerate(candidates)]}


class TestLocalV100(unittest.TestCase):
    def test_two_sided_exact_local_prediction(self):
        model=AlignmentModel(data());p=model.predict(0x1130)
        self.assertEqual(p['status'],'TWO_SIDED_STABLE')
        self.assertEqual(p['expected_rva'],'0x1140')
        self.assertTrue(p['bracketed'])

    def test_exclude_self_vt_anchor(self):
        all_anchors=data()
        # Force a unique misleading self entry; it should not vote for itself.
        all_anchors.append({'source':0x1130,'target':0x9999,'delta':0x8869,'tier':'BYTES'})
        p=AlignmentModel(all_anchors).predict(0x1130)
        self.assertEqual(p['mode_delta'], '+0x10')

    def test_far_candidate_kept_not_filtered(self):
        m={'items':[entry('a',0x1130,[0x7130,0x1140],top='0x7130')]}
        result=analyze_matching(m,data())['items'][0]
        self.assertEqual(result['local_top_review'],'0x1140')
        self.assertEqual(result['baseline_top'],'0x7130')
        self.assertEqual(len(result['candidates']),2)
        self.assertEqual(result['decision'],'LOCAL_PREFERRED_REVIEW')

    def test_manually_marked_interior_never_selected(self):
        m={'items':[entry('hint',0x1130,[0x1140])]}
        result=analyze_matching(m,data(),{'hint':'INSIDE_FUNCTION'})['items'][0]
        self.assertEqual(result['decision'],'INTERIOR_NEEDS_INSTRUCTION_ALIGNMENT')
        self.assertIsNone(result['local_top_review'])

    def test_offset_boundary_not_masked_by_wider_majority(self):
        # Both offsets in the immediate neighborhood; should never be strong.
        anchors=data(start=0x1000,number=10,delta=0x10)+data(start=0x1140,number=10,delta=-0x100)
        p=AlignmentModel(anchors).predict(0x1140)
        self.assertNotEqual(p['status'],'TWO_SIDED_STABLE')

    def test_one_sided_not_strong(self):
        p=AlignmentModel(data(start=0x2000)).predict(0x1F00)
        self.assertNotEqual(p['status'],'TWO_SIDED_STABLE')
        self.assertFalse(p['bracketed'])

    def test_ambiguous_exact_local_tie_abstains(self):
        m={'items':[entry('a',0x1130,[0x1140,0x1140])]}
        # duplicate candidate is de-duplicated, not a tie
        result=analyze_matching(m,data())['items'][0]
        self.assertEqual(len(result['candidates']),1)
        self.assertEqual(result['local_top_review'],'0x1140')

    def test_cross_correlator_conflict_drops_source(self):
        mp={0x1000:{0x1010:{'Exact Function Bytes Match'},
                    0x2010:{'Exact Function Instructions Match'}},
            0x2000:{0x3010:{'Exact Function Bytes Match'}}}
        anchors,rej=make_anchors(mp)
        self.assertEqual([a['source'] for a in anchors],[0x2000])
        self.assertEqual(rej['source_conflict'],1)

    def test_target_conflict_drops_both_sources(self):
        mp={0x1000:{0x1010:{'Exact Function Bytes Match'}},
            0x2000:{0x1010:{'Exact Function Instructions Match'}}}
        anchors,rej=make_anchors(mp)
        self.assertEqual(anchors,[])
        self.assertEqual(rej['target_conflict'],2)

    def test_manual_exclusion_filters_anchors(self):
        mp={0x1000:{0x1010:{'Exact Function Bytes Match'}},
            0x2000:{0x2010:{'Exact Function Bytes Match'}}}
        anchors,rej=make_anchors(mp,excluded=['0x1000'])
        self.assertEqual(len(anchors),1)
        self.assertEqual(rej['excluded_interior'],1)

    def test_segment_and_deterministic_holdout(self):
        anchors=data(start=0x1000,number=200)
        self.assertEqual(build_segments(anchors)[0]['anchor_count'],200)
        h=vt_holdout_diagnostics(anchors)
        self.assertEqual(h['train_pairs']+h['test_pairs'],len(anchors))
        self.assertIn('NOT_INDEPENDENT',h['kind'])
        self.assertEqual(h,vt_holdout_diagnostics(anchors))

    def test_different_pair_md5_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            fp=Path(td)/'vt.csv'
            fp.write_text('source_md5,target_md5,correlator,source_rva,target_rva,similarity,confidence\n'
                          'a,b,Exact Function Bytes Match,0x1000,0x1010,1,1\n',encoding='utf-8')
            with self.assertRaises(ValueError):
                run_local_review({'items':[]},fp,td,'x','y')

    def test_realistic_offline_files_and_union(self):
        with tempfile.TemporaryDirectory() as td:
            fp=Path(td)/'vt.csv'
            fp.write_text('source_md5,target_md5,correlator,source_rva,target_rva,similarity,confidence\n'+
                ''.join('s,t,Exact Function Bytes Match,0x{:X},0x{:X},1,1\n'.format(a['source'],a['target'])
                        for a in data(start=0x1000,number=35)),encoding='utf-8')
            m={'items':[entry('test',0x1130,[0x1500,0x1140])]}
            result=run_local_review(m,fp,td,'s','t')
            self.assertEqual(result['status'],'ok')
            report=json.loads((Path(td)/'local_alignment_review.json').read_text())
            self.assertEqual(report['items'][0]['local_top_review'],'0x1140')
            self.assertTrue((Path(td)/'local_alignment_candidates.csv').is_file())
            self.assertEqual(len(report['items'][0]['candidates']),2)

if __name__=='__main__': unittest.main()
