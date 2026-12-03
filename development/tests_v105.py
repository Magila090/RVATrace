"""v0.10.5 regressions: ambiguous boundaries, persistent overrides, structure scan."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.analysis.auto_location import (infer_locations, registry_path, old_registry_path,
                           persist_manual_overrides, load_cached_overrides)
from app.analysis.structural_recovery import evaluate, write_review, _safe_anchors
from tests_v104 import LocationTests, AdaptiveTests


class BoundaryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.home=Path(self.tmp.name)
        self.ref=[{'section':'X','name':'unknown','old_rva':0x1100}]
        self.inv=[{'rva':'0x1100','body_ranges':[['0x1100','0x11ff']]}]
        self.window={'0x1100':{'status':'OK','exact_instruction_start':True,
              'predecessor_owned_by_other_function':True,'cross_function_fallthrough':False,
              'predecessor_rva':'0x10FC','predecessor_function_rva':'0x10F4',
              'instructions':[{'rva':'0x10FC','length':4},{'rva':'0x1100','length':4}]}}

    def test_suspicion_does_not_become_override(self):
        chosen,rows=infer_locations(self.ref,self.inv,self.window)
        self.assertEqual(chosen,{})
        self.assertEqual(rows[0]['interpretation'],'SUSPECTED_INTERIOR')
        self.assertTrue(rows[0]['suspicious_boundary'])
        self.assertEqual(rows[0]['origin'],'GHIDRA_SHORT_ADJACENT_SPLIT')

    def test_no_suspicion_if_gap_or_long_predecessor(self):
        for modification in ({'predecessor_rva':'0x10F8'},
                             {'predecessor_function_rva':'0x1000'},
                             {'predecessor_owned_by_other_function':False},
                             {'status':'SNAPPED'}):
            win={**self.window['0x1100'],**modification}
            _,rows=infer_locations(self.ref,self.inv,{'0x1100':win})
            self.assertEqual(rows[0]['interpretation'],'FUNCTION_START',modification)

    def test_manual_override_wins_over_suspicion(self):
        chosen,rows=infer_locations(self.ref,self.inv,self.window,
                                     cached_hints={'X':'INSIDE_FUNCTION'})
        self.assertEqual(chosen,{'X':'INSIDE_FUNCTION'})
        self.assertEqual(rows[0]['origin'],'CACHED_USER_OVERRIDE')
        self.assertFalse(rows[0]['suspicious_boundary'])

    def test_registry_is_user_persistent_and_sha_bound(self):
        with patch.dict('os.environ',{'DLL_ANALYZER_LOCATION_HOME':str(self.home)},clear=False):
            a=registry_path(self.home/'cache-A','a'*64)
            b=registry_path(self.home/'cache-B','a'*64)
            other=registry_path(self.home/'cache-A','b'*64)
            self.assertEqual(a,b)
            self.assertNotEqual(a,other)
            self.assertNotEqual(a,old_registry_path(self.home/'cache-A','a'*64))
            persist_manual_overrides(a,'a'*64,self.ref,{'X':'INSIDE_FUNCTION'})
            self.assertEqual(load_cached_overrides(b,'a'*64,self.ref),{'X':'INSIDE_FUNCTION'})
            self.assertFalse(load_cached_overrides(other,'b'*64,self.ref))


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.out=Path(self.tmp.name)
        self.known=[
            {'rva':'0x100','direct_call_targets':['0x300','0x400'],'instruction_count':10,'body_bytes':64},
            {'rva':'0x200','direct_call_targets':['0x300'],'instruction_count':11,'body_bytes':72},
            {'rva':'0x300','direct_call_targets':['0x100'],'instruction_count':27,'body_bytes':160,
              'string_reference_tokens':['S:rare-lookup']},
            {'rva':'0x400','direct_call_targets':[],'instruction_count':18,'body_bytes':100},
        ]
        self.target=[
            {'rva':'0x1100','direct_call_targets':['0x2300','0x1400'],'instruction_count':10,'body_bytes':65},
            {'rva':'0x1200','direct_call_targets':['0x2300'],'instruction_count':11,'body_bytes':74},
            {'rva':'0x2300','direct_call_targets':['0x1100'],'instruction_count':27,'body_bytes':170,
              'string_reference_tokens':['S:rare-lookup']},
            {'rva':'0x3300','direct_call_targets':[],'instruction_count':27,'body_bytes':160},
            {'rva':'0x1400','direct_call_targets':[],'instruction_count':18,'body_bytes':100}
        ]
        self.adaptive={'items':[
            {'section':'A','name':'anchor1','reference_rva':'0x100',
             'decision':'EXISTING_LOCAL_REVIEW','preferred_rva':'0x1100'},
            {'section':'B','name':'anchor2','reference_rva':'0x200',
             'decision':'EXISTING_LOCAL_REVIEW','preferred_rva':'0x1200'},
            {'section':'C','name':'missing','reference_rva':'0x300',
             'decision':'NO_CANDIDATES','preferred_rva':None,'candidate_count':0}]
        }
        self.matching={'pair_identity':{'known_sha256':'a'*64,'target_sha256':'b'*64},
            'items':[{'section':'C','matching_candidates':[]}]}

    def test_zero_candidate_full_inventory_finds_graph_string_match(self):
        result=evaluate(self.matching,self.adaptive,self.known,self.target)
        self.assertEqual(result['summary']['anchors_used'],2)
        self.assertEqual(result['summary']['discoveries_in_zero_candidate_entries'],1)
        row=result['items'][0]
        self.assertEqual(row['best_rva'],'0x2300')
        self.assertEqual(row['decision'],'GRAPH_CONTEXT_REVIEW')
        self.assertGreaterEqual(row['candidates'][0]['matched_graph_anchors'],2)
        self.assertEqual(write_review(self.out,result)['status'],'ok')
        self.assertTrue((self.out/'structural_recovery_candidates.csv').exists())

    def test_ambiguous_source_anchor_is_excluded(self):
        loc={'items':[{'section':'A','interpretation':'SUSPECTED_INTERIOR'}]}
        self.assertEqual(_safe_anchors(self.adaptive,loc),{0x200:0x1200})
        result=evaluate(self.matching,self.adaptive,self.known,self.target,loc)
        self.assertNotEqual(result['items'][0]['decision'],'GRAPH_CONTEXT_REVIEW')

    def test_no_false_discovery_with_shape_only(self):
        self.target[2]['string_reference_tokens']=[]
        self.target[0]['direct_call_targets']=[]
        self.target[1]['direct_call_targets']=[]
        self.target[2]['direct_call_targets']=[]
        result=evaluate(self.matching,self.adaptive,self.known,self.target)
        self.assertEqual(result['items'][0]['decision'],'NO_DISTINGUISHING_CANDIDATES')
        self.assertEqual(result['items'][0]['candidate_count'],0)

    def test_same_graph_alternative_is_not_deterministically_selected(self):
        self.target.append({**self.target[2], 'rva':'0x2400'})
        self.target[0]['direct_call_targets'].append('0x2400')
        self.target[1]['direct_call_targets'].append('0x2400')
        result=evaluate(self.matching,self.adaptive,self.known,self.target)
        self.assertEqual(result['items'][0]['decision'],'ALTERNATIVES_FOUND')
        self.assertGreaterEqual(result['items'][0]['candidate_count'],2)

    def test_unchanged_candidates_stay_unchanged(self):
        a=dict(self.adaptive)
        a['items']=self.adaptive['items']+[{'section':'D','name':'already solved',
                    'reference_rva':'0x400','preferred_rva':'0x1400',
                    'decision':'EXISTING_LOCAL_REVIEW','candidate_count':1}]
        self.assertEqual(evaluate(self.matching,a,self.known,self.target)['summary']['pending_entries'],1)


if __name__ == '__main__':unittest.main()

class ExportSafetyTests(unittest.TestCase):
    def test_suspicious_boundary_blocks_ordinary_function_toml_export(self):
        from tests_v103 import ExportTests
        from app.reports.rva_export import make_review, approval_document
        from app.core.cache_engine import sha256
        fixture=ExportTests('test_pe_validated_regenerated_signature_and_aliases')
        fixture.setUp();self.addCleanup(fixture.doCleanups)
        summary_file=fixture.out/'analysis_summary.json'
        summary=json.loads(summary_file.read_text())
        summary['auto_location']={'status':'ok'}
        summary_file.write_text(json.dumps(summary))
        (fixture.out/'auto_location_review.json').write_text(json.dumps({
            'known_sha256':sha256(fixture.known),'items':[
                {'section':'0xAAAA','interpretation':'SUSPECTED_INTERIOR'}]}))
        review=make_review(fixture.src,fixture.known,fixture.target,fixture.out)
        suspect=next(x for x in review['rows'] if x['section']=='0xAAAA')
        self.assertFalse(suspect['eligible'])
        self.assertIn('POSSIBLE_INTERIOR_UNVERIFIED',suspect['warnings'])
        with self.assertRaises(ValueError):
            approval_document(review,[r['section'] for r in review['rows']])
        self.assertTrue(next(x for x in review['rows'] if x['section']=='0xBBBB')['eligible'])
