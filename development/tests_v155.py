"""v0.15.5 regression: no false confirmation; five failures isolated."""
import copy
import csv
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from app.diagnostics.independent_rva_audit_common import response
from app.diagnostics.independent_rva_audit_fileexists import compare_sites,best_windows
from app.diagnostics.independent_rva_audit_tickets import table_comparison
from app.diagnostics.independent_rva_audit_global import check_consistency
from app.diagnostics.independent_rva_audit import run_all, MODULES


def src_window():
    return {'slot_rva':'0x10000','owner_refs_truncated':False,'owner_code_refs':[
          {'owner_rva':'0x100','site_rva':'0x110','delta':-4},
          {'owner_rva':'0x100','site_rva':'0x118','delta':-4},
          {'owner_rva':'0x200','site_rva':'0x230','delta':9}]}


def dest_window():
    return {'slot_rva':'0x20000','owner_refs_truncated':False,'owner_code_refs':[
          {'owner_rva':'0x10100','site_rva':'0x10110','delta':-4},
          {'owner_rva':'0x10100','site_rva':'0x10118','delta':-4},
          {'owner_rva':'0x10200','site_rva':'0x10230','delta':9}]}


class FileExistsEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.vt={0x100:0x10100,0x200:0x10200}
    def test_exact_site_and_unique_owners(self):
        data=compare_sites(src_window(),dest_window(),self.vt)
        self.assertEqual(data['exact_sites'],3)
        self.assertEqual(data['exact_distinct_owners'],2)
        self.assertEqual(data['all_matched_sites'],3)
    def test_shifted_site_separated_from_exact(self):
        d=dest_window()
        for x in d['owner_code_refs']:x['delta']+=4
        data=compare_sites(src_window(),d,self.vt)
        self.assertEqual(data['exact_sites'],0)
        self.assertEqual(data['all_matched_sites'],3)
        self.assertEqual(data['nonzero_shift_histogram']['4'],3)
        self.assertEqual(data['nonzero_shift_owner_counts']['4'],2)
    def test_different_relative_code_site_is_not_match(self):
        d=dest_window();d['owner_code_refs'][0]['site_rva']='0x10111'
        self.assertEqual(compare_sites(src_window(),d,self.vt)['exact_sites'],2)
    def test_repeat_one_callsite_not_independent_owners(self):
        d=dest_window()
        d['owner_code_refs'].append(copy.deepcopy(d['owner_code_refs'][0]))
        self.assertEqual(compare_sites(src_window(),d,self.vt)['exact_distinct_owners'],2)
    def test_unmapped_owner_not_match(self):
        self.assertEqual(compare_sites(src_window(),dest_window(),{})['exact_sites'],0)
    def test_false_site_no_evidence(self):
        d=dest_window();d['owner_code_refs']=[]
        self.assertEqual(compare_sites(src_window(),d,self.vt)['all_matched_sites'],0)
    def test_truncation_exposed(self):
        d=dest_window();d['owner_refs_truncated']=True
        self.assertTrue(compare_sites(src_window(),d,self.vt)['new_refs_truncated'])
    def test_missing_pointer_window(self):
        self.assertIsNone(best_windows({'pointer_slots':[]},{'pointer_slots':[dest_window()]},self.vt))
    def test_window_with_weak_evidence_loses(self):
        weak=dest_window();weak['owner_code_refs']=weak['owner_code_refs'][:1]
        old={'pointer_slots':[src_window()]};new={'pointer_slots':[weak,dest_window()]}
        self.assertEqual(best_windows(old,new,self.vt)['exact_sites'],3)


class TicketTests(unittest.TestCase):
    def setUp(self):
        self.vt={0x10:0x110,0x20:0x120,0x30:0x130,0x40:0x140,0x50:0x150}
    def window(self,base,offset=0,shift=0):
        return {'slot_rva':hex(base),'neighbors':[
            {'delta':i+shift,'target_rva':hex(offset+i*0x10)} for i in range(1,6)]}
    def test_exact_position_five_mapped_anchors(self):
        a={'pointer_slots':[self.window(0x100,0)]}
        b={'pointer_slots':[self.window(0x200,0x100)]}
        x=table_comparison(a,b,self.vt)
        self.assertEqual(x['exact_slot_anchors'],5)
    def test_shifted_table_is_not_correct_slot(self):
        a={'pointer_slots':[self.window(0x100,0)]}
        b={'pointer_slots':[self.window(0x200,0x100,shift=-29)]}
        x=table_comparison(a,b,self.vt)
        self.assertEqual(x['exact_slot_anchors'],0)
        self.assertEqual(x['wrong_slot_best_shift'],-29)
        self.assertEqual(x['wrong_slot_shifted_anchors'],5)
    def test_missing_table_not_wrong_candidate(self):
        self.assertIsNone(table_comparison({'pointer_slots':[self.window(0x100,0)]},
                                           {'pointer_slots':[]},self.vt))


class GlobalTests(unittest.TestCase):
    def prep(self):
        preview=[{'source_rva':'0x10','candidate_rva':'0x110','names':'A','status':'HYPOTHESIS'},
                 {'source_rva':'0x20','candidate_rva':'0x120','names':'B','status':'HYPOTHESIS'}]
        refs=[{'reference_rva':'0x10','name':'A'},
              {'reference_rva':'0x10','name':'A alias'},
              {'reference_rva':'0x20','name':'B'},
              {'reference_rva':'0x30','name':'Dispatch'}]
        return preview,refs,{0x10:{0x110},0x20:{0x120}}
    def test_alias_not_collision(self):
        p,r,c=self.prep();d=check_consistency(p,r,c)
        self.assertEqual(d['reference_entries'],4)
        self.assertEqual(d['reference_unique_rvas'],3)
        self.assertFalse(d['target_collisions'])
        self.assertEqual(d['missing_source_rvas'],['0x30'])
        self.assertEqual(d['legitimate_source_aliases']['0x10'],['A','A alias'])
    def test_real_target_collision(self):
        p,r,c=self.prep();p[1]['candidate_rva']='0x110'
        d=check_consistency(p,r,c)
        self.assertEqual(len(d['target_collisions']),1)
        self.assertIn('TARGET_RVA_COLLISION',{x['type'] for x in d['issues']})
    def test_pending_address_outside_set_flagged(self):
        p,r,c=self.prep();p[0]['candidate_rva']='0x333'
        self.assertIn('PENDING_SELECTED_OUTSIDE_CANDIDATE_SET',
                      {x['type'] for x in check_consistency(p,r,c)['issues']})
    def test_duplicate_source_in_preview(self):
        p,r,c=self.prep();p.append(copy.deepcopy(p[0]))
        self.assertIn('SOURCE_DUPLICATED_IN_FUSION',
                      {x['type'] for x in check_consistency(p,r,c)['issues']})
    def test_unlisted_reference_is_not_incorrect_rva(self):
        p,r,c=self.prep()
        issues=check_consistency(p,r,c)['issues']
        missing=next(x for x in issues if x['type']=='NOT_IN_46_MAPPING_PREVIEW')
        self.assertEqual(missing['cause'],'UNKNOWN_NOT_AUTOMATICALLY_BAD')


class SuiteTests(unittest.TestCase):
    def context(self,tmp):
        return {'root':Path(tmp),'pair':{'known_sha256':'a'*64,'target_sha256':'b'*64},
                'vt':{},'v152':{'known':{},'target':{}},
                'v154':{'known':{},'target':{}},'feature_errors':{}}
    def test_five_modules_write_independently(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx=self.context(tmp)
            with patch('app.diagnostics.independent_rva_audit.common_context',return_value=ctx):
                d=run_all(tmp,progress=lambda _:None)
            self.assertEqual(set(d['module_statuses']),set(k for k,_ in MODULES))
            self.assertEqual(d['status'],'PARTIAL_WITH_MODULE_ERRORS')  # no candidate universe
            out=Path(tmp)/'experimental_v155'
            for k,_ in MODULES:
                self.assertTrue((out/(k+'.json')).exists())
            self.assertTrue((out/'suite_review.json').is_file())
            self.assertTrue((out/'decision_ledger.csv').is_file())
            self.assertFalse(list(out.glob('*.partial')))
            self.assertFalse(list(Path(tmp).glob('*.toml')))
    def test_single_module_exception_does_not_abort_others(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx=self.context(tmp);mod=MODULES[0][1]
            with patch('app.diagnostics.independent_rva_audit.common_context',return_value=ctx),\
                 patch(mod+'.run',side_effect=RuntimeError('deliberate test failure')):
                out=run_all(tmp,progress=lambda _:None)
            self.assertEqual(out['module_statuses']['fileexists'],'ERROR')
            self.assertEqual(len(out['module_statuses']),5)
            self.assertIn('deliberate test failure',out['module_errors']['fileexists'])
    def test_atomic_json_overwrite_no_partial(self):
        from app.diagnostics.independent_rva_audit import atomic_json
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'suite.json';atomic_json(p,{'x':1});atomic_json(p,{'x':2})
            self.assertEqual(json.loads(p.read_text())['x'],2)
            self.assertFalse((Path(tmp)/'suite.json.partial').exists())
    def test_response_rejects_unsupported_verified_status(self):
        with self.assertRaises(AssertionError):response('fake','MAGIC_CONFIRMED')
    def test_response_never_auto_approves(self):
        self.assertFalse(response('fileexists','STRONG_CANDIDATE')['auto_approved'])


class UserArchiveRegression(unittest.TestCase):
    path=Path('/mnt/data/v1550_build/user_results')
    @unittest.skipUnless(path.is_dir(),'Sample user archive not mounted on this machine')
    def test_all_five_on_known_v154_results(self):
        out=run_all(self.path,progress=lambda _:None)
        self.assertEqual(out['status'],'COMPLETE')
        self.assertEqual(out['module_errors'],{})
        root=self.path/'experimental_v155'
        fe=json.loads((root/'fileexists.json').read_text())
        self.assertEqual(fe['groups'][0]['leader_rva'],'0x63FED0')
        self.assertEqual(fe['groups'][0]['leader_unique_owners'],38)
        self.assertEqual(fe['groups'][0]['leader_same_delta_sites'],73)
        self.assertEqual(fe['groups'][0]['leader_all_site_matches'],83)
        self.assertEqual(len(fe['details']),98)
        tk=json.loads((root/'tickets.json').read_text())
        self.assertEqual(tk['groups'][0]['leader_exact_slot_anchors'],25)
        self.assertEqual(tk['groups'][1]['leader_exact_slot_anchors'],27)
        self.assertEqual(tk['groups'][0]['most_shifted_rival_rva'],'0x867450')
        global_mod=json.loads((root/'global.json').read_text())
        self.assertFalse(global_mod['groups'][0]['target_collisions'])
        self.assertEqual(len(global_mod['details']),46)
        self.assertEqual(out['new_verified_rvas'],0)

if __name__=='__main__':unittest.main()
