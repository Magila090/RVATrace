"""v0.15.4 anti-self-confirmation and full-source regression checks."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from app.analysis.extended_rva_verification import (site_window_evidence,pair_windows,build_report,
                               write_report,FILEEXISTS)
from app.ghidra.extended_owner_export import SCHEMA,_validate,request_sets


class OwnerSiteTests(unittest.TestCase):
    vt={0x1000:0x2000,0x1100:0x2200}
    def old(self):
        return {'slot_rva':'0x9000','owner_refs_truncated':False,'owner_code_refs':[
            {'owner_rva':'0x1000','site_rva':'0x1030','delta':-4},
            {'owner_rva':'0x1000','site_rva':'0x1040','delta':-4},
            {'owner_rva':'0x1100','site_rva':'0x1130','delta':1}]}
    def new(self):
        return {'slot_rva':'0xA000','owner_refs_truncated':False,'owner_code_refs':[
            {'owner_rva':'0x2000','site_rva':'0x2030','delta':-4},
            {'owner_rva':'0x2000','site_rva':'0x2040','delta':-4},
            {'owner_rva':'0x2200','site_rva':'0x2230','delta':1}]}
    def test_three_sites_but_two_independent_owners(self):
        x=site_window_evidence(self.old(),self.new(),self.vt)
        self.assertEqual(x['exact_owner_site_count'],3)
        self.assertEqual(x['exact_owner_site_distinct_owners'],2)
        self.assertEqual(x['matching_owner_delta_count'],2)
    def test_site_offset_must_match(self):
        b=self.new();b['owner_code_refs'][0]['site_rva']='0x2035'
        x=site_window_evidence(self.old(),b,self.vt)
        self.assertEqual(x['exact_owner_site_count'],2)
    def test_slot_delta_must_match(self):
        b=self.new();b['owner_code_refs'][0]['delta']=26
        x=site_window_evidence(self.old(),b,self.vt)
        self.assertEqual(x['exact_owner_site_count'],2)
    def test_same_owner_wrong_slot_all_not_validated(self):
        b=self.new()
        for item in b['owner_code_refs']:item['delta']+=2
        x=site_window_evidence(self.old(),b,self.vt)
        self.assertEqual(x['exact_owner_site_count'],0)
        self.assertEqual(x['matching_owner_delta_count'],0)
    def test_missing_vt_mapping_not_guess(self):
        x=site_window_evidence(self.old(),self.new(),{})
        self.assertEqual(x['exact_owner_site_count'],0)
    def test_dup_site_not_double_counted(self):
        a=self.old();a['owner_code_refs'].append(copy.deepcopy(a['owner_code_refs'][0]))
        b=self.new();b['owner_code_refs'].append(copy.deepcopy(b['owner_code_refs'][0]))
        x=site_window_evidence(a,b,self.vt)
        self.assertEqual(x['exact_owner_site_count'],3)
    def test_truncation_flag_propagates(self):
        a=self.old();a['owner_refs_truncated']=True
        x=site_window_evidence(a,self.new(),self.vt)
        self.assertTrue(x['source_owner_refs_truncated'])
        self.assertFalse(x['target_owner_refs_truncated'])
    def test_unknown_windows_not_evidence(self):
        self.assertIsNone(pair_windows({'pointer_slots':[self.old()]},{'pointer_slots':[]},self.vt))
    def test_empty_refs_never_positive(self):
        a=self.old();a['owner_code_refs']=[]
        self.assertEqual(site_window_evidence(a,self.new(),self.vt)['exact_owner_site_count'],0)
    def test_relative_offset_not_absolute_site_rva(self):
        a=self.old();b=self.new()
        self.assertNotEqual(a['owner_code_refs'][0]['site_rva'],b['owner_code_refs'][0]['site_rva'])
        self.assertEqual(site_window_evidence(a,b,self.vt)['exact_owner_site_count'],3)
    def test_best_window_uses_more_independent_owners(self):
        a=self.old();b=self.new();c=self.new();c['owner_code_refs']=c['owner_code_refs'][:1]
        x=pair_windows({'pointer_slots':[a]}, {'pointer_slots':[c,b]},self.vt)
        self.assertEqual(x['exact_owner_site_distinct_owners'],2)


class NewExportTests(unittest.TestCase):
    def row(self):
        return {'schema':SCHEMA,'rva':'0x1000','pointer_slots':[
            {'slot_rva':'0x8000','scan_span':96,'neighbors':[],
             'owner_code_refs':[{'owner_rva':'0x400','site_rva':'0x420','delta':0}],
             'owner_ref_count':1,'owner_refs_truncated':False}],
            'centers_truncated':False,'nonfunction_refs':1}
    def test_accepts_512_owner_refs(self):
        row=self.row();row['pointer_slots'][0]['owner_code_refs']=[
            {'owner_rva':'0x400','site_rva':hex(0x420+i),'delta':0} for i in range(512)]
        row['pointer_slots'][0]['owner_ref_count']=512
        self.assertEqual(len(_validate([row],[0x1000])),1)
    def test_rejects_513_refs(self):
        row=self.row();row['pointer_slots'][0]['owner_code_refs']=[
            {'owner_rva':'0x400','site_rva':hex(0x420+i),'delta':0} for i in range(513)]
        row['pointer_slots'][0]['owner_ref_count']=513
        with self.assertRaises(ValueError):_validate([row],[0x1000])
    def test_rejects_duplicate_rva(self):
        row=self.row()
        with self.assertRaises(ValueError):_validate([row,row],[0x1000,0x1100])
    def test_rejects_wrong_schema(self):
        row=self.row();row['schema']='dll_analyzer_interface_owners_v153_v1'
        with self.assertRaises(ValueError):_validate([row],[0x1000])
    def test_rejects_wrong_span(self):
        row=self.row();row['pointer_slots'][0]['scan_span']=1024
        with self.assertRaises(ValueError):_validate([row],[0x1000])


class UserArchiveRegression(unittest.TestCase):
    base=Path('/mnt/data/v1540_test_data')
    @unittest.skipUnless(base.is_dir(), 'saved user archive is not available')
    def test_real_archive_fileexists_owner_sites(self):
        d=build_report(self.base)
        self.assertEqual(d['summary']['candidate_pairs'],201)
        self.assertEqual(d['summary']['new_semantically_confirmed_rvas'],0)
        self.assertEqual(d['summary']['owner_site_matches'],23)
        f=next(x for x in d['groups'] if x['source_rva']=='0x61F6F0')
        self.assertEqual(f['targeted_leader_rva'],'0x63FED0')
        self.assertEqual(f['top_owner_site_functions'],12)
        self.assertEqual(f['top_owner_site_count'],23)
        self.assertEqual(f['previous_best_rva'],'0xDDB60')
        # An absent positive reference is NOT equivalent to a proof of wrong RVA.
        self.assertTrue(all(not item['excluded_as_wrong'] for item in d['candidate_ledger']))
    @unittest.skipUnless(base.is_dir(), 'saved user archive is not available')
    def test_ticket_full_candidate_ledger(self):
        d=build_report(self.base)
        tickets={x['source_rva']:x for x in d['groups']}
        self.assertEqual(tickets['0x72C7A0']['targeted_leader_rva'],'0x74BFE0')
        self.assertEqual(tickets['0x82C680']['targeted_leader_rva'],'0x84D950')
        self.assertEqual(tickets['0x72C7A0']['top_exact_slot_anchors'],25)
        self.assertEqual(tickets['0x82C680']['top_exact_slot_anchors'],27)
        self.assertEqual(tickets['0x82C680']['table_window_covered'],23)
    @unittest.skipUnless(base.is_dir(), 'saved user archive is not available')
    def test_readonly_csv_and_checklist(self):
        d=build_report(self.base)
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(write_report(tmp,d))
            self.assertTrue((path/'experimental_v154_candidate_ledger.csv').is_file())
            self.assertEqual(len((path/'experimental_v154_owner_sites.csv').read_text().splitlines()),24)
            self.assertEqual(len((path/'experimental_v154_summary.csv').read_text().splitlines()),8)
            txt=(path/'experimental_v154_checklist.txt').read_text()
            self.assertIn('FileExists',txt)
            self.assertIn('0x63FED0',txt)
            self.assertIn('Dispatch',d['limitations'][-1])

if __name__=='__main__':unittest.main()
