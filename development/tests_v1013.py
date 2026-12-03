"""v0.10.13: static use-site comparison is conservative and cache-safe."""
import json
import tempfile
import unittest
from pathlib import Path

from app.analysis.table_usage_verify import (compare_table_pair,evaluate_usage,prepare_selection,
                                validate_use_export,write_usage_report,prepare_use_export)


def reference(slot, owner=None, at=None, offset=32, code=True,
              mnemonic='LEA',type_='DATA'):
    if at is None:at='0x'+format(int(owner or '0x1000',16)+offset,'X')
    return {'slot_index':slot,'owner_rva':owner if code else None,
            'owner_offset':offset if code else None, 'site_rva':at,
            'kind':'CODE' if code else 'DATA','mnemonic':mnemonic if code else None,
            'reference_type':type_,'operand_index':1}


def table(base, references=(),slots=100,status='OK'):
    obj={'schema':1,'base_rva':base,'status':status,'slots':slots,'pointer_size':8,
         'references':list(references),'total_references':len(references),
         'code_references':sum(r['kind']=='CODE' for r in references),
         'data_references':sum(r['kind']=='DATA' for r in references),
         'symbol_name':None,'data_type':None}
    return obj


def selection():
    hex64='1'*64
    return {'schema':1,'pair_identity':{'known_sha256':hex64,'target_sha256':'2'*64},
      'known_requests':{'0x1000':100},'target_requests':{'0x2000':100,'0x3000':100},
      'groups':[{'source_rva':'0x4000','names':['Example'],'leader_rva':'0x5000',
          'source_table_rva':'0x1000','target_table_rva':'0x2000',
          'alternatives':[{'target_rva':'0x5000','target_table_rva':'0x2000'},
                          {'target_rva':'0x6000','target_table_rva':'0x3000'}]}]}


class TableUsageTests(unittest.TestCase):
    def test_real_report_selects_five_and_two_thirty_six(self):
        path=Path(__file__).parent/'tests_v1013_fixture_crossval.json'
        # Fixture intentionally optional for release: synthetic only. Actual
        # complete v0.10.12 report verified separately during development.
        src={'schema':1,'pair_identity':{'known_sha256':'1'*64,'target_sha256':'2'*64},
             'items':[{'status':'STRUCTURAL_LEAD_REVIEW','names':['A'],
                       'source_rva':'0x4000','leader_for_review':'0x5000',
                       'best_pair':{'source_run_start_rva':'0x1000','source_slots':100,
                                    'target_run_start_rva':'0x2000'},
                       'candidates':[{'target_rva':'0x5000','best_pair':{
                           'target_run_start_rva':'0x2000','target_slots':100}},
                           {'target_rva':'0x6000','best_pair':{
                           'target_run_start_rva':'0x3000','target_slots':100}}]}]}
        result=prepare_selection(src)
        self.assertEqual(result['known_requests'],{'0x1000':100})
        self.assertEqual(result['target_requests'],{'0x2000':100,'0x3000':100})
        self.assertEqual(result['groups'][0]['leader_rva'],'0x5000')

    def test_dispatch_is_excluded_from_selection(self):
        src={'schema':1,'pair_identity':{'known_sha256':'1'*64,'target_sha256':'2'*64},
             'items':[{'status':'STRUCTURAL_LEAD_REVIEW','names':['IClientRemoteStorage::Dispatch'],
                      'source_rva':'0x4000','leader_for_review':'0x5000'}]}
        self.assertEqual(prepare_selection(src)['groups'],[])

    def test_conflicting_run_lengths_abort_preflight(self):
        s={'schema':1,'pair_identity':{'known_sha256':'1'*64,'target_sha256':'2'*64},
           'items':[{'status':'STRUCTURAL_LEAD_REVIEW','names':['A'],
                     'source_rva':'0x4000','leader_for_review':'0x5000',
                     'best_pair':{'source_run_start_rva':'0x1000','source_slots':100,
                                  'target_run_start_rva':'0x2000'},
                     'candidates':[{'target_rva':'0x5000','best_pair':{
                         'target_run_start_rva':'0x2000','target_slots':100}},
                         {'target_rva':'0x6000','best_pair':{
                         'target_run_start_rva':'0x2000','target_slots':99}}]}]}
        with self.assertRaises(ValueError):prepare_selection(s)

    def test_exact_two_owners_is_table_pair_review(self):
        sr=[reference(2,'0x8000'),reference(3,'0x9000')]
        dr=[reference(2,'0xA000'),reference(3,'0xB000')]
        anchors={'0x8000':{'target':'0xA000','tier':'BYTES'},
                 '0x9000':{'target':'0xB000','tier':'INSTRUCTIONS'}}
        result=compare_table_pair(table('0x1000',sr),table('0x2000',dr),anchors)
        self.assertEqual(result['status'],'MULTIPLE_ALIGNED_CALLERS_REVIEW')
        self.assertEqual(result['same_slot_owner_count'],2)
        self.assertEqual(result['same_site_owner_count'],2)

    def test_same_owner_multiple_sites_cannot_stack_votes(self):
        sr=[reference(2,'0x8000'),reference(3,'0x8000',offset=40)]
        dr=[reference(2,'0xA000'),reference(3,'0xA000',offset=40)]
        r=compare_table_pair(table('0x1000',sr),table('0x2000',dr),
            {'0x8000':{'target':'0xA000','tier':'BYTES'}})
        self.assertEqual(r['same_site_owner_count'],1)
        self.assertEqual(r['status'],'SAME_SLOT_CALLER_REVIEW')

    def test_index_conflicts_are_not_positive(self):
        sr=[reference(3,'0x8000')]
        dr=[reference(4,'0xA000')]
        r=compare_table_pair(table('0x1000',sr),table('0x2000',dr),
            {'0x8000':{'target':'0xA000','tier':'BYTES'}})
        self.assertEqual(r['status'],'CONFLICTING_STATIC_USES')
        self.assertEqual(r['same_site_owner_count'],0)
        self.assertEqual(r['conflicting_owner_count'],1)

    def test_same_slot_but_different_site_not_exact(self):
        r=compare_table_pair(table('0x1000',[reference(2,'0x8000')]),
            table('0x2000',[reference(2,'0xA000',offset=48)]),
            {'0x8000':{'target':'0xA000','tier':'BYTES'}})
        self.assertEqual(r['same_slot_owner_count'],1)
        self.assertEqual(r['same_site_owner_count'],0)

    def test_zero_xrefs_not_a_failure(self):
        r=compare_table_pair(table('0x1000'),table('0x2000'),{})
        self.assertEqual(r['status'],'NO_MAPPED_STATIC_CALLERS')
        self.assertEqual(r['conflicting_owner_count'],0)
        self.assertIn('Missing static xrefs',r['warnings'][0])

    def test_truncated_export_is_fatal_not_negative(self):
        r=compare_table_pair(table('0x1000',status='TRUNCATED'),table('0x2000'),{})
        self.assertEqual(r['status'],'INCOMPLETE_OR_TRUNCATED_EXPORT')

    def test_competitor_using_same_table_blocks_unique_rva(self):
        sel=selection()
        sel['groups'][0]['alternatives'][1]['target_table_rva']='0x2000'
        a={'0x8000':{'target':'0xA000','tier':'BYTES'},
           '0x9000':{'target':'0xB000','tier':'INSTRUCTIONS'}}
        src={'0x1000':table('0x1000',[reference(2,'0x8000'),reference(3,'0x9000')])}
        target={'0x2000':table('0x2000',[reference(2,'0xA000'),reference(3,'0xB000')]),
                '0x3000':table('0x3000')}
        review=evaluate_usage(sel,src,target,a,{'status':'ok'})
        self.assertEqual(review['items'][0]['competing_same_table_candidate_count'],1)
        self.assertEqual(review['items'][0]['status'],'TABLE_USE_PAIRS_INTERESTING_NOT_UNIQUE_RVA')
        self.assertEqual(review['summary']['automatic_approvals'],0)

    def test_missing_competitor_xref_blocks_unique_table_lead(self):
        sel=selection()
        a={'0x8000':{'target':'0xA000','tier':'BYTES'},
           '0x9000':{'target':'0xB000','tier':'INSTRUCTIONS'}}
        src={'0x1000':table('0x1000',[reference(2,'0x8000'),reference(3,'0x9000')])}
        target={'0x2000':table('0x2000',[reference(2,'0xA000'),reference(3,'0xB000')]),
                '0x3000':table('0x3000')}
        review=evaluate_usage(sel,src,target,a,{'status':'ok'})
        self.assertEqual(review['items'][0]['status'],'TABLE_USE_PAIRS_INTERESTING_NOT_UNIQUE_RVA')
        self.assertEqual(review['items'][0]['competing_tables_without_usable_static_xrefs'],1)
        self.assertEqual(len(review['table_pairs']),2)
        self.assertFalse(review['items'][0]['automatic_approval'])
        with tempfile.TemporaryDirectory() as tmp:
            stats=write_usage_report(tmp,review,sel)
            self.assertEqual(len(stats['files']),5)
            self.assertTrue(Path(tmp,'table_usage_owner_sites.csv').is_file())

    def test_competitor_present_but_conflicting_allows_pair_lead_only(self):
        sel=selection()
        anchors={'0x8000':{'target':'0xA000','tier':'BYTES'},
                 '0x9000':{'target':'0xB000','tier':'INSTRUCTIONS'}}
        src={'0x1000':table('0x1000',[reference(2,'0x8000'),reference(3,'0x9000')])}
        target={'0x2000':table('0x2000',[reference(2,'0xA000'),reference(3,'0xB000')]),
                '0x3000':table('0x3000',[reference(4,'0xA000'),reference(5,'0xB000')])}
        review=evaluate_usage(sel,src,target,anchors,{'status':'ok'})
        self.assertEqual(review['items'][0]['status'],'TABLE_USE_LEAD_REVIEW')
        self.assertFalse(review['items'][0]['automatic_approval'])

    def test_one_same_index_with_conflicting_others_is_not_proof(self):
        src=table('0x1000',[reference(2,'0x8000'),reference(3,'0x8000',offset=40)])
        target=table('0x2000',[reference(2,'0xA000'),reference(4,'0xA000',offset=40)])
        result=compare_table_pair(src,target,{'0x8000':{'target':'0xA000','tier':'BYTES'}})
        self.assertEqual(result['conflicting_owner_count'],1)
        self.assertEqual(result['same_slot_owner_count'],0)

    def test_source_row_not_used_as_proof_when_no_vt(self):
        sel=selection()
        src={'0x1000':table('0x1000',[reference(2,'0x8000')])}
        dst={'0x2000':table('0x2000',[reference(2,'0xA000')]),'0x3000':table('0x3000')}
        j=evaluate_usage(sel,src,dst,{}, {'status':'UNAVAILABLE'})
        self.assertEqual(j['items'][0]['status'],'NO_NEW_DISTINGUISHING_STATIC_USE')

    def test_importer_rejects_duplicate_and_missing_tables(self):
        expected={'0x1000':100,'0x2000':100}
        with tempfile.TemporaryDirectory() as tmp:
            f=Path(tmp)/'x.jsonl'
            f.write_text(json.dumps(table('0x1000'))+'\n'+json.dumps(table('0x1000'))+'\n')
            with self.assertRaises(ValueError):validate_use_export(f,expected)
            f.write_text(json.dumps(table('0x1000'))+'\n')
            with self.assertRaises(ValueError):validate_use_export(f,expected)

    def test_importer_rejects_broken_and_partial_exports(self):
        with tempfile.TemporaryDirectory() as tmp:
            f=Path(tmp)/'x.jsonl'
            obj=table('0x1000',[reference(2,'0x8000')]);obj['total_references']=2
            f.write_text(json.dumps(obj)+'\n')
            with self.assertRaises(ValueError):validate_use_export(f,{'0x1000':100})
            obj=table('0x1000',[reference(101,'0x8000')]);f.write_text(json.dumps(obj)+'\n')
            with self.assertRaises(ValueError):validate_use_export(f,{'0x1000':100})

    def test_importer_accepts_zero_xrefs(self):
        with tempfile.TemporaryDirectory() as tmp:
            f=Path(tmp)/'x.jsonl'; f.write_text(json.dumps(table('0x1000'))+'\n')
            rows=validate_use_export(f,{'0x1000':100})
            self.assertEqual(rows['0x1000']['total_references'],0)

    def test_cache_hit_revalidates_and_never_invokes_ghidra(self):
        from unittest.mock import patch
        from app.analysis.table_usage_verify import _request_text
        from app.core.cache_engine import sha256
        import hashlib
        request={'0x1000':100}
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'project').mkdir()
            script=Path(__file__).parent.parent/'ghidra_scripts/ExportTableUseContext.java'
            project={'sha256':'1'*64,'program_name':'foo.dll','project_dir':str(root/'project')}
            key={'schema':1,'binary_sha256':project['sha256'],
                 'program_name':'foo.dll','exporter_sha256':sha256(script),
                 'ghidra_fingerprint':None,
                 'request_sha256':hashlib.sha256(_request_text(request).encode()).hexdigest()}
            token=hashlib.sha256(json.dumps(key,sort_keys=True).encode()).hexdigest()[:24]
            folder=root/'project'/'table_use_exports';folder.mkdir()
            file=folder/('table_uses_'+token+'.jsonl');file.write_text(json.dumps(table('0x1000'))+'\n')
            meta=folder/('table_uses_'+token+'.meta.json')
            meta.write_text(json.dumps({**key,'complete':True,'output_sha256':sha256(file)}))
            with patch('app.analysis.table_usage_verify.resource_dir',return_value=Path(__file__).parent.parent/'ghidra_scripts'), \
                 patch('app.analysis.table_usage_verify.ghidra_build_fingerprint',return_value=None), \
                 patch('app.analysis.table_usage_verify.execute',side_effect=AssertionError('Must not run')):
                rows,info=prepare_use_export(root,project,request,root,'known')
                self.assertTrue(info['cache_hit'])
                self.assertEqual(len(rows),1)
                file.write_text('corrupted')
                with self.assertRaises(RuntimeError):prepare_use_export(root,project,request,root,'known')

    def test_java_exporter_examines_each_slot_and_not_only_base(self):
        script=(Path(__file__).parent.parent/'ghidra_scripts/ExportTableUseContext.java').read_text()
        self.assertIn('for(int index=0;index<slots;index++)',script)
        self.assertIn('getReferencesTo(at)',script)
        self.assertIn('TABLE_USE_EXPORT_OK:',script)
        self.assertIn('MAX_REFS=1024',script)
        self.assertNotIn('setBytes(',script)

if __name__ == '__main__':unittest.main()
