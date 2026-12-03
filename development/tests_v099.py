"""v0.9.9: union-based selection, explicit interior hints and pointer-run groups."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import app.analysis.table_alignment as ta
from app.analysis.table_structures import build_structure_review, write_structure_review
from app.diagnostics.table_quality import evaluate_table_quality
from tests_v098 import slot, sample, matching


class UnionAndStructureTests(unittest.TestCase):
    def test_union_ambiguity_includes_single_baseline_and_manual_interior(self):
        m = {'items': [
            {'section':'Union','name':'ExternalAlternative','reference_rva':'0x1000',
             'original_candidate_count':1,'union_candidate_count':3,
             'location_status':'FUNCTION_START','matching_top_rva':'0x2000',
             'matching_candidates':[{'target_function_rva':r} for r in
                                    ('0x2000','0x3000','0x4000')]},
            {'section':'Manual','name':'Interior','reference_rva':'0x1100',
             'original_candidate_count':1,'union_candidate_count':1,
             'location_status':'FUNCTION_START','matching_top_rva':'0x2200',
             'matching_candidates':[{'target_function_rva':'0x2200'}]},
            {'section':'Conflict','name':'TopConflict','reference_rva':'0x1200',
             'original_candidate_count':1,'union_candidate_count':1,
             'location_status':'FUNCTION_START','top_claim_conflicts':['other'],
             'matching_top_rva':'0x2300',
             'matching_candidates':[{'target_function_rva':'0x2300'}]},
            {'section':'Ordinary','name':'NotAmbiguous','reference_rva':'0x1300',
             'original_candidate_count':1,'union_candidate_count':1,
             'location_status':'FUNCTION_START','matching_top_rva':'0x2400',
             'matching_candidates':[{'target_function_rva':'0x2400'}]},
        ]}
        sel = ta.select_table_targets(m, {'Manual':'INSIDE_FUNCTION'})
        self.assertEqual(len(sel['entries']),3)
        self.assertEqual(len(sel['target_rvas']),5)
        labels={e['section']:e['selection_reasons'] for e in sel['entries']}
        self.assertIn('MULTIPLE_UNION_CANDIDATES', labels['Union'])
        self.assertIn('MANUAL_INTERIOR_HINT', labels['Manual'])
        self.assertIn('TOP_CLAIM_CONFLICT', labels['Conflict'])
        self.assertEqual(sel['entries'][1]['interior_hint'],True)

    def test_manual_interior_hint_prevents_function_entry_claim(self):
        m=matching(1)
        selection=ta.select_table_targets(m,{'Case':'INSIDE_FUNCTION'})
        # Ghidra calls this a FUNCTION_START, but user knows reference RVA is interior.
        source=sample('0x5000',[slot('0x9000','0x5000',{1:'0x1010',2:'0x1020'})])
        target=sample('0x6000',[slot('0xA000','0x6000',{1:'0x2010',2:'0x2020'})])
        anchors={'0x1010':{'target':'0x2010'},'0x1020':{'target':'0x2020'}}
        report=ta.build_table_review(m,selection,{'0x5000':source},
                                     {'0x6000':target},anchors,{'status':'test'})
        entry=report['items'][0]
        self.assertEqual(entry['decision'],'INSUFFICIENT_TABLE_EVIDENCE')
        self.assertIsNone(entry['unique_table_leader'])
        self.assertEqual(entry['candidates'][0]['table_alignment']['status'],
                         'INTERIOR_HINT_REVIEW')

    def test_repeated_anchor_contexts_across_distinct_arrays_are_not_proof(self):
        m=matching(2)
        selection=ta.select_table_targets(m)
        common={1:'0x2010',2:'0x2020'}
        source=sample('0x5000',[slot('0x9000','0x5000',{1:'0x1010',2:'0x1020'})])
        # Same anchor positions in *different* nonoverlapping pointer arrays.
        t1=sample('0x6000',[slot('0xA000','0x6000',common)])
        t2=sample('0x6010',[slot('0xB000','0x6010',common)])
        anchors={'0x1010':{'target':'0x2010'},'0x1020':{'target':'0x2020'}}
        report=ta.build_table_review(m,selection,{'0x5000':source},
                                     {'0x6000':t1,'0x6010':t2},anchors,{'status':'test'})
        self.assertEqual(report['items'][0]['decision'],'TABLE_TIE')
        structures=build_structure_review(report,{'0x5000':source},
                                          {'0x6000':t1,'0x6010':t2})
        self.assertEqual(structures['selected_entries'],1)
        self.assertEqual(structures['table_families'],2)
        self.assertEqual(structures['repeated_contexts'],1)
        self.assertEqual(structures['items'][0]['repeated_support_groups'][0]
                         ['target_candidates'],['0x6000','0x6010'])
        self.assertEqual(structures['families'][0]['rtti_status'],'NOT_ANALYZED')
        truth={'schema':'dll_analyzer_ground_truth_v1',
               'cases':[{'section':'Case','target_rvas':['0x6010']}]}
        stats,_=evaluate_table_quality(m,report,truth)
        self.assertEqual(stats['abstentions'],1)
        with tempfile.TemporaryDirectory() as td:
            paths=write_structure_review(td,structures)
            self.assertEqual(len(paths),4)
            saved=json.loads((Path(td)/'table_structures.json').read_text(encoding='utf-8'))
            self.assertEqual(saved['repeated_contexts'],1)

    def test_pairwise_relative_slot_layout(self):
        def record(section,name,source,top,known_slot,target_slot,
                   sstart,send,tstart,tend):
            return {'section':section,'name':name,'source_rva':source,
                    'selection_reasons':['MULTIPLE_UNION_CANDIDATES'],
                    'interior_hint':False,'unique_table_leader':top,
                    'decision':'TABLE_LEADER_REVIEW',
                    'candidates':[{'target_rva':top,'table_alignment':{
                        'comparable':True,'table_hits':3,'table_tested':3,
                        'best_pair':{'source_slot':known_slot,
                                     'target_slot':target_slot}}}]}
        r={'matching_sha256':'abc', 'items':[
            record('A','Exit','0x5000','0x6000','0x9000','0xA000',None,None,None,None),
            record('B','Launch','0x5010','0x6010','0x9008','0xA008',None,None,None,None)]}
        # Same two-slot source/target table runs shared by the two methods.
        k1=sample('0x5000',[slot('0x9000','0x5000',{1:'0x5010'})])
        k2=sample('0x5010',[slot('0x9008','0x5010',{-1:'0x5000'})])
        t1=sample('0x6000',[slot('0xA000','0x6000',{1:'0x6010'})])
        t2=sample('0x6010',[slot('0xA008','0x6010',{-1:'0x6000'})])
        s=build_structure_review(r,{'0x5000':k1,'0x5010':k2},
                                 {'0x6000':t1,'0x6010':t2})
        self.assertEqual(s['table_families'],1)
        self.assertEqual(s['relative_layout_checks'],1)
        self.assertEqual(s['relative_layout'][0]['status'],'SAME_RELATIVE_SLOT_DELTA')
        self.assertEqual(s['relative_layout'][0]['known_slot_delta'],8)

    def test_integrated_review_writes_structure_files(self):
        m=matching(2)
        src=sample('0x5000',[slot('0x9000','0x5000',
                                  {1:'0x1010',2:'0x1020'})])
        t1=sample('0x6000',[slot('0xA000','0x6000',
                                {1:'0x2010',2:'0x2020'})])
        t2=sample('0x6010',[slot('0xB000','0x6010',
                                {1:'0x2010',2:'0x2020'})])
        anchors={'0x1010':{'target':'0x2010'},'0x1020':{'target':'0x2020'}}
        def fake_export(home,project,rvas,out,role,progress):
            exports={'known':{'0x5000':src},
                     'target':{'0x6000':t1,'0x6010':t2}}[role]
            return {k:exports[k] for k in rvas}, {'cache_hit':True,'requested':len(rvas)}
        with tempfile.TemporaryDirectory() as td, \
             patch.object(ta,'prepare_table_export',side_effect=fake_export), \
             patch.object(ta,'load_vt_anchors',return_value=(anchors,{'status':'synthetic'})):
            stats=ta.run_table_review('ghidra',{}, {},m,td,progress=lambda x:None)
            self.assertEqual(stats['status'],'ok')
            self.assertEqual(stats['structures']['repeated_contexts'],1)
            for filename in ('table_structures.json','table_structures_summary.csv',
                             'table_families.csv','table_relative_layout.csv'):
                self.assertTrue((Path(td)/filename).is_file())
                self.assertIn(filename,stats['files'])

    def test_incremental_table_cache_only_exports_new_rvas(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/'ExportTableAlignment.java').write_text('fake',encoding='utf-8')
            home=root/'ghidra';(home/'support').mkdir(parents=True)
            (home/'support'/'analyzeHeadless').write_text('fake',encoding='utf-8')
            project_dir=root/'project';project_dir.mkdir()
            project={'project_dir':str(project_dir),'sha256':'a'*64,
                     'program_name':'dummy.dll'}
            calls=[]
            def pretend(cmd, log, progress, required_marker=None):
                i=cmd.index('-postScript')
                request=Path(cmd[i+3]).read_text(encoding='ascii').splitlines()
                calls.append(request)
                Path(cmd[i+2]).write_text(
                    ''.join(json.dumps(sample(r))+'\n' for r in request),
                    encoding='utf-8')
            with patch.object(ta,'resource_dir',return_value=root), \
                 patch.object(ta,'execute',side_effect=pretend):
                old,info=ta.prepare_table_export(home,project,['0x100','0x200'],root,'target')
                self.assertEqual(info['exported_rvas'],2)
                new,info=ta.prepare_table_export(home,project,
                                                 ['0x100','0x200','0x300'],root,'target')
                self.assertEqual(info['reused_rvas'],2)
                self.assertEqual(info['exported_rvas'],1)
                self.assertEqual(calls,[['0x100','0x200'],['0x300']])
                self.assertEqual(len(new),3)
                _,hit=ta.prepare_table_export(home,project,
                                             ['0x300','0x200','0x100'],root,'target')
                self.assertTrue(hit['cache_hit'])
                self.assertEqual(len(calls),2)
                # Existing manifests and original export remain intact.
                self.assertEqual(len(old),2)

    def test_real_report_selection_size_only_when_fixture_available(self):
        # Portable fixture: no user files required, 21 entries with 9 union-only cases.
        entries=[]
        for i in range(21):
            size=2 if i>=12 else 4
            entries.append({'section':'S'+str(i),'name':'N'+str(i),
                'reference_rva':hex(0x1000+i*16),'location_status':'FUNCTION_START',
                'original_candidate_count':1 if i>=12 else 2,
                'union_candidate_count':size,'matching_top_rva':hex(0x5000+i*256),
                'matching_candidates':[{'target_function_rva':hex(0x5000+i*256+j*16)}
                                       for j in range(size)]})
        self.assertEqual(len(ta.select_table_targets({'items':entries})['entries']),21)

if __name__ == '__main__':
    unittest.main()
