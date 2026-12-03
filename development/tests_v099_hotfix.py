"""v0.9.9 Hotfix 1 regression: leave-one-out anchors, independent votes, audits."""
import csv
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import app.analysis.table_alignment as ta
from app.analysis.call_xref import load_vt_anchors
from tests_v098 import sample, slot


def case(section, known, targets):
    return {'section':section, 'name':section, 'reference_rva':known,
            'location_status':'FUNCTION_START',
            'original_candidate_count':len(targets),
            'matching_top_rva':targets[0],
            'matching_candidates':[{'target_function_rva':x,
                                    'matching_rank':i+1}
                                   for i,x in enumerate(targets)]}


class HotfixRegression(unittest.TestCase):
    def test_per_entry_exclusion_recovers_neighbor_anchor(self):
        # A and B are both selected for review. Global exclusion removes B,
        # even though B's pointer is A's useful neighbor. A must never use
        # its *own* VT pair to score any candidate.
        matching={'items':[case('A','0x5000',['0x6000','0x6008']),
                           case('B','0x5010',['0x6010','0x6018'])]}
        select=ta.select_table_targets(matching)
        src=sample('0x5000',[slot('0x9000','0x5000',
                                     {1:'0x5010',2:'0x7010',3:'0x5000'})])
        right=sample('0x6000',[slot('0xa000','0x6000',
                                       {1:'0x6010',2:'0x8010',3:'0x6000'})])
        wrong=sample('0x6008',[slot('0xb000','0x6008',
                                       {1:'0xdead',2:'0xbeef',3:'0x6000'})])
        anchors={'0x5000':{'target':'0x6000','tier':'BYTES'},
                 '0x5010':{'target':'0x6010','tier':'INSTRUCTIONS'},
                 '0x7010':{'target':'0x8010','tier':'BYTES'}}
        k={'0x5000':src,'0x5010':sample('0x5010')}
        t={'0x6000':right,'0x6008':wrong,
           '0x6010':sample('0x6010'),'0x6018':sample('0x6018')}
        review=ta.build_table_review(matching,select,k,t,anchors,{'status':'synthetic'})
        a=review['items'][0]
        self.assertEqual(a['decision'],'TABLE_LEADER_REVIEW')
        self.assertEqual(a['unique_table_leader'],'0x6000')
        diag=next(c['table_alignment'] for c in a['candidates'] if c['target_rva']=='0x6000')
        self.assertEqual((diag['table_hits'],diag['table_tested']),(2,2))
        self.assertEqual(diag['selected_anchor_sources'],1)
        # At offset 3, current source 0x5000 must be excluded completely.
        self.assertNotIn('0x5000',diag['best_pair']['matched_anchor_sources'])
        self.assertEqual(review['anchor_provenance']['scope'],'PER_SOURCE_LEAVE_ONE_OUT')

    def test_repeated_same_function_counts_once(self):
        src=sample('0x5000',[slot('0x9000','0x5000',
                                     {i:'0x1010' for i in range(1,29)})])
        tgt=sample('0x6000',[slot('0xa000','0x6000',
                                     {i:'0x2010' for i in range(1,29)})])
        anchors={'0x1010':{'target':'0x2010','tier':'BYTES'}}
        result=ta.align_table_runs(src,tgt,anchors)
        self.assertEqual((result['table_hits'],result['table_tested']),(1,1))
        self.assertEqual(result['anchor_offset_hits'],28)
        self.assertEqual(result['duplicate_anchor_positions'],27)
        self.assertFalse(result['comparable'])
        self.assertEqual(result['status'],'WEAK_TABLE_CONTEXT')

    def test_different_functions_not_deduplicated(self):
        src=sample('0x5000',[slot('0x9000','0x5000',
                                     {1:'0x1010',2:'0x1020',3:'0x1010'})])
        tgt=sample('0x6000',[slot('0xa000','0x6000',
                                     {1:'0x2010',2:'0x2020',3:'0x2010'})])
        anchors={'0x1010':{'target':'0x2010'},'0x1020':{'target':'0x2020'}}
        result=ta.align_table_runs(src,tgt,anchors)
        self.assertEqual((result['table_hits'],result['table_tested']),(2,2))
        self.assertEqual((result['anchor_offset_hits'],result['anchor_offset_tested']),(3,3))
        self.assertTrue(result['comparable'])

    def test_manual_interior_source_never_becomes_cross_entry_anchor(self):
        m={'items':[case('Interior','0x5000',['0x6000']),
                    case('B','0x5010',['0x6010','0x6018'])]}
        selection=ta.select_table_targets(m,{'Interior':'INSIDE_FUNCTION'})
        # Source B could otherwise use the other selected source, which is
        # known to be an internal address and cannot safely act as a VT anchor.
        k={'0x5000':sample('0x5000'),
           '0x5010':sample('0x5010',[slot('0x9000','0x5010',
                                             {1:'0x5000',2:'0x7010'})])}
        t={'0x6000':sample('0x6000'),
           '0x6010':sample('0x6010',[slot('0xa000','0x6010',
                                             {1:'0x6000',2:'0x8010'})]),
           '0x6018':sample('0x6018')}
        anchors={'0x5000':{'target':'0x6000'},
                 '0x7010':{'target':'0x8010'}}
        report=ta.build_table_review(m,selection,k,t,anchors,{'status':'test'})
        by_section={x['section']:x for x in report['items']}
        b=next(c for c in by_section['B']['candidates'] if c['target_rva']=='0x6010')
        self.assertEqual(b['table_alignment']['table_tested'],1)
        self.assertEqual(report['anchor_provenance']['known_interior_or_nonstart_anchor_excluded'],1)
        self.assertFalse(b['table_alignment']['comparable'])

    def test_actual_vt_csv_exclusion_loading_is_safe(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'vt.csv'
            with p.open('w',newline='') as f:
                w=csv.DictWriter(f,fieldnames=['source_md5','target_md5',
                    'correlator','source_rva','target_rva'])
                w.writeheader()
                for a,b in [('0x5000','0x6000'),('0x5010','0x6010'),
                            ('0x7010','0x8010')]:
                    w.writerow({'source_md5':'a'*32,'target_md5':'b'*32,
                                'correlator':'Exact Function Bytes Match',
                                'source_rva':a,'target_rva':b})
            anchors,meta=load_vt_anchors(p,(), 'a'*32,'b'*32)
            self.assertEqual(meta['bytes_anchors'],3)
            self.assertIn('0x5010',anchors)
            # Global exclusions are intentionally NOT used by table_alignment.

    def test_export_issue_report_and_regression_warning(self):
        matching={'items':[case('A','0x5000',['0x6000','0x6010'])]}
        selection=ta.select_table_targets(matching)
        src=sample('0x5000',[slot('0x9000','0x5000',
                                     {1:'0x1010',2:'0x1020'})])
        tgt=sample('0x6000',[slot('0xa000','0x6000',
                                     {1:'0x2010',2:'0x2020'})])
        anchors={'0x1010':{'target':'0x2010'},'0x1020':{'target':'0x2020'}}
        k={'0x5000':src}
        t={'0x6000':tgt,'0x6010':{'schema':2,'rva':'0x6010',
                                   'status':'ERROR','error':'Ghidra failure'}}
        initial=ta.build_table_review(matching,selection,k,t,anchors,{'status':'test'})
        with tempfile.TemporaryDirectory() as td:
            ta.write_table_review(td,selection,initial,{}, {},k,t)
            with Path(td,'table_export_issues.csv').open(encoding='utf-8-sig') as f:
                issues=list(csv.DictReader(f))
            self.assertEqual(len(issues),1)
            self.assertEqual(issues[0]['rva'],'0x6010')
            self.assertEqual(issues[0]['ghidra_error'],'Ghidra failure')
            self.assertEqual(initial['export_health']['target']['ERROR'],1)
            # Force a true regression by deleting the two supporting VT anchors.
            later=ta.build_table_review(matching,selection,k,t,{}, {'status':'test'})
            ta.write_table_review(td,selection,later,{}, {},k,t)
            with Path(td,'table_evidence_regressions.csv').open(encoding='utf-8-sig') as f:
                warnings=list(csv.DictReader(f))
            self.assertEqual(warnings[0]['reason'],'LOST_ALL_ANCHORS')
            self.assertEqual(later['export_health']['regression_count'],1)

    def test_run_uses_full_anchor_map_and_reuses_existing_export(self):
        matching={'items':[case('A','0x5000',['0x6000','0x6008'])]}
        selection=ta.select_table_targets(matching)
        k={'0x5000':sample('0x5000')}
        t={'0x6000':sample('0x6000'),'0x6008':sample('0x6008')}
        def fake_export(home,project,rvas,out,role,progress):
            return ({'known':k,'target':t}[role], {'cache_hit':True,'requested':len(rvas)})
        with tempfile.TemporaryDirectory() as td, \
             patch.object(ta,'prepare_table_export',side_effect=fake_export), \
             patch.object(ta,'load_vt_anchors',return_value=({}, {'status':'test'})) as mock:
            ret=ta.run_table_review('ghidra',{}, {},matching,td)
            self.assertEqual(mock.call_args.args[1],())
            self.assertTrue(ret['known_export']['cache_hit'])
            self.assertTrue(Path(td,'table_export_issues.csv').is_file())


if __name__=='__main__':
    unittest.main()
