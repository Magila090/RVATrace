"""Regression tests for full-run provenance. No Ghidra required."""
import csv
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from app.analysis.table_family_verify import (reconstruct_runs, fingerprint_index, compare_run_sequences,
                                 outside_run_diagnostics, evaluate_family, write_family_report)


def h(tag):return hashlib.sha256(tag.encode()).hexdigest()


def table(rva, members, index=0, base=0x120000, size=8, complete=True):
    slot=base+index*size
    return {'status':'OK','address_kind':'FUNCTION_START','scan_complete':True,
        'pointer_size':size,'table_slots_total':1,'table_slots':[{'slot_rva':hex(slot).upper().replace('X','x'),
        'run_start_rva':hex(base).upper().replace('X','x'),
        'run_end_rva':hex(base+(len(members)-1)*size).upper().replace('X','x'),
        'run_complete':complete,'run_slots':len(members),
        'kind':'POINTER_ARRAY_CANDIDATE',
        'neighbors':[{'offset':i-index,'rva':v} for i,v in enumerate(members)]}]}


def use(rva,refs=(),slots=1):
    return {'status':'OK','address_kind':'FUNCTION_START','requested_slots':slots,
            'slot_users':list(refs),'rva':rva}


def ref(slot,off,owner='0x1000',site='0x1020'):
    return {'slot_rva':slot,'slot_offset':off,'caller_rva':owner,'site_rva':site}


def inv(rva,tag):
    return {'rva':rva,'byte_sha256':h(tag),'semantic_sha256':h(tag),
            'semantic_status':'OK'}


class RunChecks(unittest.TestCase):
    def test_reconstruct_complete_run_and_center(self):
        runs,errors=reconstruct_runs(table('0x1000',['0x1000','0x2000','0x2000']), '0x1000')
        self.assertEqual(errors,[])
        self.assertEqual(runs[0]['members'],['0x1000','0x2000','0x2000'])
        self.assertEqual(runs[0]['length'],3)

    def test_reconstruction_rejects_partial(self):
        runs,errors=reconstruct_runs(table('0x1000',['0x1000','0x2000'],complete=False),'0x1000')
        self.assertFalse(runs);self.assertIn('PARTIAL_RUN',errors)

    def test_reconstruction_rejects_missing_center(self):
        runs,errors=reconstruct_runs(table('0x1000',['0x2000','0x2000']), '0x1000')
        self.assertFalse(runs);self.assertIn('INCOMPLETE_NEIGHBOR_SEQUENCE',errors)

    def test_reconstruction_rejects_missing_neighbor(self):
        row=table('0x1000',['0x1000','0x2000'])
        row['table_slots'][0]['neighbors'].pop()
        runs,errors=reconstruct_runs(row,'0x1000')
        self.assertFalse(runs);self.assertIn('INCOMPLETE_NEIGHBOR_SEQUENCE',errors)

    def test_rejects_incomplete_export(self):
        data=table('0x1000',['0x1000','0x2000']);data['status']='TRUNCATED'
        self.assertFalse(reconstruct_runs(data,'0x1000')[0])

    def test_reference_coverage_buckets(self):
        t=table('0x1000',['0x1000','0x2000'],index=0)
        slot=t['table_slots'][0]['slot_rva']
        # slot - 0 = first inside; slot - 8 = before; slot -(-16)=two slots after end
        u=use('0x1000',[ref(slot,0),ref(slot,8),ref(slot,-24)])
        c=outside_run_diagnostics(u,t)
        self.assertEqual((c['accepted_inside_run'],c['outside_run']), (1,2))
        self.assertEqual(c['outside_before'],1)
        self.assertEqual(c['outside_after'],1)
        self.assertEqual(c['outside_1_to_4'],2)
        self.assertEqual(c['outside_unique_owners'],1)

    def test_counts_unique_neighbor_functions_not_positions(self):
        s=reconstruct_runs(table('0x1000',['0x1000','0x2000','0x2000','0x2000']),'0x1000')[0][0]
        t=reconstruct_runs(table('0x3000',['0x3000','0x4000','0x4000','0x4000']),'0x3000')[0][0]
        a={'0x2000':{'target':'0x4000'}}
        report=compare_run_sequences(s,t,a,(dict(),{}),(dict(),{}),'0x1000')
        self.assertEqual(report['vt_matched_functions'],1)
        self.assertEqual(report['independent_neighbor_sources'],1)

    def test_exclude_manual_or_selected_neighbors(self):
        s=reconstruct_runs(table('0x1000',['0x1000','0x2000']),'0x1000')[0][0]
        t=reconstruct_runs(table('0x3000',['0x3000','0x4000']),'0x3000')[0][0]
        a={'0x2000':{'target':'0x4000'}}
        rpt=compare_run_sequences(s,t,a,(dict(),{}),(dict(),{}),'0x1000',{'0x2000'})
        self.assertEqual(rpt['independent_neighbor_sources'],0)

    def test_repeated_code_hash_not_unique(self):
        known=[inv('0x1000','center'),inv('0x2000','same')]
        target=[inv('0x3000','target'),inv('0x4000','same'),inv('0x5000','same')]
        s=reconstruct_runs(table('0x1000',['0x1000','0x2000']),'0x1000')[0][0]
        t=reconstruct_runs(table('0x3000',['0x3000','0x4000']),'0x3000')[0][0]
        report=compare_run_sequences(s,t,{},fingerprint_index(known),fingerprint_index(target),'0x1000')
        self.assertEqual(report['independent_neighbor_sources'],0)

    def test_unique_code_hash_is_distinct_source(self):
        known=[inv('0x1000','center'),inv('0x2000','rare')]
        target=[inv('0x3000','target'),inv('0x4000','rare')]
        s=reconstruct_runs(table('0x1000',['0x1000','0x2000','0x2000']),'0x1000')[0][0]
        t=reconstruct_runs(table('0x3000',['0x3000','0x4000','0x4000']),'0x3000')[0][0]
        report=compare_run_sequences(s,t,{},fingerprint_index(known),fingerprint_index(target),'0x1000')
        self.assertEqual(report['independent_neighbor_sources'],1)
        self.assertEqual(report['byte_unique_matches'],1)
        self.assertEqual(report['semantic_unique_matches'],1)

    def test_conflicting_vt_and_unique_code_not_positive(self):
        known=[inv('0x1000','center'),inv('0x2000','rare')]
        target=[inv('0x3000','target'),inv('0x4000','rare'),inv('0x5000','different')]
        s=reconstruct_runs(table('0x1000',['0x1000','0x2000']),'0x1000')[0][0]
        t=reconstruct_runs(table('0x3000',['0x3000','0x4000','0x5000']),'0x3000')[0][0]
        report=compare_run_sequences(s,t,{'0x2000':{'target':'0x5000'}},
                            fingerprint_index(known),fingerprint_index(target),'0x1000')
        self.assertEqual(report['conflicting_neighbor_sources'],1)
        self.assertEqual(report['independent_neighbor_sources'],0)

    def test_simple_group_reports_not_confirmed(self):
        group={'source_rva':'0x1000','names':['Test'],'sections':['0xABC'],
               'target_rvas':['0x3000']}
        ident={'items':[{'source_rva':'0x1000','candidates':[{'target_rva':'0x3000',
                    'exact_slot_owners':1,'status':'EXACT_SLOT_CONTEXT_REVIEW'}]}]}
        report=evaluate_family([group],{'0x1000':table('0x1000',['0x1000','0x2000'])},
               {'0x3000':table('0x3000',['0x3000','0x4000'])},
               {'0x1000':use('0x1000')},{'0x3000':use('0x3000')},ident,
               {'0x2000':{'target':'0x4000'}},[],[], 'src','dst')
        self.assertEqual(report['summary']['groups'],1)
        self.assertEqual(report['items'][0]['decision'],'NO_UNIQUE_FAMILY_CONFIRMATION')
        self.assertIsNone(report['items'][0]['leader_for_review'])
        with tempfile.TemporaryDirectory() as tmp:
            result=write_family_report(tmp,report)
            self.assertEqual(result['status'],'ok')
            self.assertTrue(Path(tmp,'table_family_run_pairs.csv').is_file())
            self.assertEqual(json.loads(Path(tmp,'table_family_review.json').read_text())['pair_identity'],
                             {'known_sha256':'src','target_sha256':'dst'})


    def test_owner_and_two_distinct_neighbors_must_share_physical_run(self):
        # A single owner and two distinct, mapped neighbors of the SAME run
        # are an inspection lead (not independently verified equivalence).
        src=table('0x1000',['0x1000','0x2000','0x2100'],base=0x120000)
        dst=table('0x3000',['0x3000','0x4000','0x4100'],base=0x130000)
        strict={'items':[{'source_rva':'0x1000','candidates':[{'target_rva':'0x3000',
            'exact_slot_owners':1,'run_pairs':[{'source_run_start_rva':'0x120000',
            'target_run_start_rva':'0x130000','exact_slot_owners':1,
            'owner_details':[{'source_owner_rva':'0x6000','target_owner_rva':'0x7000',
            'source_call_site_rva':'0x6020','target_call_site_rva':'0x7020'}]}]}]}]}
        group=[{'source_rva':'0x1000','sections':['0x5'],'names':['A'],
                'target_rvas':['0x3000']}]
        args=(group,{'0x1000':src},{'0x3000':dst},
              {'0x1000':use('0x1000')},{'0x3000':use('0x3000')},strict,
              {'0x2000':{'target':'0x4000'},'0x2100':{'target':'0x4100'}},
              [inv('0x6000','owner'),inv('0x2000','b'),inv('0x2100','c')],
              [inv('0x7000','owner'),inv('0x4000','b'),inv('0x4100','c')])
        report=evaluate_family(*args)
        c=report['items'][0]['candidates'][0]
        self.assertEqual(report['items'][0]['decision'],'FAMILY_CONTEXT_LEAD_REVIEW')
        self.assertEqual(c['best_owner_site_offsets_equal'],1)
        self.assertEqual(c['best_owner_byte_hash_equal'],1)
        self.assertEqual(c['best_independent_neighbor_sources'],2)
        # The same caller observed in a DIFFERENT pointer run is NOT evidence
        # for this table pair. This was a key false-confidence risk.
        strict['items'][0]['candidates'][0]['run_pairs'][0]['target_run_start_rva']='0x13FFF0'
        report=evaluate_family(*args)
        c=report['items'][0]['candidates'][0]
        self.assertEqual(report['items'][0]['decision'],'NO_UNIQUE_FAMILY_CONFIRMATION')
        self.assertTrue(c['strict_owner_run_pair_missing'])

    def test_ambiguous_same_code_run_is_not_a_selection(self):
        # A run of 46 repeated pointers must not produce 46 independent votes.
        s=table('0x1000',['0x1000']+['0x2000']*46)
        t=table('0x3000',['0x3000']+['0x4000']*50)
        group=[{'source_rva':'0x1000','names':['FileExists'],
                'sections':['0xAB'],'target_rvas':['0x3000']}]
        report=evaluate_family(group,{'0x1000':s},{'0x3000':t},
                 {'0x1000':use('0x1000')},{'0x3000':use('0x3000')},
                 {'items':[]},{'0x2000':{'target':'0x4000'}},[],[],excluded_sources={'0x2000'})
        best=report['items'][0]['candidates'][0]['best_run']
        self.assertEqual(best['source_slots'],47)
        self.assertEqual(best['target_slots'],51)
        self.assertEqual(best['source_unique_methods'],2)
        self.assertEqual(best['independent_neighbor_sources'],0)
        self.assertIsNone(report['items'][0]['leader_for_review'])


if __name__=='__main__': unittest.main()
