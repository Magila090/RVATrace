import json
import tempfile
import unittest
from pathlib import Path
from app.analysis.table_identity import (compare_candidate, build_table_identity_review, grouped_references,
                            neighbor_alignment,write_table_identity_review)


def make_table(rva, slot='0xA018', start='0xA000',end='0xA040', ptr=8, complete=True):
    center=(int(slot,16)-int(start,16))//ptr
    ns=[{'offset':i-center,'rva':('0x1234' if i==center else '0x'+format(0xD000+i*0x20,'X'))}
        for i in range((int(end,16)-int(start,16))//ptr+1)]
    s={'slot_rva':slot,'run_start_rva':start,'run_end_rva':end,
       'kind':'POINTER_ARRAY_CANDIDATE','run_complete':complete,
       'run_slots':len(ns),'neighbors':ns}
    return {'status':'OK','address_kind':'FUNCTION_START','scan_complete':True,
            'pointer_size':ptr,'table_slots_total':1,'table_slots':[s]}


def make_use(refs):
    return {'status':'OK','address_kind':'FUNCTION_START','slot_users':refs}


def ref(owner,slot,off=0,site='0xC000'):
    return {'caller_rva':owner,'site_rva':site,'slot_rva':slot,'slot_offset':off,'kind':'CODE_REF'}


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.src_tab=make_table('0x1234')
        self.dst_tab=make_table('0x4321',slot='0xB018',start='0xB000',end='0xB040')
        self.anchors={'0xAABB':{'target':'0xCCDD'},'0xACAC':{'target':'0xCDCD'}}

    def run_compare(self,source_refs,target_refs,source_table=None,target_table=None):
        return compare_candidate('0x1234','0x4321',make_use(source_refs),make_use(target_refs),
                  source_table or self.src_tab,target_table or self.dst_tab,self.anchors)

    def test_exact_slot_v_nearby_not_equivalent(self):
        x=self.run_compare([ref('0xAABB','0xA018',0)], [ref('0xCCDD','0xB018',0)])
        self.assertEqual(x['exact_slot_owners'],1)
        self.assertEqual(x['nearby_only_owners'],0)
        self.assertEqual(x['owner_details'][0]['source_referenced_rva'],'0xA018')
        self.assertEqual(x['owner_details'][0]['target_referenced_rva'],'0xB018')
        x=self.run_compare([ref('0xAABB','0xA018',8)], [ref('0xCCDD','0xB018',8)])
        self.assertEqual(x['exact_slot_owners'],0)
        self.assertEqual(x['status'],'NEIGHBOR_ONLY_NOT_VERIFIED')
        self.assertEqual(x['nearby_only_owners'],1)

    def test_repeated_sites_same_owner_once(self):
        src=[ref('0xAABB','0xA018',0,hex(0xC000+i)) for i in range(30)]
        dst=[ref('0xCCDD','0xB018',0,hex(0xD000+i)) for i in range(30)]
        x=self.run_compare(src,dst)
        self.assertEqual(x['matched_owner_count'],1)
        self.assertEqual(x['observed_run_pairs'],1)
        self.assertEqual(x['exact_run_pairs'],1)
        self.assertEqual(len(x['owner_details']),1)

    def test_many_owners_one_array_not_many_tables(self):
        a={**self.anchors}
        for i in range(38): a['0x'+format(0x5000+i,'X')]={'target':'0x'+format(0x8000+i,'X')}
        src=[ref(hex(0x5000+i),'0xA018',0,hex(0x9000+i)) for i in range(38)]
        dst=[ref(hex(0x8000+i),'0xB018',0,hex(0xB000+i)) for i in range(38)]
        x=compare_candidate('0x1234','0x4321',make_use(src),make_use(dst),self.src_tab,self.dst_tab,a)
        self.assertEqual(x['matched_owner_count'],38)
        self.assertEqual(x['exact_slot_owners'],38)
        self.assertEqual(x['observed_run_pairs'],1)
        self.assertEqual(x['root_complete_pairs'],1)

    def test_no_neighbor_inflation_and_self_anchor_excluded(self):
        s={'slot':self.src_tab['table_slots'][0]}
        t={'slot':self.dst_tab['table_slots'][0]}
        a={'0xD000':{'target':'0xD000'},'0x1234':{'target':'0x4321'}}
        result=neighbor_alignment(s,t,a,excluded_source='0x1234')
        self.assertEqual(result['unique_neighbor_anchors'],1)
        self.assertEqual(result['same_relative_position'],1)

    def test_partial_table_status_not_used(self):
        table=dict(self.src_tab,status='TRUNCATED')
        x=self.run_compare([ref('0xAABB','0xA018')],[ref('0xCCDD','0xB018')],source_table=table)
        self.assertEqual(x['status'],'INSUFFICIENT_EXPORT')
        table=dict(self.src_tab, scan_complete=False)
        x=self.run_compare([ref('0xAABB','0xA018')],[ref('0xCCDD','0xB018')],source_table=table)
        self.assertEqual(x['status'],'INSUFFICIENT_EXPORT')

    def test_off_run_neighbors_never_counted(self):
        x=self.run_compare([ref('0xAABB','0xA018',256)], [ref('0xCCDD','0xB018',256)])
        self.assertEqual(x['status'],'NO_TABLE_USE_MATCH')

    def test_nonexact_cannot_elect_candidate(self):
        groups=[{'source_rva':'0x1234','names':['Test'],'sections':['0x55'],
                'target_rvas':['0x4321'],'upstream_incomplete':False}]
        report=build_table_identity_review(groups,{'0x1234':make_use([ref('0xAABB','0xA018',8)])},
             {'0x4321':make_use([ref('0xCCDD','0xB018',8)])},
             {'0x1234':self.src_tab},{'0x4321':self.dst_tab},self.anchors)
        self.assertEqual(report['items'][0]['decision'],'NO_EXACT_SLOT_CORROBORATION')
        self.assertIsNone(report['items'][0]['leader_for_review'])

    def test_detailed_owner_csv(self):
        group=[{'source_rva':'0x1234','names':['Test'],'sections':['0x55'],
                'target_rvas':['0x4321'],'upstream_incomplete':False}]
        report=build_table_identity_review(group,{'0x1234':make_use([ref('0xAABB','0xA018')])},
             {'0x4321':make_use([ref('0xCCDD','0xB018')])},
             {'0x1234':self.src_tab},{'0x4321':self.dst_tab},self.anchors)
        with tempfile.TemporaryDirectory() as tmp:
            result=write_table_identity_review(tmp,report)
            self.assertEqual(len(result['files']),5)
            csv=(Path(tmp)/'table_identity_owner_sites.csv').read_text(encoding='utf-8-sig')
            self.assertIn('0xAABB',csv)
            self.assertIn('0xCCDD',csv)
            self.assertIn('0xA018',csv)
            self.assertEqual(json.loads((Path(tmp)/'table_identity_review.json').read_text())['summary']['groups'],1)


if __name__=='__main__':
    unittest.main()
