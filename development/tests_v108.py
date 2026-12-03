import json
import tempfile
import unittest
from pathlib import Path
from app.analysis.usage_context import (select_usage_groups, assess_use_sites, build_usage_review,
                           validate_usage_jsonl, write_usage_review, _request_text)


def site(owner, kind='CALL', offset=None):
    row={'caller_rva': owner,'site_rva':'0xA001','kind':kind}
    if offset is not None:
        row.update(slot_rva='0xA100',slot_offset=offset)
    return row


def export(rva,callers=(),slots=(),status='OK'):
    return {'schema':1,'rva':rva,'status':status,
            'address_kind':'FUNCTION_START','function_entry_rva':rva,
            'requested_slots':0,'callers_total':len(callers),'slot_users_total':len(slots),
            'callers':list(callers),'slot_users':list(slots)}


class UsageTests(unittest.TestCase):
    def setUp(self):
        self.anchors={'0xAA':{'target':'0x11','tier':'BYTES'},
                      '0xBB':{'target':'0x22','tier':'INSTRUCTIONS'}}
        self.source=export('0x1234',[site('0xAA'),site('0xAA'),site('0xBB')],
                             [site('0xAA',offset=0x20)])

    def test_direct_sites_count_unique_owner_not_occurrences(self):
        target=export('0x4321',[site('0x11'),site('0x22')])
        a=assess_use_sites(self.source,target,self.anchors)
        self.assertEqual(a['status'],'COMPARED')
        self.assertEqual(a['unique_owner_matches'],2)
        self.assertEqual(a['direct_owner_matches'],2)

    def test_table_ref_needs_exact_offset(self):
        target=export('0x4321',[],[site('0x11',offset=0x18),site('0x22',offset=0x20)])
        v=assess_use_sites(self.source,target,self.anchors)
        self.assertEqual(v['table_owner_matches'],0)
        target['slot_users'].append(site('0x11',offset=0x20))
        v=assess_use_sites(self.source,target,self.anchors)
        self.assertEqual(v['table_owner_matches'],1)

    def test_table_repeats_one_owner_not_many_votes(self):
        source=export('0x1234',[],[site('0xAA',offset=8) for _ in range(60)])
        target=export('0x4321',[],[site('0x11',offset=8) for _ in range(60)])
        self.assertEqual(assess_use_sites(source,target,self.anchors)['unique_owner_matches'],1)

    def test_incomplete_not_elected(self):
        best=export('0x4321',[site('0x11'),site('0x22')],status='TRUNCATED')
        self.assertEqual(assess_use_sites(self.source,best,self.anchors)['status'],'INCOMPLETE_EXPORT')

    def test_leader_only_when_margin_and_evidence(self):
        group={'source_rva':'0x1234','sections':['0xDEF'], 'names':['f'],
               'target_rvas':['0x4321','0x4322'], 'upstream_candidate_count':2,'upstream_incomplete':False}
        rows={'0x4321':export('0x4321',[site('0x11'),site('0x22')]),
              '0x4322':export('0x4322',[])}
        report=build_usage_review([group],{'0x1234':self.source},rows,self.anchors)
        self.assertEqual(report['items'][0]['decision'],'USE_SITE_LEAD_REVIEW')
        self.assertEqual(report['items'][0]['unique_leader_for_review'],'0x4321')
        rows['0x4322']=export('0x4322',[site('0x11'),site('0x22')])
        report=build_usage_review([group],{'0x1234':self.source},rows,self.anchors)
        self.assertEqual(report['items'][0]['decision'],'TIED_USE_SITE_EVIDENCE')
        self.assertIsNone(report['items'][0]['unique_leader_for_review'])
        with tempfile.TemporaryDirectory() as d:
            stats=write_usage_review(d,report)
            self.assertEqual(stats['candidates'],2)
            self.assertEqual(len(json.loads((Path(d)/'usage_context_review.json').read_text())['items']),1)

    def test_upstream_missing_candidate_rejects_leader(self):
        group={'source_rva':'0x1234','sections':['0xDEF'], 'names':['f'],
               'target_rvas':['0x4321'], 'upstream_candidate_count':104,'upstream_incomplete':True}
        rows={'0x4321':export('0x4321',[site('0x11'),site('0x22')])}
        report=build_usage_review([group],{'0x1234':self.source},rows,self.anchors)
        self.assertEqual(report['items'][0]['decision'],'INCOMPLETE_CANDIDATE_COVERAGE')

    def test_request_unicode_and_schema(self):
        content=_request_text({'0x42':['0x1','0xA'],'0x10':[]})
        self.assertEqual(content,'0x10|\n0x42|0x1,0xA\n')
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'usage.jsonl'
            obj=export('0x1234',[site('0xAA')])
            p.write_text(json.dumps(obj)+'\n',encoding='utf-8')
            verified=validate_usage_jsonl(p,{'0x1234':[]})
            self.assertEqual(len(verified),1)
            with self.assertRaises(ValueError):
                validate_usage_jsonl(p,{'0x1234':[], '0x4321':[]})

    def test_dispatch_skipped_no_top100_clipping(self):
        all_options=[{'rva':hex(i)} for i in range(0x400,0x400+104)]
        joint={'items':[
            {'source_rva':'0x1111','names':['RunAutoCloudOnAppExit'], 'sections':['x'],
             'decision':'AMBIGUOUS_CANDIDATES','ranked_candidates':all_options,'candidate_count':104},
            {'source_rva':'0xF806E4','names':['IClientRemoteStorage::Dispatch'],'sections':['y'],
             'decision':'AMBIGUOUS_CANDIDATES','ranked_candidates':[{'rva':'0xFA'}],'candidate_count':1}]}
        matching={'items':[{'reference_rva':'0x1111','location_status':'FUNCTION_START'},
                           {'reference_rva':'0xF806E4','location_status':'FUNCTION_START'}]}
        result=select_usage_groups(joint,matching)
        self.assertEqual(len(result),1)
        self.assertEqual(len(result[0]['target_rvas']),104)
        self.assertFalse(result[0]['upstream_incomplete'])


if __name__=='__main__':unittest.main()
