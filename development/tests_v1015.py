"""v0.10.15 regression: no table-site feedback into owner selection."""
import json
import tempfile
import unittest
from pathlib import Path
from tests_v1013 import selection,reference,table
from app.analysis.owner_flow_verify import (owner_requests,request_text,validate_owner_flow_export,
    evidence_score,compare_site_context,evaluate_flows,write_owner_flow_report,
    _ngrams,overlap)


def flow(owner,tag,site,number=80,status='OK'):
    # The masked site cannot be counted as a global independent shingle.
    ins=['I'+tag+str(n%15) for n in range(number)]
    index=min(7,number-1)
    ins[index]='TABLE_SITE_MASKED'
    pcode=['P'+tag+str(n%17) for n in range(number*2)]
    return {'schema':1,'owner_rva':owner,'status':status,
        'instruction_tokens':ins,'pcode_tokens':pcode,
        'instruction_count_exported':len(ins),'pcode_count_exported':len(pcode),
        'decompiled':status=='OK',
        'sites':[{'site_rva':site,'found':True,'instruction_index':index,
                  'before':ins[:index], 'after':ins[index+1:index+14],
                  'pcode_slice':['INT_ADD:2:REG:CONST:OUT8','STORE:3:REG:TMP:CONST:OUT0']}]}


class OwnerFlowTests(unittest.TestCase):
    def test_collect_owners_from_all_tables(self):
        ex={'0x1000':table('0x1000',[reference(0,'0x8000'),reference(1,'0x8000',offset=40)]),
            '0x2000':table('0x2000',[reference(0,'0x9000')])}
        self.assertEqual(owner_requests(ex),{'0x8000':['0x8020','0x8028'],'0x9000':['0x9020']})
        self.assertEqual(request_text(owner_requests(ex)),
                         '0x8000|0x8020,0x8028\n0x9000|0x9020\n')

    def test_table_site_is_masked_from_independent_features(self):
        x=flow('0x8000','A','0x8020')
        y=flow('0xA000','A','0xA020')
        x['instruction_tokens'][7]='TABLE_SITE_MASKED'
        y['instruction_tokens'][7]='TABLE_SITE_MASKED'
        self.assertFalse(any('TABLE_SITE_MASKED' in seq for seq in _ngrams(x['instruction_tokens'],5)))
        self.assertEqual(evidence_score(x,y)['independent_score'],1)
        # Alter only site-local flow: global match must not change.
        y['sites'][0]['pcode_slice']=['SOME_OTHER_OPERATION']
        self.assertEqual(evidence_score(x,y)['independent_score'],1)
        self.assertLess(compare_site_context(x,y)['best_slice_score'],1)

    def test_missing_or_truncated_decomp_never_positive(self):
        s=flow('0x8000','A','0x8020')
        t=flow('0xA000','A','0xA020',status='TRUNCATED')
        self.assertFalse(evidence_score(s,t)['comparable'])
        self.assertIsNone(evidence_score(s,t)['independent_score'])

    def test_unmasked_requested_site_cannot_create_code_lead(self):
        source=flow('0x8000','A','0x8020')
        target=flow('0xA000','A','0xA020')
        target['sites'][0]['found']=False
        target['sites'][0]['instruction_index']=None
        self.assertFalse(evidence_score(source,target)['comparable'])
        self.assertEqual(evidence_score(source,target)['reason'],'TABLE_SITE_NOT_MASKED')

    def test_short_context_cannot_pass(self):
        s=flow('0x8000','A','0x8020',number=5)
        t=flow('0xA000','A','0xA020',number=5)
        self.assertFalse(evidence_score(s,t)['comparable'])

    def test_zero_denominator_is_missing_not_similarity(self):
        self.assertIsNone(overlap([],[]))
        self.assertIsNone(overlap(['A'],[]))

    def test_candidate_cannot_self_confirm_from_same_site(self):
        s=selection()
        known={'0x1000':table('0x1000',[reference(0,'0x8000')])}
        target={'0x2000':table('0x2000',[reference(0,'0xA000')]),
                '0x3000':table('0x3000',[reference(0,'0xB000')])}
        src={'0x8000':flow('0x8000','A','0x8020')}
        # Both candidates have the same site-local slice. Only independent
        # non-site feature may distinguish their owners.
        dst={'0xA000':flow('0xA000','A','0xA020'),
             '0xB000':flow('0xB000','B','0xB020')}
        report=evaluate_flows(s,known,target,src,dst)
        self.assertEqual(report['summary']['owner_leads'],1)
        self.assertEqual(report['owner_comparisons'][0]['target_owner_leader'],'0xA000')
        self.assertEqual(report['items'][0]['status'],'PROVISIONAL_OWNER_TABLE_AGREEMENT')
        self.assertEqual(report['summary']['automatic_approvals'],0)
        with tempfile.TemporaryDirectory() as folder:
            out=write_owner_flow_report(folder,report)
            self.assertEqual(len(out['files']),4)
            self.assertEqual(json.loads(Path(folder,'owner_flow_review.json').read_text())['summary']['groups'],1)

    def test_same_site_flow_does_not_resolve_owner_tie(self):
        s=selection();k={'0x1000':table('0x1000',[reference(0,'0x8000')])}
        t={'0x2000':table('0x2000',[reference(0,'0xA000')]),
           '0x3000':table('0x3000',[reference(0,'0xB000')])}
        a=flow('0x8000','A','0x8020')
        b=flow('0xA000','A','0xA020')
        c=flow('0xB000','A','0xB020')
        c['sites'][0]['pcode_slice']=['OTHER']
        result=evaluate_flows(s,k,t,{'0x8000':a},{'0xA000':b,'0xB000':c})
        self.assertEqual(result['summary']['owner_leads'],0)
        self.assertEqual(result['owner_comparisons'][0]['decision'],'INDISTINGUISHABLE_OWNER_CONTEXT')
        self.assertEqual(result['items'][0]['status'],'NO_NEW_DISTINGUISHING_OWNER_FLOW')

    def test_missing_target_decomp_does_not_count_as_disproved_competitor(self):
        s=selection();k={'0x1000':table('0x1000',[reference(0,'0x8000')])}
        t={'0x2000':table('0x2000',[reference(0,'0xA000')]),
           '0x3000':table('0x3000',[reference(0,'0xB000')])}
        out=evaluate_flows(s,k,t,{'0x8000':flow('0x8000','A','0x8020')},
            {'0xA000':flow('0xA000','A','0xA020'),
             '0xB000':flow('0xB000','B','0xB020',status='TRUNCATED')})
        self.assertEqual(out['summary']['owner_leads'],0)
        self.assertEqual(out['owner_comparisons'][0]['decision'],'INCOMPLETE_TARGET_OWNER_COVERAGE')

    def test_untested_third_owner_blocks_false_lead(self):
        s=selection();k={'0x1000':table('0x1000',[reference(0,'0x8000')])}
        t={'0x2000':table('0x2000',[reference(0,'0xA000')]),
           '0x3000':table('0x3000',[reference(0,'0xB000'),reference(1,'0xC000')])}
        out=evaluate_flows(s,k,t,{'0x8000':flow('0x8000','A','0x8020')},
            {'0xA000':flow('0xA000','A','0xA020'),
             '0xB000':flow('0xB000','B','0xB020'),
             '0xC000':flow('0xC000','C','0xC020',status='DECOMPILATION_FAILED')})
        self.assertEqual(out['summary']['owner_leads'],0)
        self.assertEqual(out['owner_comparisons'][0]['untested_candidates'],1)
        self.assertEqual(out['owner_comparisons'][0]['decision'],'INCOMPLETE_TARGET_OWNER_COVERAGE')

    def test_different_owner_groups_can_not_claim_same_target(self):
        s=selection()
        k={'0x1000':table('0x1000',[reference(0,'0x8000'),reference(1,'0x9000')])}
        t={'0x2000':table('0x2000',[reference(0,'0xA000')]),
           '0x3000':table('0x3000',[reference(0,'0xB000')])}
        src={'0x8000':flow('0x8000','A','0x8020'),
             '0x9000':flow('0x9000','A','0x9020')}
        dst={'0xA000':flow('0xA000','A','0xA020'),
             '0xB000':flow('0xB000','B','0xB020')}
        out=evaluate_flows(s,k,t,src,dst)
        self.assertEqual(out['summary']['owner_leads'],0)
        self.assertEqual([x['decision'] for x in out['owner_comparisons']],
                         ['MANY_TO_ONE_OWNER_CONTEXT_CONFLICT']*2)

    def test_competing_table_can_block_uniqueness(self):
        s=selection();k={'0x1000':table('0x1000',[reference(0,'0x8000')])}
        t={'0x2000':table('0x2000',[reference(0,'0xA000')]),
           '0x3000':table('0x3000',[reference(0,'0xA000')])}
        # same target owner uses BOTH tables
        # Real export includes only target owner A: single comparable candidate,
        # so a unique match must NOT be inferred.
        out=evaluate_flows(s,k,t,{'0x8000':flow('0x8000','A','0x8020')},
                           {'0xA000':flow('0xA000','A','0xA020')})
        self.assertEqual(out['summary']['owner_leads'],0)

    def test_missing_owner_flow_rows_are_not_silently_ignored(self):
        s=selection();k={'0x1000':table('0x1000',[reference(0,'0x8000')])}
        t={'0x2000':table('0x2000',[reference(0,'0xA000')]),
           '0x3000':table('0x3000',[reference(0,'0xB000')])}
        with self.assertRaises(ValueError):
            evaluate_flows(s,k,t,{}, {'0xA000':flow('0xA000','A','0xA020')})

    def test_validate_requested_sites_and_completed_schema(self):
        s=flow('0x8000','A','0x8020')
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder,'owner.jsonl');p.write_text(json.dumps(s)+'\n')
            got=validate_owner_flow_export(p,{'0x8000':['0x8020']})
            self.assertIn('0x8000',got)
            s['sites'][0]['site_rva']='0xFFFF'
            p.write_text(json.dumps(s)+'\n')
            with self.assertRaises(ValueError):validate_owner_flow_export(p,{'0x8000':['0x8020']})

    def test_marked_site_is_required_in_instruction_list(self):
        s=flow('0x8000','A','0x8020');s['instruction_tokens'][7]='LEA'
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder,'data.jsonl');p.write_text(json.dumps(s)+'\n')
            with self.assertRaises(ValueError):validate_owner_flow_export(p,{'0x8000':['0x8020']})

    def test_progress_on_actual_saved_selection_schema(self):
        fixture=Path('/mnt/data/v1014_results_inspected/table_usage_requests.json')
        if not fixture.is_file():self.skipTest('Production fixture not included in source ZIP')
        data=json.loads(fixture.read_text())
        self.assertEqual(len(data['groups']),5)
        self.assertEqual(len(data['known_requests']),2)
        self.assertEqual(len(data['target_requests']),36)

if __name__=='__main__':unittest.main()
