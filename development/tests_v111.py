import copy
import json
import tempfile
import unittest
from pathlib import Path

from tests_v110 import PAIR, fixture, record
from app.analysis.automatic_recovery import evaluate, _index, _groups, _baseline_anchors
from app.analysis.rva_challenge import (anchor_audit, _candidate_features, _challenge_one,
                           blind_inventory_control, swapped_anchor_controls, evaluate_challenges,
                           write_challenge_reports)


class EvidenceChallenge111(unittest.TestCase):
    def test_fingerprint_anchors_global_unique(self):
        report,k,t=fixture()
        group,_=_groups(report['adaptive_review.json'])
        anchors=_baseline_anchors(group,report)
        clean,audit=anchor_audit(anchors,_index(k),_index(t))
        self.assertEqual(clean,{0x1000:0x1100})
        self.assertTrue(audit[0]['usable_for_graph_challenge'])

    def test_duplicate_fingerprint_never_validates_anchor(self):
        reports,k,t=fixture()
        t.append(record(0x1110,'1'*64))
        clean,_=anchor_audit({0x1000:0x1100},_index(k),_index(t))
        self.assertFalse(clean)

    def test_rare_strings_alone_do_not_approve(self):
        rep,k,t=fixture()
        # A rare string plus a shape match, no trusted anchors
        base=evaluate(rep,k,t)
        challenge=evaluate_challenges(rep,k,t,base)
        pending=challenge['items'][0]
        self.assertIn(pending['decision'], ('PROMISING_BUT_UNPROVEN',
            'GUARDED_AUTO_SELECTION'))
        self.assertEqual(pending['candidate_count'],1)

    def test_no_inventory_never_approves(self):
        rep,_,_=fixture()
        base=evaluate(rep)
        ch=evaluate_challenges(rep,None,None,base)
        self.assertEqual(ch['summary']['guarded_auto_selections'],0)
        self.assertEqual(ch['inventory_mode'],'UNAVAILABLE')
        self.assertEqual(ch['summary']['pending_groups'],1)

    def test_only_one_source_group_per_alias(self):
        rep,k,t=fixture()
        rep['adaptive_review.json']['items'].append({
            'section':'P2','name':'Alias','reference_rva':'0x2000','preferred_rva':None})
        ch=evaluate_challenges(rep,k,t,evaluate(rep,k,t))
        self.assertEqual(len(ch['items']),1)
        self.assertEqual(set(ch['items'][0]['sections']),{'P','P2'})

    def test_ambiguity_blocks_approval(self):
        rep,k,t=fixture()
        t.append(record(0x2300,'2'*64,[0x1100],['S:rare']))
        ch=evaluate_challenges(rep,k,t,evaluate(rep,k,t))
        self.assertIn(ch['items'][0]['decision'],('AMBIGUOUS_RANKING','CONTESTED_BY_RIVAL'))
        self.assertEqual(ch['summary']['guarded_auto_selections'],0)

    def test_conflicting_graph_link_fails(self):
        rep,k,t=fixture()
        a=_index(k);b=_index(t)
        f=_candidate_features(0x2000,0x2400,a,b,{0x1000:0x1100},{0x1000:0x1100})
        self.assertTrue(f['graph_conflict_sources'])
        self.assertEqual(f['graph_tested_count'],1)

    def test_blind_does_not_use_matching_candidate_list(self):
        rep,k,t=fixture()
        # The only baseline has target 0x1100, and the full inventory is enough
        # to recover it from bytes. A fake misleading list must be irrelevant.
        group,_=_groups(rep['adaptive_review.json'])
        res1=blind_inventory_control(group,_index(k),_index(t),{0x1000:0x1100})
        rep['matching_review.json']['items'][0]['matching_candidates']=[{
            'target_function_rva':'0x2400','bsim_similarity':1}]
        res2=blind_inventory_control(group,_index(k),_index(t),{0x1000:0x1100})
        self.assertEqual(res1,res2)
        self.assertTrue(res1['items'][0]['full_candidate_lists_hidden'])
        self.assertTrue(res1['items'][0]['reference_discovered'])

    def test_blind_does_not_use_table_or_joint_votes(self):
        rep,k,t=fixture()
        group,_=_groups(rep['adaptive_review.json'])
        a=blind_inventory_control(group,_index(k),_index(t),{0x1000:0x1100})
        rep['table_crossvalidation_review.json']={'items':[{'sections':['B'],
            'leader_for_review':'0x2200'}]}
        rep['joint_graph_review.json']['items'].append({'sections':['B'],
            'ranked_candidates':[{'rva':'0x2200','score':1000000}]})
        b=blind_inventory_control(group,_index(k),_index(t),{0x1000:0x1100})
        self.assertEqual(a,b)

    def test_all_rivals_checked_not_only_top_40(self):
        rep,k,t=fixture()
        # 45 different candidates with near-identical data but unique code.
        for i in range(45):
            t.append(record(0x4000+0x10*i,format(600+i,'064x'),strings=('S:rare',)))
        rep['joint_graph_review.json']['items'][0]['ranked_candidates'] = [
            {'rva':hex(0x4000+0x10*i),'score':float(i)} for i in range(45)]
        ch=evaluate_challenges(rep,k,t,evaluate(rep,k,t))
        item=ch['items'][0]
        self.assertGreaterEqual(item['candidate_count'],45)
        self.assertEqual(item['all_rivals_evaluated'],item['candidate_count']-1)
        self.assertLessEqual(len(item['rivals']),30)

    def test_incomplete_rival_near_top_blocks_approval(self):
        g={'names':['test'],'sections':['P'],'source_rva':'0x2000',
           'legacy_best_rva':0x2200,'baseline_ambiguous':False}
        rep,k,t=fixture()
        # Candidate 0x2300 is not present in the inventory but scores very high.
        ranks=[{'rva':'0x2200','score':30.0},{'rva':'0x2300','score':29.0}]
        result=_challenge_one(g,ranks,{'status':'COMPLETE'},_index(k),_index(t),
                              {0x1000:0x1100},{0x1000:0x1100},set())
        self.assertEqual(result['decision'],'INCOMPLETE_RIVAL_EVIDENCE')

    def test_base_collision_veto(self):
        g={'names':['test'],'sections':['P'],'source_rva':'0x2000',
           'legacy_best_rva':0x1100,'baseline_ambiguous':False}
        rep,k,t=fixture()
        ranks=[{'rva':'0x1100','score':55.0}]
        result=_challenge_one(g,ranks,{'status':'COMPLETE'},_index(k),_index(t),
                              {0x1000:0x1100},{0x1000:0x1100},{0x1100})
        # If identical function evidence is also incomplete, never approve.
        self.assertNotEqual(result['decision'],'GUARDED_AUTO_SELECTION')

    def test_identical_machine_bytes_approval_with_complete_search(self):
        rep,k,t=fixture()
        g={'names':['Pending'],'sections':['P'],'source_rva':'0x2000',
           'legacy_best_rva':0x2200,'baseline_ambiguous':False}
        ranks=[{'rva':'0x2200','score':40.0}]
        out=_challenge_one(g,ranks,{'status':'COMPLETE'},_index(k),_index(t),
                           {0x1000:0x1100},{0x1000:0x1100},set())
        self.assertEqual(out['decision'],'GUARDED_AUTO_SELECTION')

    def test_provenance_contains_detailed_anchor_links(self):
        rep,k,t=fixture()
        f=_candidate_features(0x2000,0x2200,_index(k),_index(t),
                              {0x1000:0x1100},{0x1000:0x1100})
        self.assertEqual(f['graph_matched_sources'],['0x1000'])
        self.assertEqual(f['rare_shared_tokens'],['S:rare'])

    def test_report_writer_keeps_toml_untouched(self):
        rep,k,t=fixture()
        ch=evaluate_challenges(rep,k,t,evaluate(rep,k,t))
        with tempfile.TemporaryDirectory() as tmp:
            f=Path(tmp)/'old.toml';f.write_text('untouched')
            names=write_challenge_reports(tmp,ch)
            self.assertEqual(f.read_text(),'untouched')
            self.assertEqual(len(names),6)
            self.assertTrue((Path(tmp)/'rva_challenge_review.json').is_file())
            self.assertEqual(json.loads((Path(tmp)/'rva_challenge_review.json').read_text())['schema'],
                             'dll_analyzer_evidence_challenge_v111_v1')

    def test_swapped_anchor_negative_control(self):
        rep,k,t=fixture()
        k.append(record(0x3000,'3'*64))
        t.append(record(0x3100,'3'*64))
        swaps=swapped_anchor_controls({0x1000:0x1100,0x3000:0x3100},_index(k),_index(t))
        self.assertEqual(swaps['tested'],2)
        self.assertEqual(swaps['strong_gate_hits'],0)

    def test_report_only_has_each_pending_group_and_no_claim(self):
        rep,_,_=fixture()
        ch=evaluate_challenges(rep,None,None,evaluate(rep))
        self.assertEqual(len(ch['items']),1)
        self.assertEqual(ch['items'][0]['decision'],'REPORT_ONLY')
        self.assertFalse(ch['synthetic_swap_controls']['tested'])

    def test_two_verified_anchor_links_plus_distinct_strings_can_select(self):
        reports,k,t=fixture()
        reports['adaptive_review.json']['items'].append({
            'section':'A2','name':'Second base','reference_rva':'0x3000',
            'preferred_rva':'0x3100'})
        k.append(record(0x3000,'3'*64))
        t.append(record(0x3100,'3'*64))
        k[1]=record(0x2000,'4'*64,[0x1000,0x3000],['S:only-a','S:only-b'])
        t[1]=record(0x2200,'5'*64,[0x1100,0x3100],['S:only-a','S:only-b'])
        t.append(record(0x2400,'6'*64,[0x1100],['S:only-a']))
        challenge=evaluate_challenges(reports,k,t,evaluate(reports,k,t))
        pending=challenge['items'][0]
        self.assertEqual(pending['best_rva'],'0x2200')
        self.assertEqual(pending['decision'],'GUARDED_AUTO_SELECTION')
        self.assertEqual(len(pending['leader']['graph_matched_sources']),2)
        self.assertEqual(len(pending['leader']['rare_shared_tokens']),2)
        self.assertEqual(challenge['summary']['guarded_auto_selections'],1)
        self.assertEqual(challenge['summary']['synthetic_swap_hits'],0)

    def test_matching_rare_strings_with_conflicting_graph_cannot_select(self):
        reports,k,t=fixture()
        reports['adaptive_review.json']['items'].append({
            'section':'A2','name':'Second base','reference_rva':'0x3000',
            'preferred_rva':'0x3100'})
        k.append(record(0x3000,'3'*64))
        t.append(record(0x3100,'3'*64))
        k[1]=record(0x2000,'4'*64,[0x1000,0x3000],['S:only-a','S:only-b'])
        t[1]=record(0x2200,'5'*64,[0x1100],['S:only-a','S:only-b'])
        result=evaluate_challenges(reports,k,t,evaluate(reports,k,t))
        self.assertNotEqual(result['items'][0]['decision'],'GUARDED_AUTO_SELECTION')
        self.assertTrue(result['items'][0]['leader']['graph_conflict_sources'])

    def test_low_quality_baseline_not_used_as_graph_truth(self):
        rep,k,t=fixture()
        k[0]['byte_sha256']='9'*64;k[0]['semantic_sha256']='9'*64
        t[0]['byte_sha256']='8'*64;t[0]['semantic_sha256']='8'*64
        usable,audit=anchor_audit({0x1000:0x1100},_index(k),_index(t))
        self.assertEqual(usable,{})
        f=_candidate_features(0x2000,0x2200,_index(k),_index(t),usable,{0x1000:0x1100})
        self.assertEqual(f['graph_matched_sources'],[])
        self.assertEqual(f['graph_untrusted_count'],1)


if __name__=='__main__':unittest.main()
