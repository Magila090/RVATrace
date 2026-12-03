"""Regression tests: split-before-target, candidate ranking, alternative audit."""
import csv
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from app.analysis.table_crossvalidation import (_partition_run,_alternative_health,
    evaluate_crossvalidation,write_crossvalidation,_prepare_index,_function_map,
    _compare_run_pair)


def sha(text):return hashlib.sha256(text.encode()).hexdigest()


def rva(num):return '0x'+format(num,'X')


def build_export(methods, center, base, pointer_size=8, partial=False):
    return {'schema':2,'rva':methods[center], 'status':'OK','address_kind':'FUNCTION_START',
            'scan_complete':True, 'pointer_size':pointer_size,
            'table_slots_total':1, 'table_slots':[{'slot_rva':rva(base+center*pointer_size),
                'run_start_rva':rva(base),'run_end_rva':rva(base+(len(methods)-1)*pointer_size),
                'run_complete':not partial,'kind':'POINTER_ARRAY_CANDIDATE',
                'run_slots':len(methods),
                'neighbors':[{'offset':i-center,'rva':m} for i,m in enumerate(methods)]}]}


def fixture(n=93):
    source=[rva(0x1000+i*0x20) for i in range(n)]
    target=[rva(0x21000+i*0x20) for i in range(n)]
    rows_source=[{'rva':source[i], 'byte_sha256':sha('code'+str(i)),
                  'semantic_sha256':sha('semantic'+str(i)),'semantic_status':'OK'} for i in range(n)]
    rows_target=[{'rva':target[i], 'byte_sha256':sha('code'+str(i)),
                  'semantic_sha256':sha('semantic'+str(i)),'semantic_status':'OK'} for i in range(n)]
    anchors={source[i]:{'target':target[i]} for i in range(n)}
    center=25
    groups=[{'source_rva':source[center],'names':['RunAutoCloudOnAppExit'],
             'sections':['0x12345'],'target_rvas':[target[center]],
             'upstream_candidate_count':1,'upstream_incomplete':False}]
    known={source[center]:build_export(source,center,0x400000)}
    targets={target[center]:build_export(target,center,0x500000)}
    pair={'known_sha256':'a'*64,'target_sha256':'b'*64}
    return source,target,groups,known,targets,rows_source,rows_target,anchors,pair


class SourceFirstTests(unittest.TestCase):
    def test_split_uses_all_source_run_methods_not_only_matched(self):
        source,target,groups,kt,tt,ki,ti,vt,pair=fixture()
        data=kt[groups[0]['source_rva']]
        run={'start_rva':'0x400000','members':source}
        original=_partition_run(run,{groups[0]['source_rva']})
        # The partition must not depend on which target methods are available.
        self.assertEqual(original,_partition_run(run,{groups[0]['source_rva']}))
        self.assertEqual(len(original),92)
        self.assertNotIn(groups[0]['source_rva'],original)
        self.assertGreaterEqual(list(original.values()).count('holdout'),8)
        self.assertGreaterEqual(list(original.values()).count('train'),40)

    def test_full_run_reports_positive_but_only_review(self):
        src,dst,g,kt,tt,ki,ti,vt,pair=fixture()
        report=evaluate_crossvalidation(g,kt,tt,{'items':[]},vt,ki,ti,pair)
        self.assertEqual(report['summary']['groups'],1)
        item=report['items'][0]
        self.assertEqual(item['leader_for_review'],dst[25])
        self.assertEqual(item['status'],'STRUCTURAL_LEAD_REVIEW')
        self.assertEqual(item['heldout_result']['pool']+item['best_pair']['training']['pool'],92)
        self.assertEqual(item['heldout_result']['match'],item['heldout_result']['pool'])
        self.assertEqual(report['summary']['review_leads'],1)

    def test_heldout_swap_does_not_change_training_winner(self):
        src,dst,g,kt,tt,ki,ti,vt,pair=fixture()
        target_good=dst[25]
        target_bad=rva(0x60000)
        # Second target candidate has the same training data, but heldout
        # entries are different. Sorting MUST never inspect heldout scores.
        g[0]['target_rvas']=[target_good,target_bad]
        holdout=_partition_run({'start_rva':'0x400000','members':src},{src[25]})
        corrupt=list(dst)
        for i,method in enumerate(src):
            if holdout.get(method)=='holdout':corrupt[i]=rva(0x70000+i*0x20)
        corrupt[25]=target_bad
        tt[target_bad]=build_export(corrupt,25,0x600000)
        before=evaluate_crossvalidation(g,kt,tt,{'items':[]},vt,ki,ti,pair)
        self.assertEqual(before['items'][0]['best_observed_candidate'],target_good)
        # Removing heldout equivalence from good target cannot improve/train-rank
        # the wrong table; it can only change validation status.
        broken=list(dst)
        for i,method in enumerate(src):
            if holdout.get(method)=='holdout':broken[i]=rva(0x80000+i*0x20)
        tt[target_good]=build_export(broken,25,0x500000)
        after=evaluate_crossvalidation(g,kt,tt,{'items':[]},vt,ki,ti,pair)
        self.assertEqual(after['items'][0]['best_observed_candidate'],target_good)
        self.assertEqual(after['items'][0]['train_margin_to_next'],before['items'][0]['train_margin_to_next'])
        self.assertEqual(after['items'][0]['status'],'TRAINING_EVIDENCE_WEAK_OR_AMBIGUOUS')

    def test_unavailable_alternative_does_not_raise_certainty(self):
        src,dst,g,kt,tt,ki,ti,vt,pair=fixture()
        extra=rva(0x777000)
        g[0]['target_rvas'].append(extra)
        tt[extra]={'schema':2,'rva':extra,'status':'OK',
                   'address_kind':'FUNCTION_START','scan_complete':True,
                   'pointer_size':8,'table_slots':[],'table_slots_total':0}
        report=evaluate_crossvalidation(g,kt,tt,{'items':[]},vt,ki,ti,pair)
        row=report['items'][0]
        self.assertEqual(row['unresolved_alternative_count'],1)
        self.assertEqual(row['status'],'STRUCTURAL_LEAD_UNCHECKED_ALTERNATIVES')
        self.assertIn('NO_POINTER_SLOTS',report['alternative_audit'][0]['reasons'])
        self.assertEqual(row['leader_for_review'],dst[25])
        self.assertEqual(row['candidate_count_upstream'] if 'candidate_count_upstream' in row else len(row['candidates']),2)

    def test_unknown_holdout_methods_not_counted_as_pass(self):
        src,dst,g,kt,tt,ki,ti,vt,pair=fixture()
        heldout=_partition_run({'start_rva':'0x400000','members':src},{src[25]})
        drop={x for x,v in heldout.items() if v=='holdout'}
        ki=[x for x in ki if x['rva'] not in drop]
        vt={k:v for k,v in vt.items() if k not in drop}
        report=evaluate_crossvalidation(g,kt,tt,{'items':[]},vt,ki,ti,pair)
        row=report['items'][0]
        self.assertEqual(row['heldout_result']['match'],0)
        self.assertEqual(row['heldout_result']['unmapped'],row['heldout_result']['pool'])
        self.assertEqual(row['status'],'HELDOUT_VALIDATION_INSUFFICIENT_OR_CONFLICTING')
        self.assertIsNone(row['leader_for_review'])

    def test_mismatched_map_never_counts_as_match(self):
        src,dst,g,kt,tt,ki,ti,vt,pair=fixture()
        target_hash=ti[3]['semantic_sha256']
        ti[4]['semantic_sha256']=target_hash # duplicate invalidates semantic uniqueness
        vt[src[3]]={'target':dst[4]}
        report=evaluate_crossvalidation(g,kt,tt,{'items':[]},vt,ki,ti,pair)
        checks=report['method_checks_flat']
        result=[x for x in checks if x['source_rva']==src[3]][0]
        self.assertNotEqual(result['result'],'SAME_RELATIVE_SLOT')

    def test_partial_run_never_becomes_complete(self):
        src,dst,g,kt,tt,ki,ti,vt,pair=fixture()
        bad=build_export(dst,25,0x500000,partial=True)
        self.assertEqual(_alternative_health(bad)['status'],'UNRESOLVED_ALTERNATIVE')
        self.assertIn('PARTIAL_RUNS:1',_alternative_health(bad)['reasons'])

    def test_duplicate_hash_is_not_unique_anchor(self):
        src,dst,g,kt,tt,ki,ti,vt,pair=fixture()
        ki[4]['byte_sha256']=ki[3]['byte_sha256']
        ti[4]['byte_sha256']=ti[3]['byte_sha256']
        si=_prepare_index(ki);tidx=_prepare_index(ti)
        info=_function_map(src[3],si,tidx,{})
        self.assertEqual(info['status'],'MAPPED') # semantic uniqueness survives
        self.assertNotIn('byte_sha256',info['mappings'])

    def test_dispatch_excluded_and_cross_source_collisions(self):
        from app.analysis.usage_context import select_usage_groups
        joint={'items':[{'source_rva':'0xF806E4','names':['IClientRemoteStorage::Dispatch'],
             'decision':'AMBIGUOUS_CANDIDATES','ranked_candidates':[{'rva':'0xA'}], 'candidate_count':1}]}
        self.assertEqual(select_usage_groups(joint,{'items':[]}),[])

    def test_write_csv_complete_and_no_toml_files(self):
        src,dst,g,kt,tt,ki,ti,vt,pair=fixture()
        report=evaluate_crossvalidation(g,kt,tt,{'items':[]},vt,ki,ti,pair)
        with tempfile.TemporaryDirectory() as folder:
            result=write_crossvalidation(folder,report)
            self.assertEqual(len(result['files']),5)
            self.assertFalse(list(Path(folder).glob('*.toml')))
            with (Path(folder)/'table_crossvalidation_holdout_checks.csv').open(encoding='utf-8-sig') as f:
                rows=list(csv.DictReader(f))
            self.assertEqual(len(rows),92)
            self.assertEqual(len({x['source_method'] for x in rows}),92)
            self.assertEqual(json.loads((Path(folder)/'table_crossvalidation_review.json').read_text())['schema'],1)

if __name__=='__main__':unittest.main()

class WideRescueTests(unittest.TestCase):
    def test_long_run_reconstruction(self):
        from app.analysis.table_wide_rescue import reconstruct_wide_runs
        methods=[rva(0x1000+i*0x20) for i in range(450)]
        row=build_export(methods,200,0x900000)
        runs,errors=reconstruct_wide_runs(row,methods[200])
        self.assertEqual(errors,[])
        self.assertEqual(len(runs),1)
        self.assertEqual(runs[0]['length'],450)
        self.assertEqual(runs[0]['members'][400],methods[400])

    def test_128_cap_is_incomplete_but_512_recovers(self):
        from app.analysis.table_wide_rescue import reconstruct_wide_runs
        methods=[rva(0x1000+i*0x20) for i in range(450)]
        partial=build_export(methods[72:329],128,0x900000+72*8,partial=True)
        # The original Java output cannot claim a complete long run.
        self.assertEqual(_alternative_health(partial)['status'],'UNRESOLVED_ALTERNATIVE')
        full=build_export(methods,200,0x900000)
        self.assertEqual(_alternative_health(full)['status'],'COMPLETE_RUNS_AVAILABLE')
        self.assertEqual(reconstruct_wide_runs(full,methods[200])[0][0]['length'],450)

    def test_wrong_center_rva_is_never_checked_as_alternative(self):
        src,dst,g,kt,tt,ki,ti,vt,pair=fixture()
        fake=rva(0x888888)
        g[0]['target_rvas'].append(fake)
        tt[fake]=build_export(dst,25,0x500000)  # WRONG: rva field = dst[25]
        report=evaluate_crossvalidation(g,kt,tt,{'items':[]},vt,ki,ti,pair)
        missing=[x for x in report['alternative_audit'] if x['target_rva']==fake]
        self.assertEqual(len(missing),1)
        self.assertIn('EXPORT_RVA_MISMATCH',missing[0]['reasons'])

    def test_validate_wide_checks_all_caches_by_rva(self):
        from app.analysis.table_wide_rescue import validate_wide_jsonl
        methods=[rva(0x1000+i*0x20) for i in range(350)]
        export=build_export(methods,175,0x900000)
        export['function_entry_rva']=methods[175]
        export['table_slots'][0]['raw_detected']=True
        export['table_slots'][0]['ghidra_reference']=False
        export['table_slots'][0]['left_complete']=True
        export['table_slots'][0]['right_complete']=True
        with tempfile.TemporaryDirectory() as folder:
            file=Path(folder)/'wide.jsonl'
            file.write_text(json.dumps(export)+'\n')
            actual=validate_wide_jsonl(file,[methods[175]])
            self.assertIn(methods[175],actual)
            with self.assertRaises(ValueError):
                validate_wide_jsonl(file,[methods[176]])

    def test_complete_run_with_incomplete_scan_is_not_pass(self):
        src,dst,g,kt,tt,ki,ti,vt,pair=fixture()
        row=build_export(dst,25,0x500000)
        row['scan_complete']=False
        self.assertEqual(_alternative_health(row)['status'],'UNRESOLVED_ALTERNATIVE')

    def test_real_v1010_selection_has_558_candidates_if_report_present(self):
        # Regression against attached latest real report; never claim new RVA
        # identities from this report because raw source-run members are absent.
        src=Path('/mnt/data/v1010_results')
        if not (src/'joint_graph_review.json').is_file():self.skipTest('No real attached fixture')
        from app.analysis.usage_context import select_usage_groups
        matching=json.loads((src/'matching_review.json').read_text())
        joint=json.loads((src/'joint_graph_review.json').read_text())
        groups=select_usage_groups(joint,matching)
        self.assertEqual(len(groups),17)
        self.assertEqual(sum(len(g['target_rvas']) for g in groups),558)

    def test_wide_run_used_for_partial_candidate_and_caches_not_overwritten(self):
        from unittest.mock import patch
        import app.analysis.table_crossvalidation as mod
        src,dst,g,kt,tt,ki,ti,vt,pair=fixture()
        bad={**tt[dst[25]]}
        bad['table_slots']=[{**bad['table_slots'][0], 'run_complete':False}]
        old={'source':kt,'target':{dst[25]:bad}}
        def pretend_table(home,project,selection,out,role,progress=print):
            return old[project['program_name']],{'cache_hit':True,'requested':len(selection)}
        def pretend_wide(home,project,requested,out,progress=print):
            self.assertEqual(requested,[dst[25]])
            return tt,{'status':'ok','requested':1,'cache_hit':False}
        def fake_groups(joint,matching):return g
        with tempfile.TemporaryDirectory() as folder:
            with patch.object(mod,'prepare_table_export',side_effect=pretend_table), \
                 patch.object(mod,'prepare_wide_export',side_effect=pretend_wide), \
                 patch.object(mod,'select_usage_groups',side_effect=fake_groups), \
                 patch.object(mod,'load_vt_anchors',return_value=(vt,{'status':'ok'})):
                result=mod.run_crossvalidation('ghidra',
                    {'sha256':pair['known_sha256'],'program_name':'source'},
                    {'sha256':pair['target_sha256'],'program_name':'target'},
                    {'items':[]},{'items':[]},{'items':[]},ki,ti,folder)
            self.assertEqual(result['review_leads'],1)
            report=json.loads((Path(folder)/'table_crossvalidation_review.json').read_text())
            self.assertEqual(report['provenance']['wide_rescue']['requested'],1)
            self.assertFalse(bad['table_slots'][0]['run_complete'])

