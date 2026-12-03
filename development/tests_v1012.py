"""No guessed RVA decisions; tests use synthetic Ghidra-export-shaped records."""
import csv
import json
import tempfile
import unittest
from pathlib import Path

from app.analysis.deep_context_verify import (prepare_selection, validate_pcode_export,
            score_context, evaluate_context,write_context_review,_request_text,
            prepare_pcode_export)

PAIR={'known_sha256':'a'*64,'target_sha256':'b'*64}


def rec(rva,apis=(),fields=(),consts=(),ops=None,refs=None,status='OK'):
    ops=ops or {'COPY':10,'LOAD':3}
    if apis and 'CALL' not in ops:
        ops={**ops,'CALL':len(apis)}
    return {'schema':1,'rva':rva,'status':status,'pcode_ops':sum(ops.values()),
            'opcodes':ops,'small_constants':{str(x):1 for x in consts},
            'field_offsets':{str(x):1 for x in fields},
            'external_apis':{x:1 for x in apis},
            'direct_calls':len(apis),'indirect_calls':0,
            'table_code_references':refs or [],'table_code_references_total':len(refs or [])}


def selection():
    return {'schema':1,'pair_identity':PAIR,
       'groups':[{'source_rva':'0x1000','names':['Example'],'leader_rva':'0x2000',
           'competitor_rvas':['0x3000','0x4000'], 'sampled_competitors':2,
           'total_competitors':7,'competitors_not_tested':5,
           'original_status':'STRUCTURAL_LEAD_REVIEW'}],
       'known_requests':{'0x1000':['0xA000']},
       'target_requests':{'0x2000':['0xB000'],'0x3000':[],'0x4000':[]}}


class DeepContextTests(unittest.TestCase):
    def test_selection_from_actual_saved_results(self):
        fixture=Path('/mnt/data/v1011_results_inspected/table_crossvalidation_review.json')
        if not fixture.is_file():self.skipTest('Real-world v0.10.11 report not available')
        r=prepare_selection(json.loads(fixture.read_text(encoding='utf-8')))
        self.assertEqual(len(r['groups']),5)
        self.assertEqual(len(r['known_requests']),5)
        self.assertEqual(len(r['target_requests']),33)
        self.assertTrue(all(x['competitors_not_tested']>0 for x in r['groups']))
        self.assertNotIn('IClientRemoteStorage::Dispatch',str(r))
        self.assertEqual(next(g for g in r['groups'] if g['names']==['RunAutoCloudOnAppExit'])['leader_rva'],'0x866E70')

    def test_selection_not_from_dispatch(self):
        d={'schema':1,'pair_identity':PAIR,
           'items':[{'source_rva':'0x1000','names':['IClientRemoteStorage::Dispatch'],
                     'status':'STRUCTURAL_LEAD_REVIEW','leader_for_review':'0x2000',
                     'candidates':[{'target_rva':'0x2000'}]}]}
        r=prepare_selection(d)
        self.assertEqual(r['groups'],[])

    def test_request_wire_format_and_table_aggregation(self):
        s={'0x20':['0xA0','0xB0'],'0x10':[]}
        self.assertEqual(_request_text(s),'0x10|\n0x20|0xA0,0xB0\n')

    def test_structural_lead_with_extra_api_and_field_only_diagnostic(self):
        ref=rec('0x1000',apis=['NtQueryFile','GetFileInformationByHandle'],fields=[48])
        leader=rec('0x2000',apis=['NtQueryFile','GetFileInformationByHandle'],fields=[48])
        others={'0x3000':rec('0x3000',apis=['NtQueryFile'],fields=[32]),
                '0x4000':rec('0x4000',apis=[],fields=[])}
        d=evaluate_context(selection(),{'0x1000':ref},{'0x2000':leader,**others})
        self.assertEqual(d['items'][0]['status'],'ADDITIONAL_CONTEXT_LEAD_REVIEW')
        self.assertFalse(d['items'][0]['automatic_approval'])
        self.assertEqual(d['summary']['automatic_approvals'],0)
        self.assertFalse(d['items'][0]['competitors_fully_tested'])

    def test_opcode_alone_never_approves(self):
        r=rec('0x1000',ops={'LOAD':40,'COPY':60})
        d=evaluate_context(selection(),{'0x1000':r},{x:rec(x,ops={'LOAD':40,'COPY':60}) for x in ('0x2000','0x3000','0x4000')})
        self.assertEqual(d['items'][0]['status'],'NO_NEW_DISCRIMINATING_EVIDENCE')
        self.assertEqual(d['items'][0]['winner_evidence']['opcode_cosine'],1.0)

    def test_missing_target_or_decompiler_fail_is_not_failure_of_function(self):
        ref=rec('0x1000',apis=['GetFileAttributesW','NtQueryFile'],fields=[24])
        targets={'0x2000':rec('0x2000',apis=['GetFileAttributesW','NtQueryFile'],fields=[24]),
                 '0x3000':{'status':'DECOMPILATION_FAILED'},
                 '0x4000':rec('0x4000')}
        d=evaluate_context(selection(),{'0x1000':ref},targets)
        self.assertEqual(d['items'][0]['status'],'INCOMPLETE_DECOMPILATION_SAMPLE')

    def test_better_competitor_retains_conflict(self):
        ref=rec('0x1000',apis=['A','B','C'],fields=[32,64])
        targets={'0x2000':rec('0x2000',apis=['A'],fields=[32]),
                 '0x3000':rec('0x3000',apis=['A','B','C'],fields=[32,64]),
                 '0x4000':rec('0x4000',apis=['C'])}
        d=evaluate_context(selection(),{'0x1000':ref},targets)
        self.assertEqual(d['items'][0]['status'],'COMPETING_CONTEXT_EVIDENCE')

    def test_table_base_refs_are_not_positive_if_code_identity_absent(self):
        table={'table_rva':'0xA000','owner_rva':'0x1600','site_rva':'0x1630','owner_offset':48}
        ref=rec('0x1000',refs=[table])
        lead=rec('0x2000',refs=[{**table,'table_rva':'0xB000'}])
        d=evaluate_context(selection(),{'0x1000':ref},
           {'0x2000':lead,'0x3000':rec('0x3000'),'0x4000':rec('0x4000')})
        self.assertEqual(d['items'][0]['status'],'NO_NEW_DISCRIMINATING_EVIDENCE')
        self.assertEqual(d['items'][0]['winner_evidence']['source_table_base_code_refs'],1)

    def test_export_validator_checks_pair_and_no_corrupt_cache_use(self):
        rq=selection()['known_requests']
        with tempfile.TemporaryDirectory() as t:
            f=Path(t)/'a.jsonl'
            f.write_text(json.dumps(rec('0x1000'))+'\n',encoding='utf-8')
            self.assertEqual(len(validate_pcode_export(f,rq)),1)
            f.write_text(json.dumps(rec('0x1000'))+'\n'+json.dumps(rec('0x1000'))+'\n',encoding='utf-8')
            with self.assertRaisesRegex(ValueError,'Unknown/duplicate'):
                validate_pcode_export(f,rq)
            bad=rec('0x1000');bad['pcode_ops']+=1
            f.write_text(json.dumps(bad)+'\n',encoding='utf-8')
            with self.assertRaisesRegex(ValueError,'opcode total'):
                validate_pcode_export(f,rq)

    def test_failed_pcode_is_valid_as_unknown_not_negative(self):
        with tempfile.TemporaryDirectory() as t:
            f=Path(t)/'a.jsonl'
            f.write_text(json.dumps({'schema':1,'rva':'0x1000','status':'DECOMPILATION_FAILED'})+'\n')
            self.assertEqual(validate_pcode_export(f,{'0x1000':[]})['0x1000']['status'],
                             'DECOMPILATION_FAILED')

    def test_report_files_no_toml(self):
        r=selection()
        report=evaluate_context(r,{'0x1000':rec('0x1000')},
                                  {x:rec(x) for x in ('0x2000','0x3000','0x4000')})
        with tempfile.TemporaryDirectory() as t:
            result=write_context_review(t,report,r)
            self.assertEqual(len(result['files']),4)
            self.assertEqual(len(list(Path(t).glob('*.toml'))),0)
            with (Path(t)/'deep_context_candidates.csv').open(encoding='utf-8-sig',newline='') as f:
                self.assertEqual(len(list(csv.DictReader(f))),3)
            data=json.loads((Path(t)/'deep_context_review.json').read_text())
            self.assertEqual(data['pair_identity'],PAIR)
            self.assertEqual(data['summary']['automatic_approvals'],0)

    def test_sha256_cache_is_reused_and_corruption_rejected(self):
        from unittest.mock import patch
        import app.analysis.deep_context_verify as mod
        with tempfile.TemporaryDirectory() as base:
            root=Path(base)
            project={'sha256':'a'*64,'program_name':'known.dll','project_dir':str(root/'cache')}
            (root/'cache').mkdir()
            requests={'0x1000':[]}
            def fake_execute(cmd, log_path, progress, required_marker=None):
                self.assertEqual(required_marker,'PCODE_CONTEXT_EXPORT_OK:')
                Path(cmd[9]).write_text(json.dumps(rec('0x1000'))+'\n',encoding='utf-8')
            with patch.object(mod,'find_headless',return_value=root/'analyzeHeadless'), \
                    patch.object(mod,'ghidra_build_fingerprint',return_value='ghidra12'), \
                    patch.object(mod,'execute',side_effect=fake_execute) as execute:
                rows,info=mod.prepare_pcode_export(root,project,requests,root,'known')
                self.assertEqual(rows['0x1000']['status'],'OK')
                self.assertFalse(info['cache_hit'])
                execute.assert_called_once()
            with patch.object(mod,'find_headless',side_effect=AssertionError('Should load cache')), \
                    patch.object(mod,'ghidra_build_fingerprint',return_value='ghidra12'):
                _,info=mod.prepare_pcode_export(root,project,requests,root,'known')
                self.assertTrue(info['cache_hit'])
            # A corrupted completed export is NEVER trusted or silently replaced.
            cached=Path(info['path'])
            cached.write_text('corrupt\n',encoding='utf-8')
            with patch.object(mod,'ghidra_build_fingerprint',return_value='ghidra12'):
                with self.assertRaisesRegex(RuntimeError,'validation failed'):
                    mod.prepare_pcode_export(root,project,requests,root,'known')

    def test_java_exporter_contract(self):
        src=(Path(__file__).parent.parent/'ghidra_scripts/ExportPcodeContext.java').read_text()
        for token in ('PCODE_CONTEXT_EXPORT_OK:',
                      'getHighFunction()', 'getPcodeOps()',
                      'getReferencesTo(base)','MAX_TABLE_REFS','decompileCompleted()'):
            self.assertIn(token,src)

if __name__=='__main__':unittest.main()
