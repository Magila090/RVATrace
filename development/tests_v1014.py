"""v0.10.14 regression tests: non-circular, all-inventory caller matching."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from app.analysis.owner_recovery import (build_inventory_index,recover_owner_mappings,
    compare_recovered_tables,write_owner_report,_validated_inventory)
from tests_v1013 import reference,table,selection


def h(x):return hashlib.sha256(x.encode()).hexdigest()


def func(rva,tag,n=32,calls=None,**overrides):
    row={'rva':rva,'byte_sha256':h('BYTE:'+tag),
         'semantic_sha256':h('SEM:'+tag),'semantic_status':'OK',
         'normalized_sha256':h('NORM:'+tag),'normalized_status':'OK',
         'mnemonic_sha256':h('MNEM:'+tag), 'instruction_count':n,
         'cfg_status':'OK','cfg_blocks':3,'cfg_edges':2,'cfg_terminal_blocks':1,
         'call_instructions':2,'branch_instructions':1,'terminal_instructions':1,
         'direct_call_targets':calls or [],'direct_call_targets_truncated':False,
         'abi_hypothesis':{'parameter_count':1}}
    row.update(overrides)
    return row


class OwnerRecoveryTests(unittest.TestCase):
    def test_unique_global_bytes_without_vt(self):
        s=[func('0x8000','unique'),func('0x9000','other')]
        t=[func('0xA000','unique'),func('0xB000','other')]
        maps,diag=recover_owner_mappings(['0x8000'],s,t)
        self.assertEqual(maps['0x8000']['target'],'0xA000')
        self.assertEqual(maps['0x8000']['tier'],'UNIQUE_BYTES')

    def test_unique_semantic_cfg_when_bytes_differ(self):
        s=[func('0x8000','same',byte_sha256=h('source'))]
        t=[func('0xA000','same',byte_sha256=h('target'))]
        maps,_=recover_owner_mappings(['0x8000'],s,t)
        self.assertEqual(maps['0x8000']['tier'],'UNIQUE_SEMANTIC_CFG')

    def test_cfg_mismatch_prevents_normalized_matches(self):
        s=[func('0x8000','same',byte_sha256=h('source'))]
        t=[func('0xA000','same',byte_sha256=h('target'),cfg_blocks=4)]
        maps,_=recover_owner_mappings(['0x8000'],s,t)
        self.assertFalse(maps)

    def test_duplicate_target_hash_prevents_false_unique(self):
        s=[func('0x8000','same')]
        t=[func('0xA000','same'),func('0xB000','same')]
        maps,diag=recover_owner_mappings(['0x8000'],s,t)
        self.assertFalse(maps)
        self.assertEqual(diag[0]['status'],'NO_UNIQUE_WHOLE_BINARY_FINGERPRINT')

    def test_duplicate_source_hash_prevents_false_unique(self):
        s=[func('0x8000','same'),func('0x8100','same')]
        t=[func('0xA000','same')]
        maps,_=recover_owner_mappings(['0x8000'],s,t)
        self.assertFalse(maps)

    def test_conflicting_code_fingerprints_fail_closed(self):
        s=[func('0x8000','sem',byte_sha256=h('fingerprint-b'))]
        t=[func('0xA000','sem',byte_sha256=h('fingerprint-a')),
           func('0xB000','other',byte_sha256=h('fingerprint-b'))]
        maps,diag=recover_owner_mappings(['0x8000'],s,t)
        self.assertFalse(maps)
        self.assertEqual(diag[0]['status'],'CONFLICTING_MAPPING_SOURCES')

    def test_conflicting_vt_and_hash_fail_closed(self):
        s=[func('0x8000','same')]
        t=[func('0xA000','same'),func('0xB000','different')]
        maps,diag=recover_owner_mappings(['0x8000'],s,t,{'0x8000':{'target':'0xB000'}})
        self.assertFalse(maps)
        self.assertEqual(diag[0]['status'],'CONFLICTING_MAPPING_SOURCES')

    def test_vt_only_explicitly_provisional(self):
        s=[func('0x8000','one')];t=[func('0xA000','two')]
        maps,diag=recover_owner_mappings(['0x8000'],s,t,
                           {'0x8000':{'target':'0xA000','tier':'BYTES'}})
        self.assertEqual(maps['0x8000']['tier'],'VT_ONLY')

    def test_vt_target_missing_in_full_inventory_cannot_be_owner_mapping(self):
        s=[func('0x8000','one')];t=[func('0xA000','two')]
        maps,diag=recover_owner_mappings(['0x8000'],s,t,
                           {'0x8000':{'target':'0xB000'}})
        self.assertFalse(maps)
        self.assertIn('VT_TARGET_NOT_IN_FULL_INVENTORY',diag[0]['warnings'])

    def test_missing_owner_inventory_is_not_fake_evidence(self):
        maps,diag=recover_owner_mappings(['0x8000'],[func('0x9000','other')],
                                          [func('0xA000','same')])
        self.assertFalse(maps)
        self.assertEqual(diag[0]['status'],'SOURCE_OWNER_NOT_IN_INVENTORY')

    def test_selected_source_never_used_as_table_proof(self):
        maps,diag=recover_owner_mappings(['0x8000'],[func('0x8000','same')],
                                          [func('0xA000','same')],excluded_sources=['0x8000'])
        self.assertFalse(maps)
        self.assertEqual(diag[0]['status'],'EXCLUDED_SELECTED_FUNCTION')

    def test_tiny_stub_does_not_pass_unique_code(self):
        maps,diag=recover_owner_mappings(['0x8000'],[func('0x8000','same',n=2)],
                                          [func('0xA000','same',n=2)])
        self.assertFalse(maps)

    def test_missing_mapped_callees_blocks_mnemonic_only(self):
        s=[func('0x8000','different',byte_sha256=h('src'),
                semantic_sha256=h('ss'),normalized_sha256=h('ns'),calls=['0x1111','0x2222'])]
        t=[func('0xA000','different',byte_sha256=h('dst'),
                semantic_sha256=h('ts'),normalized_sha256=h('nt'),calls=['0x3333','0x4444'])]
        maps,_=recover_owner_mappings(['0x8000'],s,t)
        self.assertFalse(maps)
        anchors={'0x1111':{'target':'0x3333'},'0x2222':{'target':'0x4444'}}
        maps,_=recover_owner_mappings(['0x8000'],s,t,anchors)
        self.assertEqual(maps['0x8000']['tier'],'UNIQUE_MNEMONIC_2CALLS')

    def test_one_to_one_guard(self):
        s=[func('0x8000','s1'),func('0x9000','s2')]
        t=[func('0xA000','different')]
        vt={'0x8000':{'target':'0xA000'},'0x9000':{'target':'0xA000'}}
        maps,diag=recover_owner_mappings(['0x8000','0x9000'],s,t,vt)
        self.assertFalse(maps)
        self.assertEqual({a['status'] for a in diag},{'MANY_TO_ONE_MAPPING_CONFLICT'})

    def test_owner_mapping_independent_of_table_membership(self):
        s=[func('0x8000','same')];t=[func('0xA000','same')]
        sel=selection()
        # Source owner uses table A, while mapped target owner only uses
        # competing table B. Cannot become a positive signal for lead table.
        src={'0x1000':table('0x1000',[reference(2,'0x8000')])}
        dst={'0x2000':table('0x2000'),
             '0x3000':table('0x3000',[reference(2,'0xA000')])}
        review=compare_recovered_tables(sel,src,dst,s,t)
        self.assertEqual(review['summary']['recovered_without_vt'],1)
        lead=review['items'][0]['winner_pair']
        self.assertEqual(lead['same_slot_owner_count'],0)
        self.assertEqual(review['summary']['automatic_approvals'],0)
        self.assertEqual(next(x for x in review['table_pairs'] if x['target_table_rva']=='0x3000')
                          ['same_slot_owner_count'],1)

    def test_one_owner_never_confirms_function(self):
        sel=selection()
        src={'0x1000':table('0x1000',[reference(2,'0x8000')])}
        dst={'0x2000':table('0x2000',[reference(2,'0xA000')]),
             '0x3000':table('0x3000')}
        report=compare_recovered_tables(sel,src,dst,[func('0x8000','same')],
                                     [func('0xA000','same')])
        self.assertEqual(report['items'][0]['status'],'SINGLE_SAME_SLOT_OWNER_REVIEW')
        self.assertFalse(report['items'][0]['automatic_approval'])
        self.assertEqual(report['items'][0]['winner_pair']['same_site_owner_count'],1)

    def test_conflicting_indices_cannot_be_made_positive(self):
        sel=selection()
        src={'0x1000':table('0x1000',[reference(2,'0x8000')])}
        dst={'0x2000':table('0x2000',[reference(3,'0xA000')]),'0x3000':table('0x3000')}
        report=compare_recovered_tables(sel,src,dst,[func('0x8000','same')],
                                          [func('0xA000','same')])
        self.assertEqual(report['items'][0]['status'],'MAPPED_STATIC_USE_CONFLICT')
        self.assertEqual(report['items'][0]['winner_pair']['same_slot_owner_count'],0)

    def test_report_complete_files_and_csv(self):
        sel=selection()
        src={'0x1000':table('0x1000',[reference(2,'0x8000')])}
        dst={'0x2000':table('0x2000',[reference(2,'0xA000')]),'0x3000':table('0x3000')}
        review=compare_recovered_tables(sel,src,dst,[func('0x8000','same')],
                                          [func('0xA000','same')])
        with tempfile.TemporaryDirectory() as directory:
            result=write_owner_report(directory,review)
            self.assertEqual(len(result['files']),5)
            self.assertEqual(json.loads((Path(directory)/'owner_recovery_review.json')
                                        .read_text())['summary']['automatic_approvals'],0)
            self.assertTrue((Path(directory)/'owner_recovery_sites.csv').is_file())

    def test_rejects_cross_pair_incomplete_exports(self):
        sel=selection()
        with self.assertRaises(ValueError):
            compare_recovered_tables(sel,{'0x1000':table('0x1000')},
                                      {'0x2000':table('0x2000')},
                                      [func('0x8000','same')],[func('0xA000','same')])

    def test_inventory_manifest_sha_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'inventory_foo.jsonl'
            path.write_text(json.dumps(func('0x8000','same'))+'\n',encoding='utf8')
            meta=path.with_suffix('.meta.json')
            meta.write_text(json.dumps({'complete':True,'source_binary_sha256':'0'*64,
                             'inventory_sha256':'1'*64,'function_count':1}),encoding='utf8')
            with self.assertRaises(RuntimeError):_validated_inventory(path,'0'*64)

    def test_does_not_depend_on_table_pointer_for_candidate_recovery(self):
        s=[func('0x8000','matching'),func('0x9000','other')]
        t=[func('0xA000','matching'),func('0xB000','other')]
        maps,_=recover_owner_mappings(['0x8000'],s,t)
        # No table xref inputs or target table addresses passed into recovery.
        self.assertEqual(maps['0x8000']['target'],'0xA000')

    def test_duplicate_rva_rejected(self):
        with self.assertRaises(ValueError):
            build_inventory_index([func('0x8000','one'),func('0x8000','two')])


if __name__=='__main__':unittest.main()
