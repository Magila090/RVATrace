"""v0.12.3: regression tests for Ghidra JMP mislabeled CALL_TERMINATOR."""
import copy
import tempfile
import unittest
from pathlib import Path

from app.analysis.short_transfer import (SCHEMA, flow_from_mnemonic, validate_snapshot,
    select_transfer_requests, build_transfer_audit, write_transfer_reports)


def entry(r, count=3):
    return {'rva':hex(r).upper().replace('X','x'), 'instruction_count':count,
        'body_bytes':count*3,'cfg_blocks':1,'cfg_edges':0,
        'call_instructions':0,'branch_instructions':1,'terminal_instructions':1,
        'string_reference_tokens':[]}


def transfer_row():
    def i(addr,mn,flow,output,operands=None,target=None):
        return {'site_rva':hex(addr).upper().replace('X','x'),
            'mnemonic':mn,'ghidra_flow':flow,'computed':False,
            'flow_class':flow_from_mnemonic(mn,flow,False),
            'target_rva':target,'operands':operands or [],
            'written_registers':output,'pcode_operations':['INT_XOR'] if mn=='XOR' else ['BRANCH']}
    return {'schema':SCHEMA,'rva':'0xD27EC0','instruction_count':3,
        'complete':True,'classification':'DIRECT_JUMP_WITH_SETUP',
        'instructions':[
            i(0xD27EC0,'XOR','FALL_THROUGH',['EAX'],[{'text':'EAX','registers':['EAX'],'scalars':[]}]),
            i(0xD27EC3,'XOR','FALL_THROUGH',['ECX'],[{'text':'ECX','registers':['ECX'],'scalars':[]}]),
            i(0xD27EC6,'JMP','CALL_TERMINATOR',[],[{'text':'0xD27B70','registers':[],'scalars':[]}],target='0xD27B70')],
        'transfers':[{'site_rva':'0xD27EC6','flow_class':'DIRECT_JUMP',
             'target_rva':'0xD27B70','target_function_rva':'0xD27B70',
             'target_is_function_entry':True}]}


class TransferTests(unittest.TestCase):
    def test_jmp_flow_label_is_not_a_call(self):
        self.assertEqual(flow_from_mnemonic('JMP','CALL_TERMINATOR'),'DIRECT_JUMP')
        self.assertEqual(flow_from_mnemonic('JMP','CALL_TERMINATOR',True),'INDIRECT_JUMP')
        self.assertEqual(flow_from_mnemonic('CALL','CALL_TERMINATOR'),'DIRECT_CALL')
        self.assertEqual(flow_from_mnemonic('JNZ','CONDITIONAL_JUMP'),'CONDITIONAL_BRANCH')
        self.assertEqual(flow_from_mnemonic('RET','TERMINATOR'),'RETURN')
    def test_realistic_three_instruction_jmp_setup(self):
        rows=validate_snapshot([transfer_row()],[0xD27EC0],[entry(0xD27EC0)])
        self.assertEqual(rows[0xD27EC0]['classification'],'DIRECT_JUMP_WITH_SETUP')
        self.assertEqual(rows[0xD27EC0]['transfers'][0]['target_rva'],'0xD27B70')
    def test_reject_fabricated_call(self):
        row=transfer_row()
        row['instructions'][-1]['flow_class']='DIRECT_CALL'
        row['transfers'][0]['flow_class']='DIRECT_CALL'
        with self.assertRaisesRegex(ValueError,'mnemonic'):
            validate_snapshot([row],[0xD27EC0],[entry(0xD27EC0)])
    def test_reject_inconsistent_target(self):
        row=transfer_row();row['transfers'][0]['target_rva']='0x1234'
        with self.assertRaisesRegex(ValueError,'Contradictory'):
            validate_snapshot([row],[0xD27EC0],[entry(0xD27EC0)])
    def test_reject_wrong_inventory_count(self):
        with self.assertRaisesRegex(ValueError,'full inventory'):
            validate_snapshot([transfer_row()],[0xD27EC0],[entry(0xD27EC0,4)])
    def test_reject_missing_written_regs(self):
        row=transfer_row();del row['instructions'][1]['written_registers']
        with self.assertRaisesRegex(ValueError,'Incomplete instruction'):
            validate_snapshot([row],[0xD27EC0],[entry(0xD27EC0)])
    def test_reject_duplicate_function(self):
        with self.assertRaises(ValueError):
            validate_snapshot([transfer_row(),transfer_row()],[0xD27EC0],[entry(0xD27EC0)])
    def test_reject_unexpected_rva(self):
        with self.assertRaises(ValueError):
            validate_snapshot([transfer_row()],[0xD27EC1],[entry(0xD27EC0)])
    def test_only_short_ambiguous_wrappers(self):
        w={0x100:{'complete':True,'instruction_count':3,'kind':'DIRECT_JUMP_WITH_SETUP'},
           0x200:{'complete':True,'instruction_count':9,'kind':'DIRECT_JUMP_WITH_SETUP'},
           0x300:{'complete':True,'instruction_count':3,'kind':'TERMINAL_NO_TRANSFER'},
           0x400:{'complete':False,'instruction_count':3,'kind':'COMPLEX_SHORT'},
           0x500:{'complete':True,'instruction_count':3,'kind':'COMPLEX_SHORT'}}
        self.assertEqual(select_transfer_requests(w),[0x100,0x500])
    def test_report_keeps_both_rivals_unresolved(self):
        row=transfer_row();pair={'known_sha256':'a'*64,'target_sha256':'b'*64}
        src_a=entry(0x4B73B0,200);src_b=entry(0x5BC700,180)
        report=build_transfer_audit(pair,[0xD27EC0],{0xD27EC0:row},
            {'mode':'TEST','count':1},[src_a,src_b],
            [entry(0xD27EC0),entry(0xD27B70,40),entry(0x4D75D0,150),entry(0x5DBEF0,160)],
            {'items':[{'source_rva':'0x4B73B0','best_rva':'0x4D75D0','names':['BuildDepotDependency']},
                      {'source_rva':'0x5BC700','best_rva':'0x5DBEF0','names':['UpdateCommonDirtyRoot']}],
            'competitors':[{'rva':'0xD27EC0','source_rva':'0x4B73B0'},
                           {'rva':'0xD27EC0','source_rva':'0x5BC700'}]})
        self.assertEqual(report['summary']['competing_source_functions'],2)
        self.assertEqual(report['summary']['flow_disagreements'],1)
        self.assertEqual(report['summary']['confirmed_rvas'],0)
        self.assertEqual([a['verdict'] for a in report['competing_function_audit']],
            ['NON_EXCLUDING_DIAGNOSTIC']*2)
        with tempfile.TemporaryDirectory() as temp:
            files=write_transfer_reports(temp,report)
            self.assertTrue(all((Path(temp)/f).is_file() for f in files))
    def test_no_inventory_cannot_prove_endpoint(self):
        report=build_transfer_audit({},[0xD27EC0],{0xD27EC0:transfer_row()},
            {'mode':'TEST'},None,None,
            {'items':[{'source_rva':'0x4B73B0','best_rva':'0x4D75D0','names':['BuildDepotDependency']}],
             'competitors':[{'rva':'0xD27EC0','source_rva':'0x4B73B0'}]})
        self.assertIsNone(report['competing_function_audit'][0]['src_endpoint_shape'])
        self.assertEqual(report['competing_function_audit'][0]['verdict'],'NON_EXCLUDING_DIAGNOSTIC')

if __name__=='__main__':unittest.main()
