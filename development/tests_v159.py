"""v0.15.9: end-to-end interface exports using real synthetic PE pointer arrays."""
import csv
import hashlib
import json
import struct
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

from app.core.cache_engine import sha256
from app.analysis.interface_toml import (parse_template,_vt_exact_mappings,_read_source_slots,_resolve_table,
    _pe_sections,_ptr_size,build_plan,write_plan,save_toml)
from app.core.pe_validation import PEImage

IMG=0x180000000
GENERIC_OFFSETS={'IClientUser':0x1300,'IClientUtils':0x1800,'IClientRemoteStorage':0x1A00}

def mock_pe_with_vtables(file,tables,method_slots):
    """64-bit PE, .text + nonexec .rdata, plausible RTTI-free vtables."""
    blob=bytearray(0x4800)
    blob[:2]=b'MZ';struct.pack_into('<I',blob,0x3C,0x80)
    blob[0x80:0x84]=b'PE\0\0'
    struct.pack_into('<HHIIIHH',blob,0x84,0x8664,2,0,0,0,0xF0,0x2022)
    op=0x98;struct.pack_into('<H',blob,op,0x20B)
    struct.pack_into('<I',blob,op+60,0x200)
    struct.pack_into('<Q',blob,op+24,IMG)
    section=op+0xF0
    blob[section:section+8]=b'.text\0\0\0'
    struct.pack_into('<IIII',blob,section+8,0x1000,0x1000,0x1000,0x400)
    struct.pack_into('<I',blob,section+36,0x60000020)
    section+=40
    blob[section:section+8]=b'.rdata\0\0'
    struct.pack_into('<IIII',blob,section+8,0x2000,0x3000,0x2000,0x2000)
    struct.pack_into('<I',blob,section+36,0x40000040)
    blob[0x400:0x1400]=b'\x90'*0x1000
    for name,(table,max_index) in tables.items():
        for index in range(max_index+9):
            rva=method_slots.get((name,index), GENERIC_OFFSETS[name]+index*8)
            assert 0x1000<=rva<0x2000
            offset=0x2000+table-0x3000+index*8
            assert offset+8<len(blob)
            struct.pack_into('<Q',blob,offset,IMG+rva)
    file.write_bytes(blob)

TEMPLATE='''[IClientUser]
interface_id = 1
vtable_rva = "0x3000"

[IClientUser.GetSteamID]
method_index = 10
funcHash = "0xD6FC3200"
wrapper_rva = "0x10A0"
fencepost = "0xD7058CA5"
argc = 0

[IClientUser.GetAppOwnershipTicketExtendedData]
method_index = 105
funcHash = "0xC7E71245"
wrapper_rva = "0x10B0"
fencepost = "0xC8449840"
argc = 2

[IClientUser.RequestEncryptedAppTicket]
method_index = 120
funcHash = "0x25D6BB1D"
wrapper_rva = "0x10C0"
fencepost = "0x2646B663"
argc = 2

[IClientUser.GetEncryptedAppTicket]
method_index = 121
funcHash = "0xE0468CB4"
wrapper_rva = "0x10D0"
fencepost = "0xE0B80200"
argc = 1

[IClientUtils]
interface_id = 4
vtable_rva = "0x3800"

[IClientUtils.GetAppID]
method_index = 19
funcHash = "0x09607EC4"
wrapper_rva = "0x10E0"
fencepost = "0x0AFE7552"
argc = 0

[IClientUtils.GetAPICallResult]
method_index = 24
funcHash = "0x2D3D3947"
wrapper_rva = "0x10F0"
fencepost = "0x2EDF5EE6"
argc = 3

[IClientRemoteStorage]
interface_id = 13
vtable_rva = "0x4000"

[IClientRemoteStorage.FileExists]
method_index = 0
funcHash = "0x376E83D6"
wrapper_rva = "0x1100"
fencepost = "0x00000000"
argc = 1
'''

KNOWN_TABLES={'IClientUser':(0x3000,121),'IClientUtils':(0x3800,24),'IClientRemoteStorage':(0x4000,0)}
TARGET_TABLES={'IClientUser':(0x3400,121),'IClientUtils':(0x3C00,24),'IClientRemoteStorage':(0x4400,0)}
OLD_SPECIAL={('IClientUser',10):0x10A0,('IClientUser',105):0x10B0,
             ('IClientUser',120):0x10C0,('IClientUser',121):0x10D0,
             ('IClientUtils',19):0x10E0,('IClientUtils',24):0x10F0,
             ('IClientRemoteStorage',0):0x1100}
NEW_SPECIAL={(k,i):r+0x100 for (k,i),r in OLD_SPECIAL.items()}


class InterfaceExportTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name);self.known=self.root/'old.dll';self.target=self.root/'new.dll'
        self.template=self.root/'interfaces.toml';self.template.write_text(TEMPLATE,encoding='utf8')
        self.regular=self.root/'ordinary.toml';self.regular.write_text('[0xAAAA]\nname = "Example"\nrva = "0x1100"\nsig = "90 90 90 90 90 90"\n')
        self.out=self.root/'result';self.out.mkdir()
        mock_pe_with_vtables(self.known,KNOWN_TABLES,OLD_SPECIAL)
        mock_pe_with_vtables(self.target,TARGET_TABLES,NEW_SPECIAL)
        self.pair={'known_sha256':sha256(self.known),'target_sha256':sha256(self.target)}
        (self.out/'analysis_summary.json').write_text(json.dumps({'known':{'sha256':self.pair['known_sha256']},
                   'target':{'sha256':self.pair['target_sha256']}}),encoding='utf8')
        # The real analyzer emits a pair-bound regular fileexists hit.
        (self.out/'matching_review.json').write_text(json.dumps({'pair_identity':self.pair,
                 'items':[{'reference_rva':'0x1100','matching_top_rva':'0x1200'}]}))
        self.vt=self.out/'vt_test.csv'
        with self.vt.open('w',encoding='utf-8-sig',newline='') as f:
            w=csv.DictWriter(f,fieldnames=['source_md5','target_md5','correlator','source_rva',
                'target_rva','similarity','confidence']);w.writeheader()
            old=hashlib.md5(self.known.read_bytes()).hexdigest()
            new=hashlib.md5(self.target.read_bytes()).hexdigest()
            allrows=[]
            for iface,(table,n) in KNOWN_TABLES.items():
                for idx in range(n+6):
                    if idx in (10,19) and iface in ('IClientUser','IClientUtils'):continue
                    if (iface,idx)==('IClientRemoteStorage',0):continue
                    old_value=OLD_SPECIAL.get((iface,idx),GENERIC_OFFSETS[iface]+idx*8)
                    new_value=NEW_SPECIAL.get((iface,idx),GENERIC_OFFSETS[iface]+idx*8)
                    allrows.append((old_value,new_value))
            for a,b in sorted(set(allrows)):
                w.writerow({'source_md5':old,'target_md5':new,
                   'correlator':'Exact Function Instructions Match','source_rva':hex(a),'target_rva':hex(b),
                   'similarity':'1.000','confidence':'10.000'})

    def test_sample_template_exactly_3_groups_7_methods(self):
        d=parse_template(self.template)
        self.assertEqual([len(x['methods']) for x in d],[4,2,1]);self.assertEqual(d[1]['id'],4)

    def test_complete_three_tables_and_seven_wrappers(self):
        plan=build_plan(self.known,self.target,self.regular,self.template,self.out)
        print('interface plan summary',plan['summary'])
        self.assertTrue(plan['summary']['safe_to_write'],str(plan['interfaces'])[:2500])
        self.assertEqual(plan['summary']['resolved_tables'],3)
        self.assertEqual(plan['summary']['mapped_methods'],7)
        self.assertEqual([g['target_vtable_rva'] for g in plan['interfaces']],['0x3400','0x3C00','0x4400'])
        methods={x['name']:x for g in plan['interfaces'] for x in g['method_rows']}
        self.assertEqual(methods['GetSteamID']['target_wrapper_rva'],'0x11A0')
        self.assertEqual(methods['GetAppID']['target_wrapper_rva'],'0x11E0')
        self.assertEqual(methods['GetAPICallResult']['target_wrapper_rva'],'0x11F0')
        self.assertEqual(methods['FileExists']['target_wrapper_rva'],'0x1200')
        out=write_plan(plan);self.assertTrue(out.is_file())
        exported=save_toml(plan,self.root/'new_interfaces.toml',approved=True)
        self.assertTrue(Path(exported['audit']).is_file())
        d=tomllib.loads((self.root/'new_interfaces.toml').read_text())
        self.assertEqual(d['IClientUser']['vtable_rva'],'0x3400')
        self.assertEqual(d['IClientUser']['GetSteamID']['wrapper_rva'],'0x11A0')
        self.assertEqual(d['IClientUtils']['GetAppID']['funcHash'],'0x09607EC4')
        self.assertEqual(d['IClientRemoteStorage']['FileExists']['fencepost'],'0x00000000')

    def test_without_source_table_validity_export_is_blocked(self):
        text=self.template.read_text().replace('wrapper_rva = "0x10A0"','wrapper_rva = "0x10A1"')
        self.template.write_text(text)
        plan=build_plan(self.known,self.target,self.regular,self.template,self.out)
        self.assertFalse(plan['summary']['safe_to_write'])
        self.assertIn('IClientUser',plan['summary']['blocking_sections'])
        with self.assertRaises(ValueError):save_toml(plan,self.root/'invalid.toml',True)

    def test_wrong_dll_sha_pair_blocks(self):
        (self.out/'analysis_summary.json').write_text(json.dumps({'known':{'sha256':'bad'},
                  'target':{'sha256':self.pair['target_sha256']}}))
        with self.assertRaisesRegex(ValueError,'паре DLL'):
            build_plan(self.known,self.target,self.regular,self.template,self.out)

    def test_ambiguous_vtable_candidates_block(self):
        # Identical pointer run duplicated at another base produces a real ambiguity
        data=bytearray(self.target.read_bytes())
        dest=0x2000+(0x4500-0x3000)
        src=0x2000+(0x3400-0x3000)
        data[dest:dest+122*8]=data[src:src+122*8]
        self.target.write_bytes(data)
        self.pair['target_sha256']=sha256(self.target)
        self.update_summary()
        # Keep the VT CSV valid for the changed PE and assert a REAL same-score
        # ambiguous table rather than merely a SHA mismatch.
        vt_text=self.vt.read_text(encoding='utf-8-sig')
        new_md5=hashlib.md5(self.target.read_bytes()).hexdigest()
        rows=list(csv.DictReader(vt_text.splitlines()))
        with self.vt.open('w',encoding='utf-8-sig',newline='') as f:
            w=csv.DictWriter(f,fieldnames=rows[0]);w.writeheader()
            for r in rows:r['target_md5']=new_md5;w.writerow(r)
        p=self.out/'matching_review.json'
        old=json.loads(p.read_text());old['pair_identity']['target_sha256']=sha256(self.target)
        p.write_text(json.dumps(old))
        plan=build_plan(self.known,self.target,self.regular,self.template,self.out)
        self.assertFalse(plan['summary']['safe_to_write'])
        self.assertEqual(plan['interfaces'][0]['status'],'AMBIGUOUS_VTABLE_BASE')

    def update_summary(self):
        (self.out/'analysis_summary.json').write_text(json.dumps({'known':{'sha256':sha256(self.known)},
                   'target':{'sha256':sha256(self.target)}}))

    def test_detect_changed_binary_before_save(self):
        plan=build_plan(self.known,self.target,self.regular,self.template,self.out)
        self.target.write_bytes(self.target.read_bytes()+b'other')
        with self.assertRaises(ValueError):save_toml(plan,self.root/'changed.toml',True)

    def test_no_silent_overwrite(self):
        plan=build_plan(self.known,self.target,self.regular,self.template,self.out)
        self.regular.write_text(self.regular.read_text()+'\n# modification')
        with self.assertRaises(ValueError):save_toml(plan,self.root/'changed.toml',True)

    def test_gui_switch_and_cli_available(self):
        s=(Path(__file__).parent.parent/'app/core/analyzer_app.py').read_text()
        qt=(Path(__file__).parent.parent/'app/ui/qt_main.py').read_text()
        self.assertIn("self.export_checks[slot,fmt]=check",qt)
        self.assertIn("('functions','RVA + SIG'",qt)
        self.assertIn("('interfaces','Интерфейсы'",qt)
        self.assertIn('ExportOperation(self.output.text(),self.export_values,choices,self.historical)',qt)
        self.assertIn('--interface-preview',s)
        self.assertIn('interface_reference_toml',s)

    def test_explicit_reference_required(self):
        for template in (None, ''):
            with self.assertRaisesRegex(ValueError, 'интерфейсный TOML-шаблон'):
                build_plan(self.known,self.target,self.regular,template,self.out)

    def test_unknown_fields_rejected(self):
        self.template.write_text(TEMPLATE.replace('argc = 1','argc = "one"'))
        with self.assertRaises(ValueError):parse_template(self.template)

    def test_vt_mismatched_md5_rejected(self):
        with self.assertRaises(ValueError):
            _vt_exact_mappings(self.vt,'0'*32,'0'*32)

if __name__=='__main__':unittest.main()

class RealTemplateSchemaTests(unittest.TestCase):
    def test_supplied_user_template_fields_preserved(self):
        reference=Path('/mnt/data/86112382982fa855086f566b2fb8343290e798849029337dcfeecba0d5051b5e (1)(1).toml')
        if not reference.exists():self.skipTest('user example unavailable')
        groups=parse_template(reference)
        self.assertEqual(len(groups),3)
        self.assertEqual(sum(len(g['methods']) for g in groups),7)
        self.assertEqual([g['id'] for g in groups],[1,4,13])
        remote=groups[2]['methods'][0]
        self.assertEqual((remote['index'],remote['old_rva'],remote['fencepost']), (0,0x61F6F0,'0x00000000'))

    def test_cli_interface_preview_from_test_fixture(self):
        import subprocess,sys
        fixture=InterfaceExportTests('test_complete_three_tables_and_seven_wrappers')
        fixture.setUp()
        try:
            proc=subprocess.run([sys.executable,'-m','app.core.analyzer_app',
                '--interface-preview','--known',str(fixture.known),'--new',str(fixture.target),
                '--reference-toml',str(fixture.regular),'--interface-toml',str(fixture.template),
                '--out',str(fixture.out)],capture_output=True,text=True,timeout=30)
            self.assertEqual(proc.returncode,0,proc.stderr[-3000:])
            out=json.loads(proc.stdout)
            self.assertEqual(out['resolved_tables'],3)
            self.assertEqual(out['mapped_methods'],7)
            self.assertTrue((fixture.out/'interface_v159_review.csv').exists())
        finally:
            fixture.doCleanups()
