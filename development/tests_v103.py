"""v0.10.3 PE-bound TOML export: user approval and provenance regression tests."""
import json
from pathlib import Path
import struct
import tempfile
import unittest

from app.core.cache_engine import sha256
from app.reports.rva_export import (make_review, write_preview, approval_document, save_approvals,
                        export_approved_toml, _replace_toml_fields)
from app.core.reference_audit import parse_reference


def mock_pe(path, payloads):
    b=bytearray(0x800)
    b[:2]=b'MZ'
    struct.pack_into('<I', b, 0x3c, 0x80)
    b[0x80:0x84]=b'PE\0\0'
    struct.pack_into('<HHIIIHH',b,0x84,0x8664,1,0,0,0,0xf0,0x2022)
    op=0x98
    struct.pack_into('<H',b,op,0x20b)
    struct.pack_into('<I',b,op+60,0x200)
    struct.pack_into('<Q',b,op+24,0x180000000)
    st=op+0xf0
    b[st:st+8]=b'.text\0\0\0'
    struct.pack_into('<IIII',b,st+8,0x500,0x1000,0x600,0x200)
    struct.pack_into('<I',b,st+36,0x60000020)
    for rva, data in payloads.items():
        b[0x200+rva-0x1000:0x200+rva-0x1000+len(data)]=data
    path.write_bytes(b)


class ExportTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.d=Path(self.temp.name)
        self.known=self.d/'known.dll'; self.target=self.d/'target.dll'
        self.src=self.d/'known.toml'; self.out=self.d/'results'; self.out.mkdir()
        self.sig1='AA BB CC DD ?? 11 22 33'
        self.sig2='11 22 33 44 55 66 77 88'
        mock_pe(self.known,{0x1010:bytes.fromhex('AA BB CC DD 00 11 22 33'),
                            0x1040:bytes.fromhex(self.sig2)})
        mock_pe(self.target,{0x1020:bytes.fromhex('AA BB CC EE 44 11 22 33'),
                             0x1050:bytes.fromhex(self.sig2)})
        self.src.write_text('[0xAAAA]\r\nname = "Simple"\r\nrva = "0x1010"\r\nsig = "'+self.sig1+'"\r\n\r\n'
                            '[0xBBBB]\r\nname = "Alias1"\r\nrva = "0x1040"\r\nsig = "'+self.sig2+'"\r\n\r\n'
                            '[0xCCCC]\r\nname = "Alias2"\r\nrva = "0x1040"\r\nsig = "'+self.sig2+'"\r\n',encoding='utf-8',newline='')
        kh,th=sha256(self.known),sha256(self.target)
        (self.out/'analysis_summary.json').write_text(json.dumps({
            'known':{'sha256':kh},'target':{'sha256':th},
            'local_alignment':{'status':'ok'},
            'toml_reference':{'entries':3}}),encoding='utf-8')
        (self.out/'matching_review.json').write_text(json.dumps({
            'pair_identity':{'known_sha256':kh,'target_sha256':th},
            'items':[{'section':sid,'matching_candidates':[{'target_function_rva':rva}]}
                for sid,rva in [('0xAAAA','0x1020'),('0xBBBB','0x1050'),('0xCCCC','0x1050')]]}),
            encoding='utf-8')
        (self.out/'local_alignment_review.json').write_text(json.dumps({
            'pair_identity':{'known_sha256':kh,'target_sha256':th},
            'items':[{'section':s,'name':n,'reference_rva':rv,'candidate_count':ct,
                'interior_hint':False,'decision':'LOCAL_PREFERRED_REVIEW',
                'local_top_review':dest,'local_prediction':{'status':'TWO_SIDED_STABLE','expected_rva':dest}}
                for s,n,rv,ct,dest in [('0xAAAA','Simple','0x1010',1,'0x1020'),
                                        ('0xBBBB','Alias1','0x1040',1,'0x1050'),
                                        ('0xCCCC','Alias2','0x1040',1,'0x1050')]]}),encoding='utf-8')

    def test_pe_validated_regenerated_signature_and_aliases(self):
        x=make_review(self.src,self.known,self.target,self.out)
        self.assertEqual(len(x['rows']),3)
        self.assertTrue(all(r['eligible'] for r in x['rows']))
        self.assertEqual(x['rows'][0]['target_signature'],'AA BB CC EE ?? 11 22 33')
        self.assertIn('TARGET_SIGNATURE_REGENERATED',x['rows'][0]['warnings'])
        self.assertEqual(x['rows'][0]['target_signature_uniqueness'],'UNIQUE')
        self.assertEqual(x['rows'][1]['target_signature'],self.sig2)
        path=write_preview(x,self.out)
        self.assertTrue(Path(path).exists())
        self.assertIn('0x1020',Path(path).read_text(encoding='utf-8-sig'))

    def test_manual_approval_required_for_all_and_aliases(self):
        x=make_review(self.src,self.known,self.target,self.out)
        with self.assertRaisesRegex(ValueError,'Псевдонимы'):
            approval_document(x,['0xBBBB'])
        with self.assertRaisesRegex(ValueError,'все записи'):
            export_approved_toml(x,approval_document(x,['0xAAAA']),self.src,self.d/'partial.toml')
        self.assertFalse((self.d/'partial.toml').exists())

    def test_export_preserves_format_and_does_not_change_source(self):
        x=make_review(self.src,self.known,self.target,self.out)
        old=self.src.read_bytes()
        a=save_approvals(x,[r['section'] for r in x['rows']],self.d/'approve.json')
        dest=self.d/(x['target_sha256']+'.toml')
        result=export_approved_toml(x,a,self.src,dest)
        self.assertEqual(self.src.read_bytes(),old)
        self.assertIn(b'\r\n',dest.read_bytes())
        parsed=parse_reference(dest)
        self.assertEqual([r['old_rva'] for r in parsed],[0x1020,0x1050,0x1050])
        self.assertEqual(parsed[0]['signature'],'AA BB CC EE ?? 11 22 33')
        self.assertTrue(Path(result['audit']).is_file())
        with self.assertRaises(FileExistsError):
            export_approved_toml(x,a,self.src,dest)

    def test_different_pair_or_toml_is_rejected(self):
        x=make_review(self.src,self.known,self.target,self.out)
        self.target.write_bytes(self.target.read_bytes()+b'other')
        with self.assertRaisesRegex(ValueError,'SHA-256'):
            make_review(self.src,self.known,self.target,self.out)
        with self.assertRaisesRegex(ValueError,'измени'):
            export_approved_toml(x,approval_document(x,[r['section'] for r in x['rows']]),
                                 self.src,self.d/'not-created.toml')

    def test_stale_approval_cannot_be_used(self):
        x=make_review(self.src,self.known,self.target,self.out)
        a=approval_document(x,[r['section'] for r in x['rows']])
        a['target_sha256']='wrong'
        with self.assertRaisesRegex(ValueError,'не соответствуют'):
            export_approved_toml(x,a,self.src,self.d/'not-created.toml')

    def test_unreadable_target_address_is_not_exportable(self):
        p=self.out/'local_alignment_review.json'
        data=json.loads(p.read_text())
        data['items'][0]['local_top_review']='0x9900'
        data['items'][0]['local_prediction']['expected_rva']='0x9900'
        p.write_text(json.dumps(data))
        x=make_review(self.src,self.known,self.target,self.out)
        self.assertFalse(x['rows'][0]['eligible'])
        with self.assertRaisesRegex(ValueError,'PE'):
            approval_document(x,[r['section'] for r in x['rows']])

    def test_duplicate_new_rva_from_distinct_sources_is_blocked(self):
        p=self.out/'local_alignment_review.json'
        report=json.loads(p.read_text())
        report['items'][0]['local_top_review']='0x1050'
        report['items'][0]['local_prediction']['expected_rva']='0x1050'
        p.write_text(json.dumps(report))
        matching=self.out/'matching_review.json'
        m=json.loads(matching.read_text())
        m['items'][0]['matching_candidates']=[{'target_function_rva':'0x1050'}]
        matching.write_text(json.dumps(m))
        preview=make_review(self.src,self.known,self.target,self.out)
        self.assertIn('TARGET_RVA_COLLISION',preview['rows'][0]['warnings'])
        self.assertFalse(preview['rows'][0]['eligible'])
        self.assertFalse(preview['rows'][1]['eligible'])

    def test_source_signature_mismatch_blocks_export(self):
        self.src.write_text(self.src.read_text().replace('AA BB CC DD','AA BB CC 00'),encoding='utf-8')
        preview=make_review(self.src,self.known,self.target,self.out)
        self.assertFalse(preview['rows'][0]['source_signature_valid'])
        self.assertFalse(preview['rows'][0]['eligible'])

    def test_approved_rows_display_in_csv(self):
        x=make_review(self.src,self.known,self.target,self.out)
        path=write_preview(x,self.out,['0xAAAA'])
        text=Path(path).read_text(encoding='utf-8-sig')
        self.assertIn('APPROVED',text)
        self.assertIn('UNREVIEWED',text)

    def test_toml_field_edit_preserves_comments(self):
        original='[0xAAAA]\nname = "Simple"\nrva = "0x1010" # old\nsig = "AA"\nother = "x"\n'
        changed=_replace_toml_fields(original,{'0xAAAA':{'rva':'0x1020','sig':'BB'}})
        self.assertIn('rva = "0x1020" # old',changed)
        self.assertIn('other = "x"',changed)


if __name__=='__main__':
    unittest.main()
