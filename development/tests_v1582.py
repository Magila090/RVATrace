"""v0.15.8.2 regression: export modal must use the real summary keys."""
import ast
import json
import unittest
from pathlib import Path
from app.reports.rva_final import format_full_export_confirmation


class ExportConfirmationTests(unittest.TestCase):
    def setUp(self):
        self.summary = {
            'total': 48, 'mapped': 48, 'safe_to_write': True,
            'blocking_sections': [], 'provisional': 48, 'nonunique_signatures': 9,
        }

    def test_dialog_formats_real_summary(self):
        value=format_full_export_confirmation(self.summary)
        self.assertIn('всех 48',value)
        self.assertIn('Из них 48',value)
        self.assertIn('уникальностью: 9',value)

    def test_zero_nonunique(self):
        self.summary['nonunique_signatures']=0
        self.assertIn('уникальностью: 0',format_full_export_confirmation(self.summary))

    def test_keyerror_if_old_misspelled_legacy_summary(self):
        self.summary.pop('nonunique_signatures')
        self.summary['nonunique']=9
        with self.assertRaises(KeyError): format_full_export_confirmation(self.summary)

    def test_gui_uses_pure_format_helper(self):
        root=ast.parse((Path(__file__).parent.parent/'app/ui/qt_export.py').read_text(encoding='utf-8'))
        funcs=[n for n in ast.walk(root) if isinstance(n,ast.FunctionDef) and n.name=='_work']
        self.assertEqual(len(funcs),1)
        calls=[n for n in ast.walk(funcs[0]) if isinstance(n,ast.Call) and
               isinstance(n.func,ast.Name) and n.func.id=='format_full_export_confirmation']
        self.assertEqual(len(calls),1)
        self.assertEqual(len(calls[0].args),1)
        self.assertEqual(calls[0].args[0].id,'info')

    def test_uploaded_archive_real_export_summary(self):
        p=Path('/mnt/data/v1581_175228_inspected/rva_final_v158_review.json')
        if not p.is_file():self.skipTest('real user RAR not mounted')
        d=json.loads(p.read_text(encoding='utf-8-sig'))
        self.assertEqual(len(d['rows']),48)
        self.assertEqual(d['summary']['mapped'],48)
        self.assertTrue(d['summary']['safe_to_write'])
        text=format_full_export_confirmation(d['summary'])
        self.assertIn('уникальностью: 9',text)
        self.assertIn('Из них 48',text)
        self.assertEqual(next(r['target_rva'] for r in d['rows'] if r['name']=='IClientRemoteStorage::Dispatch'),'0xFB3B04')
        self.assertEqual(next(r['target_rva'] for r in d['rows'] if r['name']=='CConfigStore::FlushToDisk'),'0x5D7FC0')

if __name__=='__main__':unittest.main()
