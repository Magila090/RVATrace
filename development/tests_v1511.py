"""Hotfix regressions for genuine v0.15.1 Ghidra pointer overflow report.

The Java-specific pointer arithmetic is separately compiled/exercised using
lightweight Ghidra API stubs, not mistaken for a real-Ghidra execution.
"""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import app.ghidra.provenance_export as exporter
from tests_v151 import feature


class ProvenanceRetryTests(unittest.TestCase):
    def _setup(self,root,side='known',with_old_cache=False,partial=False):
        root=Path(root);project=root/'project';project.mkdir()
        folder=root/'results';folder.mkdir()
        sha='1'*64; src=0x100
        target=folder/(exporter.PREFIX+side+'.jsonl')
        meta=folder/(exporter.PREFIX+side+'.meta.json')
        temp=folder/(exporter.PREFIX+side+'.partial.jsonl')
        record=json.dumps(feature(src),sort_keys=True)+'\n'
        if partial:temp.write_text(record,encoding='utf-8')
        if with_old_cache:
            target.write_text(record,encoding='utf-8')
            meta.write_text(json.dumps({'schema':exporter.SCHEMA,'binary_sha256':sha,
                'addresses':['0x100'],'script_sha256':'0'*64,
                'project_sha256':sha,'ghidra_build':'ghidra_fixture',
                'complete':True,'count':1,'sha256':hashlib.sha256(record.encode()).hexdigest()}))
        return project,folder,sha,record

    def _run(self,project,folder,sha,record):
        calls=[]
        def fake_execute(command,logfile,progress,required_marker):
            self.assertEqual(required_marker,'EXPERIMENTAL_PROVENANCE_V151_OK:1')
            i=command.index(exporter.SCRIPT)
            path=Path(command[i+1]);path.write_text(record,encoding='utf-8')
            calls.append(path)
        with patch.object(exporter,'_projects',return_value=(project,{'dll_sha256':sha,'dll_name':'steamclient64.dll'},'ghidra_fixture')),\
             patch.object(exporter,'find_headless',return_value=Path('AnalyzeHeadless.bat')),\
             patch.object(exporter,'script_file',return_value=Path(__file__).parent.parent/'ghidra_scripts'/exporter.SCRIPT),\
             patch.object(exporter,'execute',side_effect=fake_execute):
            result=exporter.export_one('known',folder,'Ghidra','cache',sha,[0x100],progress=lambda text:None)
        return result,calls

    def test_failed_partial_is_archived_and_reexported(self):
        with tempfile.TemporaryDirectory() as root:
            project,folder,sha,record=self._setup(root,partial=True)
            result,calls=self._run(project,folder,sha,record)
            self.assertEqual(result['count'],1)
            self.assertEqual(len(calls),1)
            backup=folder/'interrupted_or_old_v1510'/'experimental_provenance_v151_known.partial.jsonl'
            self.assertTrue(backup.exists())
            self.assertEqual(backup.read_text(),record)
            self.assertFalse((folder/'experimental_provenance_v151_known.partial.jsonl').exists())
            self.assertEqual(exporter.load_saved(folder,{'known_sha256':sha,'target_sha256':'2'*64})['known'][0x100]['rva'],'0x100')

    def test_old_complete_script_is_archived_and_reexported(self):
        with tempfile.TemporaryDirectory() as root:
            project,folder,sha,record=self._setup(root,with_old_cache=True)
            result,calls=self._run(project,folder,sha,record)
            self.assertEqual(result['mode'],'READONLY_GHIDRA_EXPORTED')
            self.assertEqual(len(calls),1)
            backup=folder/'interrupted_or_old_v1510'
            self.assertTrue((backup/'experimental_provenance_v151_known.jsonl').exists())
            self.assertTrue((backup/'experimental_provenance_v151_known.meta.json').exists())
            doc=json.loads((folder/'experimental_provenance_v151_known.meta.json').read_text())
            self.assertEqual(doc['script_sha256'],hashlib.sha256((Path(__file__).parent.parent/'ghidra_scripts'/exporter.SCRIPT).read_bytes()).hexdigest())

    def test_good_reexport_is_cache_hit(self):
        with tempfile.TemporaryDirectory() as root:
            project,folder,sha,record=self._setup(root)
            first,calls=self._run(project,folder,sha,record)
            self.assertEqual(len(calls),1)
            second,calls2=self._run(project,folder,sha,record)
            self.assertFalse(calls2)
            self.assertEqual(second['mode'],'SHA_VERIFIED_CACHE')

    def test_wrong_binary_metadata_is_never_reused(self):
        with tempfile.TemporaryDirectory() as root:
            project,folder,sha,record=self._setup(root,with_old_cache=True)
            meta=folder/'experimental_provenance_v151_known.meta.json'
            data=json.loads(meta.read_text());data['binary_sha256']='2'*64;meta.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError,'Stale/mismatched'):
                self._run(project,folder,sha,record)
            self.assertTrue(meta.exists())

    def test_existing_backups_not_overwritten(self):
        with tempfile.TemporaryDirectory() as root:
            project,folder,sha,record=self._setup(root,partial=True)
            backup=folder/'interrupted_or_old_v1510';backup.mkdir()
            original=backup/'experimental_provenance_v151_known.partial.jsonl';original.write_text('ORIGINAL')
            self._run(project,folder,sha,record)
            self.assertEqual(original.read_text(),'ORIGINAL')
            self.assertTrue((backup/'experimental_provenance_v151_known.partial.jsonl.1').is_file())


if __name__=='__main__':unittest.main()
