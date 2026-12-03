"""v0.15.9.1: wrapper-first sparse vtables, full source runs, no 512-ref cap."""
import csv
import hashlib
import json
import struct
import unittest
from pathlib import Path

from app.core.cache_engine import sha256
from app.analysis.interface_toml import (_candidate_table_bases, _read_source_slots,
    _structural_table_hints, parse_template, build_plan, save_toml, _pe_sections)
from app.core.pe_validation import PEImage
from tests_v159 import InterfaceExportTests, IMG, GENERIC_OFFSETS


class SparseTableRegression(InterfaceExportTests):
    """The 1-method interface must NOT rely on VT matches for neighbors."""
    def setUp(self):
        super().setUp()
        # Grow the RemoteStorage table from nine pointer slots to 55; no VT
        # matches exist anywhere in this table, only a paired regular RVA for
        # the one named method FileExists. All RVA values are synthetic.
        for file,table in [(self.known,0x4000),(self.target,0x4400)]:
            data=bytearray(file.read_bytes())
            for i in range(9,55):
                offset=0x2000+(table-0x3000)+i*8
                struct.pack_into('<Q',data,offset,IMG+GENERIC_OFFSETS['IClientRemoteStorage']+i*8)
            file.write_bytes(data)
        oldmd5=hashlib.md5(self.known.read_bytes()).hexdigest()
        newmd5=hashlib.md5(self.target.read_bytes()).hexdigest()
        with self.vt.open(encoding='utf-8-sig',newline='') as f:
            rows=list(csv.DictReader(f))
        fields=list(rows[0])
        # Precisely remove all RemoteStorage exact VT anchors.
        rows=[r for r in rows if not (0x1A00<=int(r['source_rva'],16)<=0x1C00)]
        for r in rows:
            r['source_md5']=oldmd5;r['target_md5']=newmd5
        with self.vt.open('w',encoding='utf-8-sig',newline='') as f:
            w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows(rows)
        self.update_summary()
        matching=self.out/'matching_review.json'
        doc=json.loads(matching.read_text(encoding='utf8'))
        doc['pair_identity']={'known_sha256':sha256(self.known),'target_sha256':sha256(self.target)}
        matching.write_text(json.dumps(doc),encoding='utf8')

    def test_one_wrapper_locates_full_55_slot_table(self):
        old=PEImage(self.known);sections=_pe_sections(old)
        parsed=parse_template(self.template)
        remote=next(x for x in parsed if x['name']=='IClientRemoteStorage')
        slots,errors=_read_source_slots(remote,old,8,[x for x in sections if x['executable']])
        self.assertFalse(errors)
        self.assertEqual(len(slots),55)
        plan=build_plan(self.known,self.target,self.regular,self.template,self.out)
        self.assertEqual(plan['summary']['resolved_tables'],3)
        self.assertTrue(plan['summary']['safe_to_write'])
        rr=next(x for x in plan['interfaces'] if x['name']=='IClientRemoteStorage')
        self.assertEqual(rr['target_vtable_rva'],'0x4400')
        self.assertEqual(rr['method_rows'][0]['target_wrapper_rva'],'0x1200')
        self.assertEqual(rr['independent_anchor_functions'],1)
        self.assertEqual(rr['source_contiguous_slots'],55)
        self.assertTrue(any('структурная гипотеза' in x for x in rr['warnings']))

    def test_sparse_clone_table_stays_ambiguous(self):
        data=bytearray(self.target.read_bytes())
        source_offset=0x2000+(0x4400-0x3000)
        clone_offset=0x2000+(0x4800-0x3000)
        data[clone_offset:clone_offset+55*8]=data[source_offset:source_offset+55*8]
        self.target.write_bytes(data)
        self.update_summary()
        with self.vt.open(encoding='utf-8-sig',newline='') as f:
            rows=list(csv.DictReader(f))
        newmd5=hashlib.md5(self.target.read_bytes()).hexdigest()
        for r in rows:r['target_md5']=newmd5
        with self.vt.open('w',encoding='utf-8-sig',newline='') as f:
            w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
        matching=self.out/'matching_review.json'
        d=json.loads(matching.read_text(encoding='utf8'))
        d['pair_identity']['target_sha256']=sha256(self.target)
        matching.write_text(json.dumps(d),encoding='utf8')
        plan=build_plan(self.known,self.target,self.regular,self.template,self.out)
        group=next(x for x in plan['interfaces'] if x['name']=='IClientRemoteStorage')
        self.assertEqual(group['status'],'AMBIGUOUS_SPARSE_VTABLE_BASE')
        self.assertFalse(plan['summary']['safe_to_write'])
        with self.assertRaises(ValueError):save_toml(plan,self.root/'bad.toml',approved=True)

    def test_short_pointer_run_does_not_prove_single_method_interface(self):
        data=bytearray(self.known.read_bytes())
        start=0x2000+(0x4000-0x3000)+9*8
        data[start:start+(55-9)*8]=b'\0'*((55-9)*8)
        self.known.write_bytes(data)
        self.update_summary()
        with self.vt.open(encoding='utf-8-sig',newline='') as f:
            rows=list(csv.DictReader(f))
        oldmd5=hashlib.md5(self.known.read_bytes()).hexdigest()
        for r in rows:r['source_md5']=oldmd5
        with self.vt.open('w',encoding='utf-8-sig',newline='') as f:
            w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
        matching=self.out/'matching_review.json'
        d=json.loads(matching.read_text(encoding='utf8'))
        d['pair_identity']['known_sha256']=sha256(self.known)
        matching.write_text(json.dumps(d),encoding='utf8')
        plan=build_plan(self.known,self.target,self.regular,self.template,self.out)
        remote=next(x for x in plan['interfaces'] if x['name']=='IClientRemoteStorage')
        self.assertEqual(remote['status'],'NOT_ENOUGH_CONSISTENT_VTABLE_ANCHORS')
        self.assertFalse(plan['summary']['safe_to_write'])


class CandidateSearchRegression(unittest.TestCase):
    def test_more_than_512_pointer_refs_do_not_raise_or_truncate(self):
        class Fake:
            image_base=0x180000000
            data=(image_base+0x1200).to_bytes(8,'little')*650
        sec={'rva':0x3000,'rawptr':0,'rawsize':5200}
        values=_candidate_table_bases(Fake(),0,0x1200,8,[sec])
        self.assertEqual(len(values),650)
        self.assertEqual(values[0],0x3000)
        self.assertEqual(values[-1],0x3000+649*8)

    def test_structural_hint_is_sha_pair_bound(self):
        folder=Path('/mnt/data/inspect_159_181531')
        template=Path('/mnt/data/86112382982fa855086f566b2fb8343290e798849029337dcfeecba0d5051b5e (1)(2).toml')
        if not (folder/'table_structures.json').exists() or not template.exists():
            self.skipTest('real uploaded report and template are unavailable')
        interface=next(x for x in parse_template(template) if x['name']=='IClientRemoteStorage')
        pair=json.loads((folder/'matching_review.json').read_text())['pair_identity']
        hints=_structural_table_hints(folder,pair,interface)
        self.assertIn(0x12A5720,hints)
        self.assertEqual(hints[0x12A5720]['span_bytes'],0x170)
        wrong={**pair,'target_sha256':'0'*64}
        self.assertEqual(_structural_table_hints(folder,wrong,interface),{})

if __name__=='__main__':unittest.main()
