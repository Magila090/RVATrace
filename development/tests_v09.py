"""Sixth regression suite: Version Tracking bridge and global conflict diagnostics."""
import csv
import json
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

from app.ghidra.vt_bridge import load_vt_csv, annotate_vt, annotate_global_conflicts, md5_file
from app.analysis.comparison_evidence import write_evidence


def fake_row(section, rva, cands, *, location='FUNCTION_START'):
    return dict(section=section, name=section, reference_rva=rva,
                signature_check='SIGNATURE_MATCH', location_status=location,
                source_owners=[{'rva': rva, 'offset': 0}],
                candidate_count=len(cands),
                candidates=[dict(target_function_rva=v, rank_position=i+1,
                                 rank_is_verified=False,
                                 code_evidence='NORMALIZED_SHAPE',
                                 context_anchor_agreements=0,context_anchor_tested=0,
                                 context_status='UNAVAILABLE',
                                 strings_shared=0,
                                 local_layout_supporting_anchors=0) for i,v in enumerate(cands)],
                status=('INTERIOR_NEEDS_ALIGNMENT' if location != 'FUNCTION_START' else
                        'AMBIGUOUS_REVIEW' if len(cands)>1 else 'UNIQUE_CANDIDATE_REVIEW'),
                top_vs_runner_up=[], warning='review', alias_names=[],
                top_candidate_has_competitors=False)


def write_vt(path, rows, source_md5, target_md5):
    fields=['source_md5', 'target_md5', 'correlator', 'source_rva', 'target_rva',
            'similarity', 'confidence']
    with open(path, 'w', encoding='utf-8-sig', newline='') as fp:
        w=csv.DictWriter(fp, fieldnames=fields)
        w.writeheader()
        for origin, dest, method in rows:
            w.writerow(dict(source_md5=source_md5,target_md5=target_md5,
                            correlator=method, source_rva=origin, target_rva=dest,
                            similarity='1',confidence='100'))


def run():
    with TemporaryDirectory() as td:
        root=Path(td)
        a=root/'known.dll'; b=root/'target.dll'
        a.write_bytes(b'known sample'); b.write_bytes(b'target sample')
        ha,hb=md5_file(a),md5_file(b)
        vt=root/'vt.csv'
        methods=['Exact Function Bytes Match','Exact Function Instructions Match']
        rows=[('0x100','0x210',methods[0]),('0x100','0x210',methods[1]),
              ('0x200','0x400',methods[0]), ('0x300','0x500',methods[0]),
              ('0x400','0x210',methods[0]), ('0x600','0x800',methods[0])]
        write_vt(vt,rows,ha,hb)
        mappings,metrics=load_vt_csv(vt,ha,hb)
        assert metrics['vt_rows']==6
        assert len(mappings[0x100][0x210])==2
        evidence={'evidence_schema':3, 'items':[
            fake_row('match','0x100',['0x210']),
            fake_row('miss','0x200',['0x410','0x400']),
            fake_row('outside','0x300',['0x530']),
            fake_row('collision','0x400',['0x210']),
            fake_row('interior','0x600',['0x800'],location='USER_INTERIOR_GHIDRA_START'),
            fake_row('alias','0x100',['0x210']),
            fake_row('not-covered','0x999',['0x990'])
            ], 'diagnostics':{}}
        result=annotate_global_conflicts(annotate_vt(evidence,mappings,metrics))
        byname={x['name']:x for x in result['items']}
        assert byname['match']['vt_status']=='AGREES_WITH_TOP_REVIEW'
        assert len(byname['match']['candidates'][0]['vt_methods'])==2
        assert byname['miss']['status']=='VT_DISAGREEMENT_REVIEW'
        assert byname['outside']['status']=='VT_CONFLICT_REVIEW'
        assert byname['interior']['status']=='INTERIOR_NEEDS_ALIGNMENT' or byname['interior']['vt_status']=='INTERIOR_OR_UNKNOWN_NOT_TRANSFERABLE'
        assert byname['not-covered']['vt_status']=='UNAVAILABLE'
        assert byname['alias']['top_claim_conflicts']==['0x400']
        assert byname['match']['top_claim_conflicts']==['0x400']
        assert byname['match']['status']=='GLOBAL_CONFLICT_REVIEW'
        output=root/'results'
        write_evidence(output/'report.json',output/'report.csv',result)
        assert (output/'candidate_comparison.csv').is_file()
        j=json.loads((output/'report.json').read_text(encoding='utf8'))
        assert j['evidence_schema']==4
        with (output/'candidate_comparison.csv').open(encoding='utf-8-sig') as fp:
            assert 'vt_methods' in csv.DictReader(fp).fieldnames
        for changed in [(hb,ha),('0'*32,hb)]:
            try:
                load_vt_csv(vt,*changed)
                raise AssertionError('MD5 mismatch was accepted')
            except ValueError as exc:
                assert 'MD5 mismatch' in str(exc)
        bad=root/'bad.csv'
        bad.write_text('source_rva,target_rva\n0x100,0x200\n',encoding='utf8')
        try:
            load_vt_csv(bad,ha,hb)
            raise AssertionError('Missing columns accepted')
        except ValueError as exc:
            assert 'columns' in str(exc)
        assert a.read_bytes()==b'known sample' and b.read_bytes()==b'target sample'
    print('PASS v0.9: VT CSV provenance, multiple correlators, disagreement, interior guard, aliases, top conflicts, report export')


if __name__=='__main__':run()
