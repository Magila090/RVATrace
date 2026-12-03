import csv
import json
import tempfile
from pathlib import Path
from app.core.reference_audit import parse_reference, build_reference_audit


def run():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        src = root/'known.toml'
        src.write_text('''[0x11111111]
name = "Alpha"
rva = "0x1000"
sig = "48 89 ??"

[0x22222222]
name = "Alias"
rva = "0x1000"
sig = "48 89 ??"

[0x33333333]
name = "Other"
rva = "0x2000"
sig = "FF 01"

[0x44444444]
name = "Absent"
rva = "0x3000"
sig = "FF 02"
''', encoding='utf-8')
        refs = parse_reference(src)
        assert len(refs) == 4 and refs[0]['signature_wildcards'] == 1
        results = root/'bsim.json'
        results.write_text(json.dumps({'status': 'ok', 'functions': [
          {'rva':'0xAA','matches':[{'reference_address':'0x138001000', 'similarity':1.0, 'confidence':50.0, 'reference_executable':'test.dll', 'reference_md5':'abc'}]},
          {'rva':'0xBB','matches':[{'reference_address':'0x138002000', 'similarity':0.9, 'confidence':10.0, 'reference_executable':'test.dll', 'reference_md5':'abc'}]},
          {'rva':'0xCC','matches':[{'reference_address':'0x138002000', 'similarity':0.9, 'confidence':10.0, 'reference_executable':'test.dll', 'reference_md5':'abc'}]},
        ]}), encoding='utf-8')
        s=build_reference_audit(results, src, root/'result')
        assert s['reference_entries'] == 4
        assert s['reference_unique_rvas'] == 3
        assert s['reference_alias_groups'] == 1
        assert s['bsim_hit_entries'] == 3
        assert s['bsim_no_hit_entries'] == 1
        assert s['reference_image_base'] == '0x138000000'
        with (root/'result'/'toml_audit.csv').open(encoding='utf-8-sig', newline='') as f:
            rows=list(csv.DictReader(f))
        assert len(rows) == 4
        assert rows[0]['shared_reference_rva']=='True'
        assert rows[0]['aliases']=='Alias'
        assert rows[1]['bsim_hit_count']==rows[0]['bsim_hit_count']=='1'
        assert rows[2]['status']=='AMBIGUOUS_EQUAL_SCORES'
        assert rows[3]['status']=='NO_BSIM_HIT'
        # The extra file must list target candidate RVA, not the known reference RVA.
        with (root/'result'/'rva_candidates_review.csv').open(encoding='utf-8-sig', newline='') as f:
            cr=list(csv.DictReader(f))
        assert len(cr) == 4  # Alias is repeated; missing entry has no candidate
        assert cr[0]['target_rva'] == '0xAA'
        assert cr[1]['target_rva'] == '0xAA'
        assert {x['target_rva'] for x in cr[2:]} == {'0xBB', '0xCC'}
        with (root/'result'/'rva_top_review.csv').open(encoding='utf-8-sig', newline='') as f:
            tr=list(csv.DictReader(f))
        assert len(tr) == 4
        assert tr[0]['top_candidate_rva'] == '0xAA'
        assert tr[2]['top_candidate_rva'] == ''  # tied candidates: do not auto-pick
        assert tr[3]['top_candidate_rva'] == ''  # missing candidate
        assert all(x['review_required'] == 'YES' for x in cr)
        # Identity safety: two executables may have the SAME function address.
        strict = root/'strict.json'
        strict.write_text(json.dumps({'status':'ok', 'functions': [
            {'rva':'0xAA', 'matches': [
                {'reference_address':'0x138001000', 'similarity':1.0, 'confidence':50,
                 'reference_md5':'b'*32, 'reference_executable':'wrong.dll'},
                {'reference_address':'0x138001000', 'similarity':0.92, 'confidence':23,
                 'reference_md5':'a'*32, 'reference_executable':'known.dll'}]},
        ]}), encoding='utf-8')
        safe = build_reference_audit(strict, src, root/'strict_out',
                                     expected_reference_md5='a'*32)
        assert safe['reference_md5_checked'] is True
        assert safe['reference_md5_filtered_hits'] == 1
        with (root/'strict_out'/'rva_candidates_review.csv').open(encoding='utf-8-sig', newline='') as fp:
            safe_rows = list(csv.DictReader(fp))
        assert len(safe_rows) == 2 and all(float(r['similarity']) == 0.92 for r in safe_rows)
        try:
            build_reference_audit(strict, src, root/'invalid_out', expected_reference_md5='c'*32)
        except ValueError as error:
            assert 'MD5' in str(error)
        else:
            raise AssertionError('Wrong binary MD5 must be rejected')
        try:
            src.write_text('[x]\nname="Bad"\nrva="0x40"\nsig="GG"\n',encoding='utf-8')
            parse_reference(src)
            raise AssertionError('bad signature was not rejected')
        except ValueError:
            pass
        print('PASS: parsing, aliases, ambiguous/missing, candidate RVA output, signature checks')


if __name__=='__main__':
    run()
