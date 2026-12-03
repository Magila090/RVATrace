import csv,io
from app.ui.shared.report_table_tools import sort_key,tsv

def test_signed_sort():
    vals=['0x100','-0x20','−0x2','0x2','0','—','0x10']
    assert sorted(vals,key=sort_key)==['-0x20','−0x2','0','0x2','0x10','0x100','—']
    assert sorted(['1.0','0.9','0.11','10','2'],key=sort_key)==['0.11','0.9','1.0','2','10']


def test_tsv_escaping():
    rows=[['a\tb','a\nb','"c"'],['','1','2']]
    assert list(csv.reader(io.StringIO(tsv(rows)),delimiter='\t'))==rows
