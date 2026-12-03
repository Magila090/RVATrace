from app.ui.shared.local_alignment_chart import Axis,parse_segments,signed_hex

def raw(a,b,d):
    return dict(first_source_rva=hex(a),last_source_rva=hex(b),delta=signed_hex(d),anchor_count=5,byte_anchors=3)


def test_parse_signed_and_all():
    data=[raw(i*100,i*100+50,i-400) for i in range(800)]
    segments=parse_segments(data+[{},raw(10,1,0)])
    assert len(segments)==800 and segments[0].delta==-400 and segments[-1].delta==399
    assert signed_hex(0)=='0x0' and signed_hex(-512)=='-0x200'
    assert parse_segments([dict(raw(1,2,1),delta='−0xA')])[0].delta==-10


def test_axis_pan_zoom_reverse():
    a=Axis(-100,100);assert a.fractions()==(0,1)
    a.zoom(.25);assert a.span==50 and a.start==-25
    a.scroll('moveto','0',reverse=True);assert a.start==50
    a.scroll('moveto','0.75',reverse=True);assert a.start==-100
    a.scroll('scroll','1','pages',reverse=True);assert a.start==-100
    a.reveal(90);assert a.start==50
    a.reset();assert a.fractions()==(0,1)
