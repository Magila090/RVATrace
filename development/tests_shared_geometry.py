import pytest
from app.ui.shared.window_geometry import fit_window,parse_geometry,format_geometry

def test_geometry_negative_and_invalid():
    rect=(900,600,-1600,100)
    assert parse_geometry(format_geometry(rect))==rect
    for s in ('','bad','0x600+0+0','900x0+0+0','9999999x600+0+0'):
        assert parse_geometry(s) is None


def test_monitors_and_resolution():
    primary=(0,0,1920,1040);left=(-1920,0,0,1040)
    saved=(900,600,-1600,100)
    assert fit_window(saved,[primary,left])==saved
    w,h,x,y=fit_window(saved,[primary]);assert x>=0 and y>=0 and (w,h)==(900,600)
    w,h,x,y=fit_window((1920,1080,1700,900),[(0,0,1280,720)])
    assert x>=0 and y>=0 and x+w<=1280 and y+h<=720
    assert fit_window((800,500,100,100),[primary])==(800,500,100,100)
