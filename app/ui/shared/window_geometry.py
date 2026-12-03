"""Pure window placement geometry."""
import os
import re

DEFAULT_SIZE=(1220,820)
MIN_SIZE=(720,480)

def parse_geometry(value):
    m=re.fullmatch(r'(\d{1,5})x(\d{1,5})\+(-?\d{1,7})\+(-?\d{1,7})',value or '')
    if m:
        rect=tuple(map(int,m.groups()))
        if min(rect[:2])>0:return rect
    return None

def format_geometry(rect):
    w,h,x,y=rect
    return f'{w}x{h}+{x}+{y}'

def fit_window(rect,areas):
    areas=[a for a in areas if a[2]>a[0] and a[3]>a[1]] or [(0,0,1280,900)]
    def overlap(a):
        w,h,x,y=rect;l,t,r,b=a
        return max(0,min(r,x+w)-max(l,x))*max(0,min(b,y+h)-max(t,y))
    visible=rect is not None and max(map(overlap,areas))>0
    l,t,r,b=max(areas,key=overlap) if visible else areas[0]
    w,h=rect[:2] if rect else DEFAULT_SIZE
    w=min(max(w,MIN_SIZE[0]),max(1,r-l-16));h=min(max(h,MIN_SIZE[1]),max(1,b-t-48))
    if visible:
        x=min(max(rect[2],l),max(l,r-w-16));y=min(max(rect[3],t),max(t,b-h-48))
    else:
        x=l+max(0,(r-l-w-16)//2);y=t+max(0,(b-t-h-48)//2)
    return w,h,x,y


def centered_rect(size, parent_rect, areas, *, monitor=False):
    """Choose the parent's monitor and clamp the dialog to its work area."""
    areas=[a for a in areas if a[2]>a[0] and a[3]>a[1]] or [(0,0,1280,900)]
    pw,ph,px,py=parent_rect
    def overlap(a):
        l,t,r,b=a
        return max(0,min(r,px+pw)-max(l,px))*max(0,min(b,py+ph)-max(t,py))
    l,t,r,b=max(areas,key=overlap)
    w=min(max(1,size[0]),max(1,r-l-16))
    h=min(max(1,size[1]),max(1,b-t-48))
    if monitor or overlap((l,t,r,b))==0:
        x=l+(r-l-w-16)//2;y=t+(b-t-h-48)//2
    else:
        x=px+(pw-w)//2;y=py+(ph-h)//2
    return w,h,max(l,min(x,r-w-16)),max(t,min(y,b-h-48))
