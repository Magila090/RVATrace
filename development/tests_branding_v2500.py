from pathlib import Path
import subprocess, sys
from app.version import APP_NAME, APP_VERSION
from app.ui.qt_branding import ICON_PATH, BRANDING_DIR
from app.core.analyzer_app import APP_VERSION as ENGINE_VERSION


def test_public_identity():
    assert APP_NAME == 'RVATrace' and APP_VERSION == ENGINE_VERSION == '1.0.0'
    assert subprocess.check_output([sys.executable, '-m', 'app.core.analyzer_app', '--version'], text=True).strip() == 'RVATrace v1.0.0'


def test_packaged_branding_assets():
    import struct
    assert all((BRANDING_DIR / name).is_file() for name in ('logo_dark.png','logo_light.png','icon_dark.png','icon_light.png'))
    raw=ICON_PATH.read_bytes()
    assert struct.unpack_from('<HHH',raw)==(0,1,7)
    sizes=set()
    for i in range(7):
        w,h,_,_,_,_,length,offset=struct.unpack_from('<BBBBHHII',raw,6+16*i)
        sizes.add((w or 256,h or 256))
        assert 0 < length <= len(raw)-offset
    assert sizes == {(n,n) for n in (16,24,32,48,64,128,256)}


def test_cache_compatibility_marker():
    p=Path(__file__).resolve().parent.parent/'app/core/analyzer_app.py'
    assert "'app_version': '0.16.3'" in p.read_text(encoding='utf-8')


def test_c3_icon_transparent_png_frames():
    import struct
    import xml.etree.ElementTree as ET
    raw = ICON_PATH.read_bytes()
    for i in range(7):
        w, h, _, _, _, _, length, offset = struct.unpack_from('<BBBBHHII', raw, 6 + 16*i)
        png = raw[offset:offset+length]
        assert png[:8] == bytes.fromhex("89504e470d0a1a0a")
        assert struct.unpack_from('>II', png, 16) == (w or 256, h or 256)
        assert png[25] == 6  # RGBA
    svg = ET.parse(BRANDING_DIR / 'mark.svg').getroot()
    ns = {'s':'http://www.w3.org/2000/svg'}
    assert len(svg.findall('.//s:rect', ns)) == 6
    assert len(svg.findall('.//s:path', ns)) == 3
    assert not svg.findall('.//s:circle', ns)


def test_main_page_uses_public_name():
    import ast
    source = Path(__file__).resolve().parent.parent / 'app/ui/qt_main.py'
    tree = ast.parse(source.read_text(encoding='utf-8'))
    main = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == 'build_main')
    titles = [n for n in ast.walk(main) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == 'label' and len(n.args) >= 2 and isinstance(n.args[1], ast.Constant) and n.args[1].value == 'title']
    assert len(titles) == 1 and isinstance(titles[0].args[0], ast.Name) and titles[0].args[0].id == 'APP_NAME'
