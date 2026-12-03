"""Explicit-template and resource regressions after the final cleanup."""
import json
from pathlib import Path
import pytest
from app.reports.result_storage import historical_inputs
from app.ui.qt_theme_data import icon_dir, stylesheet

@pytest.mark.parametrize('configured_exists',[False,True])
def test_historical_missing_template_uses_only_configured_path(tmp_path,configured_exists):
    missing=tmp_path/'missing.toml'; configured=tmp_path/'configured.toml'
    (tmp_path/'analysis_summary.json').write_text(json.dumps({'known':{'sha256':'86112382982fa855086f566b2fb8343290e798849029337dcfeecba0d5051b5e'}}))
    (tmp_path/'interface_v159_review.json').write_text(json.dumps({'interface_template_path':str(missing)}))
    if configured_exists: configured.write_text('example')
    values=historical_inputs(tmp_path,{'interface_toml':str(configured) if configured_exists else ''})
    assert values['interface_toml']==str(configured if configured_exists else missing)
    assert Path(values['interface_toml']).is_file()==configured_exists
    missing.write_text('recorded')
    assert historical_inputs(tmp_path,{'interface_toml':str(configured)})['interface_toml']==str(missing)

def test_removed_resources_and_fallback():
    import app.analysis.interface_toml as interface
    from app.core import analyzer_app; from app.reports import result_storage
    assert not hasattr(interface,'default_template')
    assert not hasattr(interface,'BUNDLED_KNOWN_SHA')
    root=Path(interface.__file__).parent
    assert not (root/'interface_reference_86112382982f.toml').exists()
    for module in (analyzer_app, result_storage, interface):
        text=Path(module.__file__).read_text(encoding='utf8')
        assert 'default_template' not in text and 'BUNDLED_TEMPLATE' not in text
    for theme in ('light','dark'):
        assert not (icon_dir(theme)/'check.svg').exists()
        assert len(list(icon_dir(theme).glob('*.svg')))==16
        assert 'check.svg' not in stylesheet(theme)
