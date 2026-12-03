from pathlib import Path
import re
from tests_packaging_v2700 import build, ROOT
from app.core.pipeline_control import OPTIONS


def test_readmes_and_docs_are_separated(tmp_path):
    dest=tmp_path/'release';dest.mkdir()
    build.copy_editable_resources(ROOT,dest)
    assert (dest/'README.txt').read_bytes()==(ROOT/'docs/README.txt').read_bytes()
    assert (dest/'README.txt').read_bytes()!=(ROOT/'README.txt').read_bytes()
    assert not (dest/'README_RU.txt').exists()
    assert not (dest/'docs/README.txt').exists()
    assert not (dest/'developer_docs').exists()
    assert not list(dest.rglob('tests_*.py'))
    assert not list(dest.rglob('PROJECT_HANDOFF.md'))
    assert not list(dest.rglob('BUILD_GUIDE.md'))
    assert (ROOT/'developer_docs/ARCHITECTURE.md').is_file()
    assert (ROOT/'developer_docs/SOURCE_MAP.md').is_file()


def test_all_algorithm_keys_are_documented():
    text=(ROOT/'docs/ALGORITHMS.md').read_text(encoding='utf-8')
    for key in OPTIONS:
        assert f'`{key}`' in text


def test_user_cli_uses_exe_not_source():
    text=(ROOT/'docs/CLI_GUIDE.md').read_text(encoding='utf-8')
    assert 'RVATrace-CLI.exe analyze' in text
    assert 'run_cli.bat' not in text and 'rvatrace_cli.py' not in text


def test_documentation_index_links():
    for path in (ROOT/'docs/README.md', ROOT/'developer_docs/README.md'):
        for link in re.findall(r'\]\(([^)]+)\)',path.read_text(encoding='utf-8')):
            assert (path.parent/link).exists(), link
