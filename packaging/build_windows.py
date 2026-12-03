"""Build a clean portable Windows folder without touching user data or old releases."""
import hashlib
import importlib.metadata
import json
from pathlib import Path
import shutil
import ssl
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from app.version import APP_VERSION


def sha256(path):
    with Path(path).open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def copy_editable_resources(source, bundle):
    for name in ('ghidra_scripts', 'configs'):
        shutil.copytree(source / name, bundle / name)
    q = source / 'app/ui/qt_ui'
    dest = bundle / 'resources/qt_ui'
    dest.mkdir(parents=True)
    for name in ('branding', 'icons', 'icons_dark'):
        shutil.copytree(q / name, dest / name)
    for name in ('catalog.json', 'style.qss'):
        shutil.copy2(q / name, dest / name)
    shutil.copytree(source / 'docs', bundle / 'docs', ignore=shutil.ignore_patterns('README.txt'))
    shutil.copy2(source / 'docs/README.txt', bundle / 'README.txt')
    for name in ('dependencies/ghidra','dependencies/jdk','reference/dll','reference/toml/client','reference/toml/ui','reference/toml/ipc'):
        src, dst = source / name, bundle / name
        if src.is_dir():
            shutil.copytree(src, dst, dirs_exist_ok=True, ignore=shutil.ignore_patterns('.gitkeep'))
        else:
            dst.mkdir(parents=True, exist_ok=True)



LICENSE_PACKAGES = ('PySide6-Essentials', 'shiboken6', 'PyInstaller', 'pyinstaller-hooks-contrib')


def collect_licenses(bundle, *, distribution=importlib.metadata.distribution, python_home=None):
    """Preserve license texts from the actual build environment; no network access.

    This is an inventory, not a declaration of redistribution compliance.
    """
    dest = bundle / 'docs/licenses/collected'
    dest.mkdir(parents=True, exist_ok=True)
    report = {'python': sys.version.split()[0], 'python_ssl_version': ssl.OPENSSL_VERSION,
              'packages': {}, 'warnings': []}
    def record_warning(message):
        report['warnings'].append(message)
        print('License inventory: ' + message, flush=True)
    home = Path(python_home if python_home is not None else sys.base_prefix)
    py_docs = []
    for name in ('LICENSE.txt', 'LICENSE', 'LICENSE.md', 'NOTICE.txt', 'NOTICE'):
        src = home / name
        if src.is_file():
            target = dest / 'Python' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, target)
            py_docs.append(target.relative_to(dest).as_posix())
    report['python_license_files'] = py_docs
    if not py_docs:
        record_warning('Python license files not found; supply original Windows distribution notices manually.')
    for name in LICENSE_PACKAGES:
        try:
            dist = distribution(name)
        except importlib.metadata.PackageNotFoundError:
            record_warning(f'{name}: distribution metadata not found')
            continue
        files = []
        for entry in dist.files or []:
            rel = Path(str(entry))
            if rel.is_absolute() or '..' in rel.parts or rel.drive:
                continue
            parts = [x.lower() for x in rel.parts]
            leaf = rel.name.lower()
            # Keep original hierarchy; license directories can hold SPDX-named files.
            license_dir = any(x in ('licenses', 'license', 'legal') for x in parts[:-1])
            named = leaf.startswith(('license', 'licence', 'copying', 'notice', 'copyright', 'third_party', 'third-party', 'credits'))
            if not (license_dir or named) or rel.suffix.lower() not in ('', '.txt', '.md', '.rst', '.html', '.htm'):
                continue
            src = Path(dist.locate_file(entry))
            if not src.is_file():
                continue
            target = dest / name / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, target)
            files.append(target.relative_to(dest).as_posix())
        report['packages'][name] = {'version': dist.version, 'files': sorted(set(files))}
        if not files:
            record_warning(f'{name}: no original license files found in installed distribution; obtain upstream notices manually.')
    # Never use host absolute paths in public inventory. SSL version is the
    # build interpreter's value, not verification of every Qt-linked DLL.
    report['note'] = 'Collected texts only. Check corresponding source, Qt third-party notices, runtime DLL origins and redistribution rights separately.'
    (dest / 'inventory.json').write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    return report

def pe_subsystem(path):
    with Path(path).open('rb') as f:
        if f.read(2) != b'MZ': raise ValueError(f'Not a Windows PE: {path}')
        f.seek(0x3c); offset = struct.unpack('<I', f.read(4))[0]
        f.seek(offset)
        if f.read(4) != b'PE\0\0': raise ValueError(f'Invalid PE: {path}')
        f.seek(offset + 24 + 68)
        return struct.unpack('<H', f.read(2))[0]


def validate_bundle(bundle, source):
    for name, subsystem in [('RVATrace.exe', 2), ('RVATrace-CLI.exe', 3)]:
        if pe_subsystem(bundle / name) != subsystem:
            raise RuntimeError(f'Wrong Windows subsystem: {name}')
    if not (bundle / '_internal').is_dir(): raise RuntimeError('Missing shared _internal')
    for path in (source / 'ghidra_scripts').iterdir():
        if path.is_file() and sha256(path) != sha256(bundle / 'ghidra_scripts' / path.name):
            raise RuntimeError(f'Ghidra script changed: {path.name}')
    # Windowed bootloader: initialize Qt, parse both styles and render an SVG.
    # This is not a full GUI or Ghidra analysis test.
    with tempfile.TemporaryDirectory(prefix='rvatrace-gui-check-') as cwd:
        p = subprocess.run([str(bundle/'RVATrace.exe'), '--packaging-smoke-test'], cwd=cwd, timeout=60)
        if p.returncode:
            log = bundle/'startup_error.log'
            raise RuntimeError('GUI startup smoke failed: ' + (log.read_text(encoding='utf-8') if log.exists() else str(p.returncode)))
    cli = str(bundle / 'RVATrace-CLI.exe')
    # Check real frozen process and JSON while running outside the application folder.
    with tempfile.TemporaryDirectory(prefix='rvatrace-check-') as cwd:
        for args, expected in [(['--version', '--json'], 0), (['analyze', '--json'], 2),
                               (['analyze', '--list-algorithms', '--json'], 0)]:
            p = subprocess.run([cli, *args], cwd=cwd, capture_output=True, encoding='utf-8', timeout=60)
            if p.returncode != expected: raise RuntimeError(f'CLI smoke failed: {args}\n{p.stderr}\n{p.stdout}')
            events = [json.loads(line) for line in p.stdout.splitlines()]
            if not events or events[-1]['event'] != 'completed' or events[-1]['exit_code'] != expected:
                raise RuntimeError(f'Invalid CLI JSON: {args}')
            if '--version' in args and events[0]['version'] != APP_VERSION:
                raise RuntimeError('Wrong embedded version')


def main():
    if sys.platform != 'win32' or struct.calcsize('P') != 8 or sys.version_info < (3, 11):
        raise SystemExit('Build requires 64-bit Windows Python 3.11 or newer.')
    target = ROOT / 'dist/RVATrace'
    if target.exists():
        raise SystemExit(f'Output already exists: {target}. Rename or move it first; no files were deleted.')
    # Unique staging directory: a failed build never overwrites a previous release.
    stage_root = ROOT / '.build'
    stage_root.mkdir(exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix='win-', dir=stage_root))
    print(f'Build staging: {stage}', flush=True)
    subprocess.run([sys.executable, '-m', 'PyInstaller', '--noconfirm', '--clean',
        '--distpath', str(stage / 'dist'), '--workpath', str(stage / 'work'),
        str(ROOT / 'packaging/RVATrace.spec')], cwd=ROOT, check=True)
    bundle = stage / 'dist/RVATrace'
    copy_editable_resources(ROOT, bundle)
    collect_licenses(bundle)
    validate_bundle(bundle, ROOT)
    info = {'version': APP_VERSION, 'python': sys.version, 'platform': sys.platform,
        'dependencies': {k:importlib.metadata.version(k) for k in ('PyInstaller','PySide6-Essentials','shiboken6','pyinstaller-hooks-contrib')},
        'sha256': {p.relative_to(bundle).as_posix(): sha256(p) for p in sorted(bundle.rglob('*')) if p.is_file()}}
    (bundle / 'docs/build_manifest.json').write_text(json.dumps(info, indent=2), encoding='utf-8')
    target.parent.mkdir(exist_ok=True)
    if target.exists(): raise RuntimeError('Output appeared during build; not overwriting it.')
    bundle.rename(target)
    print(f'Portable folder: {target}', flush=True)
    print(f'Build intermediates and PyInstaller warnings: {stage}', flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
