"""Automatic output placement; the original plan exporters remain unchanged."""
import os
import re
import shutil
import tempfile
from pathlib import Path


def destination(root, slot, fmt, target_hash, distinguish=False):
    if not re.fullmatch(r'[0-9a-fA-F]{64}', target_hash):
        raise ValueError('Некорректная SHA-256 новой DLL')
    if slot not in ('single', 'steamclient', 'steamui') or fmt not in ('functions', 'interfaces'):
        raise ValueError('Неизвестный формат или пара DLL')
    root = Path(root).resolve(strict=True)
    folder = root/'pattern'
    if fmt == 'interfaces':
        folder /= 'ipc'
    # Never follow a user-created symlink/junction outside the selected run.
    if folder.resolve() != folder:
        raise ValueError('Папка pattern/ipc перенаправлена: '+str(folder))
    name = (slot+'_' if distinguish and slot != 'single' else '') + target_hash.lower()
    return folder/(name+'.toml')


def output_files(dest):
    dest = Path(dest)
    return dest, dest.with_suffix('.export.json')


def validate_destination(dest, protected=()):
    dest = Path(dest)
    if dest.parent.resolve() != dest.parent:
        raise ValueError('Папка экспорта перенаправлена')
    paths = {Path(p).expanduser().resolve() for p in protected if p}
    for p in output_files(dest):
        if p.is_symlink() or p.resolve() in paths:
            raise ValueError('Нельзя перезаписать исходный файл или ссылку: '+str(p))
        if p.exists() and not p.is_file():
            raise ValueError('На месте файла экспорта находится каталог: '+str(p))
    return any(p.exists() for p in output_files(dest))


def save_pattern(plan, dest, save_plan, *, overwrite=False, protected=()):
    """Stage both outputs through the original validated exporter, then publish.

    Existing identical files are retained. Roll back ordinary publication errors;
    a sudden OS/process crash is not a two-file atomic transaction.
    """
    dest = Path(dest)
    protected = tuple(protected) + tuple(plan.get(k) for k in (
        'source_toml_path','regular_toml_path','interface_template_path',
        'known_dll_path','target_dll_path','vt_file_path'))
    if validate_destination(dest, protected) and not overwrite:
        raise FileExistsError('Файлы экспорта уже существуют; нужно подтверждение')
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.export-', dir=dest.parent) as tmp:
        tmp = Path(tmp)
        staged = tmp/dest.name
        result = save_plan(plan, str(staged), approved=True)
        final_files = output_files(dest)
        staged_files = output_files(staged)
        if not all(p.is_file() for p in staged_files):
            raise RuntimeError('Экспорт не создал TOML и JSON')
        if validate_destination(dest, protected) and not overwrite:
            raise FileExistsError('Файлы экспорта уже существуют; нужно подтверждение')
        changed = [(src, dst) for src, dst in zip(staged_files, final_files)
                   if not dst.exists() or src.read_bytes() != dst.read_bytes()]
        backups = {}
        for _, dst in changed:
            if dst.exists():
                backup = tmp/(dst.name+'.backup')
                shutil.copy2(dst, backup)
                backups[dst] = backup
        published = []
        try:
            for src, dst in changed:
                os.replace(src, dst)
                published.append(dst)
        except OSError:
            for dst in reversed(published):
                if dst in backups:
                    os.replace(backups[dst], dst)
                else:
                    dst.unlink()
            raise
        return {**result, 'toml':str(dest), 'audit':str(final_files[1]), 'unchanged':not changed}
