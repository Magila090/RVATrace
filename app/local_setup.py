"""Conventional local dependencies and hash-named reference files; no downloads."""
from pathlib import Path
import hashlib
import os
from app.paths import application_root

ROLES = {'steamclient': ('steamclient64.dll', 'client'), 'steamui': ('SteamUI.dll', 'ui')}


def bundled_ghidra(root=None):
    p = Path(root or application_root()) / 'dependencies/ghidra'
    if any((p/'support'/name).is_file() for name in ('analyzeHeadless.bat', 'analyzeHeadless')):
        return p
    return None


def bundled_jdk(root=None):
    p = Path(root or application_root()) / 'dependencies/jdk'
    for suffix in ('.exe', ''):
        if all((p/'bin'/(name+suffix)).is_file() for name in ('java','javac')):
            return p
    return None


def local_reference(slot, root=None):
    """Only a complete, unambiguous pair named by the actual binary SHA-256."""
    root = Path(root or application_root())
    name, directory = ROLES[slot]
    dll = root/'reference/dll'/name
    try:
        if not dll.is_file(): return {}
        with dll.open('rb') as f: digest = hashlib.file_digest(f, 'sha256').hexdigest()
        toml = root/'reference/toml'/directory/(digest+'.toml')
        if not toml.is_file(): return {}
        result = {'known': dll, 'toml': toml}
        ipc = root/'reference/toml/ipc'/(digest+'.toml')
        if ipc.is_file(): result['interface_toml'] = ipc
        return result
    except OSError:
        return {}


def gui_defaults(defaults, root=None):
    root = Path(root or application_root())
    result = dict(defaults)
    ghidra = bundled_ghidra(root)
    if ghidra and not result.get('ghidra'):
        result['ghidra'] = './'+ghidra.relative_to(root).as_posix()
    for slot in ROLES:
        for key, path in local_reference(slot, root).items():
            result[slot+'.'+key] = './'+path.relative_to(root).as_posix()
    return result


def startup_defaults(defaults, settings_file, root=None):
    # Never mix one member of a saved pair with a different discovered pair.
    # Existing settings (including intentionally blank values) are authoritative.
    return dict(defaults) if Path(settings_file).exists() else gui_defaults(defaults, root)


def ghidra_environment(cmd, environ, root=None):
    """Use bundled JDK only for a bundled Ghidra command. Never mutate os.environ."""
    ghidra, jdk = bundled_ghidra(root), bundled_jdk(root)
    if not ghidra or not jdk or not cmd: return environ
    try:
        executable = Path(cmd[0]).resolve()
        if not executable.is_relative_to((ghidra/'support').resolve()): return environ
    except (OSError, ValueError): return environ
    env = dict(environ)
    path_key = next((k for k in env if k.upper() == 'PATH'), 'PATH')
    for k in list(env):
        if k.upper() == 'JAVA_HOME': del env[k]
    env['JAVA_HOME'] = str(jdk.resolve())
    env[path_key] = str((jdk/'bin').resolve()) + os.pathsep + env.get(path_key,'')
    return env
