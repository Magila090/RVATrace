"""Bounded external process execution with streaming logs and tree cleanup."""
import os,signal,subprocess,threading,queue,time,sys
from pathlib import Path
from app.core.analysis_control import checkpoint
from app.local_setup import ghidra_environment

_launch_lock = threading.Lock()


def external_environment(bundle, environ):
    """Remove only bundled PATH directories; keep the user's Java/Ghidra environment."""
    env = dict(environ)
    root = Path(bundle).resolve()
    def external(part):
        if not part:
            return True
        try:
            return not Path(part.strip('"')).resolve().is_relative_to(root)
        except (OSError, ValueError, RuntimeError):
            return True  # Preserve unrelated or inaccessible PATH entries.
    for key in list(env):
        if key.upper() == 'PATH':
            env[key] = os.pathsep.join(part for part in env[key].split(os.pathsep) if external(part))
    return env


def external_popen(cmd, **kwargs):
    # Windows PyInstaller changes the inherited DLL search directory. Reset it
    # only around external process creation, and restore it even if launch fails.
    original = kwargs.get('env')
    env = ghidra_environment(cmd, os.environ if original is None else original)
    if env is not os.environ or original is not None:
        kwargs['env'] = env
    if sys.platform != 'win32' or not getattr(sys, 'frozen', False):
        return subprocess.Popen(cmd, **kwargs)
    import ctypes
    bundle = str(sys._MEIPASS)
    kwargs['env'] = external_environment(bundle, kwargs.get('env') or os.environ)
    with _launch_lock:
        set_directory = ctypes.windll.kernel32.SetDllDirectoryW
        set_directory.argtypes = [ctypes.c_wchar_p]
        set_directory.restype = ctypes.c_int
        if not set_directory(None):
            raise OSError('Could not reset Windows DLL search directory')
        proc = None
        try:
            proc = subprocess.Popen(cmd, **kwargs)
            return proc
        finally:
            if not set_directory(bundle):
                if proc is not None:
                    stop_tree(proc)
                raise OSError('Could not restore bundled Windows DLL search directory')


def stop_tree(proc):
    if os.name=='nt':
        try:
            subprocess.run(['taskkill','/PID',str(proc.pid),'/T','/F'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15,creationflags=subprocess.CREATE_NO_WINDOW,check=False)
        except (OSError,subprocess.TimeoutExpired):pass
    else:
        try:os.killpg(proc.pid,signal.SIGKILL)
        except ProcessLookupError:pass
    if proc.poll() is None:proc.kill()
    proc.wait(timeout=15)

def stream_process(cmd,cwd,on_line,timeout=None):
    limit=float(os.environ.get('DLL_ANALYZER_PROCESS_TIMEOUT','14400')) if timeout is None else float(timeout)
    if not 0<limit<float('inf'):raise ValueError('Process timeout must be positive and finite')
    checkpoint()
    flags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0
    proc=external_popen([str(x) for x in cmd],cwd=str(cwd),stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding='utf-8',errors='replace',creationflags=flags,start_new_session=os.name!='nt')
    lines=queue.Queue()
    def read():
        try:
            for line in proc.stdout:lines.put(('line',line))
        except Exception as exc:lines.put(('error',exc))
        finally:
            proc.stdout.close();lines.put(('end',None))
    threading.Thread(target=read,daemon=True).start()
    deadline=time.monotonic()+limit
    try:
        while True:
            checkpoint()
            remaining=deadline-time.monotonic()
            if remaining<=0:raise subprocess.TimeoutExpired(cmd,limit)
            try:kind,value=lines.get(timeout=min(remaining,0.25))
            except queue.Empty:continue
            if kind=='line':on_line(value)
            elif kind=='error':raise value
            else:break
        while proc.poll() is None:
            checkpoint()
            remaining=deadline-time.monotonic()
            if remaining<=0:raise subprocess.TimeoutExpired(cmd,limit)
            try:proc.wait(timeout=min(remaining,0.25))
            except subprocess.TimeoutExpired:continue
        checkpoint()
        return proc.returncode
    except BaseException:
        stop_tree(proc);raise
