"""Source-tree CLI entry point; preserves the caller's working directory."""
import sys
from app.cli import main

def configure_streams():
    for stream in (sys.stdout, sys.stderr):
        if stream is not None and not stream.isatty() and hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")

if __name__ == '__main__':
    configure_streams()
    raise SystemExit(main())
