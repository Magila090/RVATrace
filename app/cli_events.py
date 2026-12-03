"""Versioned JSON Lines protocol. Only this writer owns machine stdout."""
import json
from app.version import APP_VERSION

SCHEMA_VERSION = 1

class EventWriter:
    def __init__(self, stream):
        self.stream = stream
        self.sequence = 0

    def __call__(self, event, **data):
        self.sequence += 1
        record = dict(schema_version=SCHEMA_VERSION, sequence=self.sequence,
                      event=event, **data)
        # ASCII escaping keeps the protocol valid UTF-8 even on Windows legacy consoles.
        self.stream.write(json.dumps(record, ensure_ascii=True, allow_nan=False)+'\n')
        self.stream.flush()

    def finish(self, code):
        status = {0:'success', 2:'invalid_parameters', 3:'invalid_input',
                  4:'partial', 5:'export_error', 6:'cache_error', 130:'cancelled'}.get(code,'error')
        self('completed', status=status, exit_code=code, version=APP_VERSION)
