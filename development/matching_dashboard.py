"""Matching report validation."""
from app.ui.shared.ui_catalog import report_name
from app.ui.shared.display_text import display_text
import json
from pathlib import Path


def load_matching(path):
    doc = json.loads(Path(path).read_text(encoding='utf-8'))
    if doc.get('schema') != 1 or not isinstance(doc.get('items'), list):
        raise ValueError('Ожидается matching_review.json из DLL Analyzer v0.9.4')
    return doc
