"""Pure table sorting and TSV serialization."""
import csv
import io
import os
import re
from decimal import Decimal, InvalidOperation


def sort_key(value):
    text = str(value).strip().replace('−', '-')
    if text.casefold() in ('', '—', '–', '-', 'none', 'n/a', 'null'):
        return (2, '')
    if re.fullmatch(r'[+-]?0x[0-9a-f]+', text, re.I):
        return (0, Decimal(int(text, 16)))
    if re.fullmatch(r'[+-]?(?:\d+(?:[.,]\d*)?|[.,]\d+)(?:[eE][+-]?\d+)?%?', text):
        try:
            return (0, Decimal(text.rstrip('%').replace(',', '.')))
        except InvalidOperation:
            pass
    return (1, text.casefold())


def tsv(rows):
    out=io.StringIO(newline='')
    csv.writer(out,delimiter='\t',lineterminator='\n').writerows(rows)
    return out.getvalue().rstrip('\n')
