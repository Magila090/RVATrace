from app.ui.qt_results_tools import page_status, EMPTY_PAIR_TITLE, EMPTY_PAIR_SUMMARY
from app.ui.qt_diagnostic_tools import scan


def test_common_status():
    assert page_status(False, 0) == 'Одна пара DLL · Доступно отчётов: 0'
    assert page_status(True, 66) == 'Две пары DLL · Доступно отчётов: 66'
    assert page_status(False, 28, diagnostics=True) == 'Одна пара DLL · Доступно действий: 28'
    assert page_status(True, 1, diagnostics=True) == 'Две пары DLL · Доступно действий: 1'


def test_no_folder_diagnostics(tmp_path):
    root, data = scan(None, None, ({}, {}, tmp_path, {}, False))
    assert root is None and data[0][2:4] == (EMPTY_PAIR_TITLE, EMPTY_PAIR_SUMMARY)
    root, data = scan(None, None, ({}, {}, tmp_path, {}, True))
    assert root is None and [r[2] for r in data] == ['steamclient','steamui']
    assert all(r[3] == EMPTY_PAIR_SUMMARY for r in data)
