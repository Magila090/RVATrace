"""Reusable Qt widgets and layout helpers."""
import json
from pathlib import Path
from app.paths import qt_resource_dir

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QToolButton, QFrame, QRadioButton, QButtonGroup, QScrollArea, QSizePolicy,
    QStackedWidget)

BASE = qt_resource_dir()
CATALOG = json.loads((BASE / 'catalog.json').read_text(encoding='utf-8'))
ALIGN = Qt.AlignmentFlag
ROLE = Qt.ItemDataRole


def button(text, callback=None, role='', icon=None):
    b = QPushButton(text)
    if role: b.setProperty('role', role)
    if icon:
        from app.ui.qt_theme import refresh_button_icon
        b.setProperty('themeIcon',icon);refresh_button_icon(b)
    if callback: b.clicked.connect(callback)
    return b


def label(text, role='', wrap=False):
    x = QLabel(text)
    if role: x.setProperty('role', role)
    x.setWordWrap(wrap)
    return x


def column(parent=None, margin=0, spacing=10):
    lay = QVBoxLayout(parent)
    lay.setContentsMargins(margin, margin, margin, margin)
    lay.setSpacing(spacing)
    return lay


def row(*widgets, stretch=False):
    lay = QHBoxLayout(); lay.setSpacing(8)
    for w in widgets: lay.addWidget(w)
    if stretch: lay.addStretch()
    return lay


def card(title=None):
    w = QFrame(); w.setObjectName('card')
    lay = column(w, 14, 10)
    if title: lay.addWidget(label(title, 'section'))
    return w, lay


def scroll_page(minimum=690):
    s = QScrollArea(); s.setWidgetResizable(True); s.setFrameShape(QFrame.Shape.NoFrame)
    content = QWidget(); content.setObjectName('page'); content.setMinimumWidth(minimum)
    lay = column(content, 20, 14)
    s.setWidget(content)
    return s, lay




def mode_picker(on_change):
    w = QWidget(); lay = QHBoxLayout(w); lay.setContentsMargins(0,0,0,0); lay.setSpacing(20)
    a, b = QRadioButton('Одна DLL'), QRadioButton('Две DLL')
    group = QButtonGroup(w); group.addButton(a,0); group.addButton(b,1)
    a.setChecked(True); group.idClicked.connect(on_change)
    lay.addWidget(a); lay.addWidget(b); lay.addStretch()
    return w, group


class CurrentStack(QStackedWidget):
    def __init__(self):
        super().__init__(); self.currentChanged.connect(lambda _:self.updateGeometry())
    def sizeHint(self):
        child=self.currentWidget()
        return child.sizeHint() if child is not None else super().sizeHint()
    def minimumSizeHint(self):
        child=self.currentWidget()
        return child.minimumSizeHint() if child is not None else super().minimumSizeHint()




class Disclosure(QFrame):
    def __init__(self, title, content, count=None, opened=False):
        super().__init__(); self.setObjectName('disclosure')
        lay = column(self, 0, 0)
        self.header = QToolButton(); self.header.setObjectName('disclosureHeader')
        self.header.setText(title + (f'   ({count})' if count is not None else ''))
        self.header.setCheckable(True); self.header.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.header.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.content = content
        lay.addWidget(self.header); lay.addWidget(content)
        self.header.toggled.connect(self.set_open); self.header.setChecked(opened); self.set_open(opened)

    def set_open(self, opened):
        self.header.setArrowType(Qt.ArrowType.DownArrow if opened else Qt.ArrowType.RightArrow)
        self.content.setVisible(opened)
