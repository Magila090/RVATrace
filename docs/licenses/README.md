# Licenses and notices / Лицензии сторонних компонентов

В этой папке находятся общие тексты лицензий и оригинальные уведомления из среды сборки. Тексты лицензий не менялись. Общие тексты GPL-2, GPL-3, LGPL-3 и Apache-2.0 не являются лицензией самой RVATrace и не заменяют уведомления конкретных компонентов.

- `collected/Python/` — оригинальные документы установленного CPython, если найдены.
- `collected/PySide6-Essentials/`, `collected/shiboken6/`, `collected/PyInstaller/`, `collected/pyinstaller-hooks-contrib/` — документы соответствующих установленных пакетов, с исходной структурой.
- `collected/inventory.json` — версии, список скопированных файлов, предупреждения. Этот файл создаётся при сборке, а не хранится в исходниках.
- Оригинальные лицензии Ghidra и JDK остаются в `../../dependencies/ghidra/` и `../../dependencies/jdk/`, если они включены в поставку.

Перечень условий, сведения о доступности исходников и правила замены библиотек: [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md). Перечень скопированных текстов не подтверждает полное выполнение всех лицензионных условий. Распространитель должен отдельно проверить соответствующие исходники, дополнительные уведомления и право распространения бинарных компонентов.

English: This directory contains unmodified general license texts and, in built distributions, original notices collected from installed packages. The inventory is not a compliance certificate. See the accompanying third-party notices and the licenses supplied with each dependency.
