# Сторонние компоненты / Third-party notices

RVATrace использует CPython, Qt, Qt for Python (PySide6, Shiboken6), PyInstaller и внешние инструменты Ghidra и JDK. Каждый компонент сохраняет собственную лицензию. Точные версии конкретной сборки указаны в `build_manifest.json` и `licenses/collected/inventory.json`. В Lite Ghidra и JDK могут отсутствовать.

## Компоненты и документы

| Компонент | Лицензирование / документы |
|---|---|
| CPython | PSF License и сопутствующие уведомления из оригинальной Windows-поставки; [Python license](https://docs.python.org/3.13/license.html). |
| Qt, PySide6 Essentials, Shiboken6 | LGPLv3/GPLv3 или коммерческая лицензия; проверяйте конкретные модули и условия. [Qt licensing](https://doc.qt.io/qt-6/licensing.html), [Qt for Python notices](https://doc.qt.io/qtforpython-6/licenses.html). |
| PyInstaller | GPLv2 с исключением для сгенерированных приложений, часть кода Apache-2.0; [официальная лицензия](https://pyinstaller.org/en/stable/license.html). |
| PyInstaller Hooks Contrib | Оригинальные уведомления установленной версии; [репозиторий](https://github.com/pyinstaller/pyinstaller-hooks-contrib). |
| Ghidra | Apache-2.0 и лицензии сторонних компонентов; оригинальные документы внутри `dependencies/ghidra/`. [Ghidra](https://github.com/NationalSecurityAgency/ghidra). |
| Eclipse Temurin/OpenJDK | GPLv2 с Classpath Exception и другие применимые лицензии отдельных частей; оригинальная `dependencies/jdk/legal/`. [Adoptium](https://adoptium.net/docs/faq/). |
| OpenSSL 3 | Apache-2.0, дополнительные уведомления в оригинальной поставке CPython/Qt; [OpenSSL](https://www.openssl.org/source/). |
| libffi | Разрешительная лицензия libffi; оригинальное уведомление входит в материалы соответствующей версии Python/libffi. [libffi](https://github.com/libffi/libffi). |
| Mesa/llvmpipe (`opengl32sw.dll`, если включён) | Дополнительные лицензии программного рендерера и его компонентов; [уведомления Qt](https://doc.qt.io/qt-6/qt-attribution-llvmpipe.html). |
| Microsoft Visual C++ / Universal CRT | Условия Microsoft для распространяемых файлов; [правила распространения](https://learn.microsoft.com/en-us/cpp/windows/redistributing-visual-cpp-files). |

Тексты общих лицензий и собранные при сборке уведомления: [licenses/README.md](licenses/README.md). Qt также включает сторонние компоненты, например библиотеки графики, кодеков изображений и Unicode: используйте полные оригинальные уведомления фактически включённых модулей Qt, а не только общий текст LGPL. [Qt third-party licenses](https://doc.qt.io/qt-6/licenses-used-in-qt.html).

## Доступ к исходным кодам

Для LGPL/GPL-компонентов распространитель должен обеспечить доступ к полным соответствующим исходникам той же сборки (включая изменения и необходимые сценарии сборки) в соответствии с применимыми условиями лицензий. Ссылки ниже — официальные места поиска, а не подтверждение, что конкретный публичный релиз RVATrace уже выполнил это требование. Для интернет-релиза предпочтительно разместить соответствующие исходные архивы рядом с бинарными либо организовать допустимый лицензией эквивалентный доступ. Не заменяйте соответствующие исходники архивами от другой версии.

- Qt: https://download.qt.io/official_releases/qt/
- PySide6 / Shiboken6: https://download.qt.io/official_releases/QtForPython/pyside6/
- Eclipse Temurin: https://github.com/adoptium/temurin25-binaries/releases и https://github.com/adoptium/temurin-build
- CPython: https://github.com/python/cpython
- PyInstaller: https://github.com/pyinstaller/pyinstaller
- Ghidra: https://github.com/NationalSecurityAgency/ghidra

Планируемое хранилище соответствующих исходников RVATrace: ветка `third-party-sources` репозитория проекта. До публикации релиза необходимо добавить сюда проверенную ссылку на конкретный коммит, содержащий полный комплект соответствующих исходников и сборочных материалов. Наличие этого плана не означает, что исходники уже опубликованы.

## Qt и LGPL

При распространении по LGPLv3 пользователь сохраняет право изменять соответствующие библиотеки, заменять их совместимыми сборками, исследовать и отлаживать свои изменения; условия RVATrace не должны ограничивать эти права. RVATrace использует отдельные DLL и Python-расширения в `_internal/PySide6` и `_internal/shiboken6`. Перед публикацией проверьте, что замена совместимых библиотек действительно возможна, в том числе для модулей, включённых PyInstaller в архив приложения. При необходимости предоставьте материалы для повторного связывания/сборки и установки. Не считайте один факт наличия отдельных DLL доказательством выполнения LGPL. Инструкция Qt: https://www.qt.io/development/open-source-lgpl-obligations.

## Эталонные данные

Эталонные DLL и проекты Ghidra могут содержать сторонние защищённые данные. Бесплатная доступность файла не означает разрешения на распространение. Используйте и распространяйте только те файлы и производные данные, на которые у вас есть необходимые права. RVATrace не является продуктом Valve, Ghidra, Eclipse или Qt.

English summary: This application uses the third-party components listed above. Their original licenses and notices remain applicable. See the license directory, actual build inventory, original dependency notices and corresponding source materials provided with the release. Rights under applicable LGPL/GPL licenses, including permitted library modifications and debugging, are not restricted by RVATrace.


## Материалы для версии 1.0.0

См. [THIRD_PARTY_SOURCES.md](THIRD_PARTY_SOURCES.md) и [оригинальные уведомления Qt](licenses/Qt-6.12.1/README.md).
