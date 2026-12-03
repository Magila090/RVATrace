# RVATrace — third-party sources / v1.0.0

This independent branch contains upstream source archives for the Qt and Java dependencies used by RVATrace, plus Temurin build scripts and release metadata. These sources are not needed to run RVATrace. Original licenses and notices are inside the upstream archives. The Qt/PySide6/Shiboken6 LGPL option and the OpenJDK GPLv2 with Classpath Exception apply as specified by their respective upstream licenses.

## Download and verify

Download the complete tagged tree: https://github.com/Magila090/RVATrace/tree/third-party-v1.0.0 (available after publication). Or clone `third-party-sources` with `git clone --single-branch --branch third-party-sources https://github.com/Magila090/RVATrace.git`. For the version used by release 1.0.0, use the tag above.

The JDK and Qt files are raw numbered pieces, not separate compressed archives. In 7-Zip File Manager select the `.001` file, then File → Combine files. Keep all pieces together. Extract the resulting original `.tar.gz` or `.tar.xz` if needed. PySide6 is stored as a single original archive. `python verify_sources.py` verifies all three original SHA-256 values without writing combined files. `SHA256SUMS.txt` also lists the SHA-256 of every staged source part, build archive and metadata file.

- OpenJDK 25.0.5.1+2: https://github.com/adoptium/temurin25-binaries/releases/tag/jdk-25.0.5.1%2B2
- Temurin build scripts: https://github.com/adoptium/temurin-build/commit/8d9fd6fa96e5066571a13823b07c2934e5958d8b
- Qt 6.12.1: https://download.qt.io/official_releases/qt/6.12/6.12.1/single/
- PySide6/Shiboken6 6.12.1: https://download.qt.io/official_releases/QtForPython/pyside6/PySide6-6.12.1-src/

These are the identified upstream source materials. Before a binary release, verify correspondence with the actual binary builds, including required build scripts, modifications and any additional sources. If supplementary materials are required, add them before tagging the source tree. No assertion of legal compliance is made by this README.
