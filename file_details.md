# File Details and Project Structure

Generated on: 2026-04-25
Project: SSD Forensics and TRIM Recovery Tool

## 1) Directory Structure

ssd_forensics_tool/
- .gitignore
- file_details.md
- main.py
- README.md
- requirements.txt
- test_parser.py
- verify_setup.py
- docs/
- images/
  - 11-carve-fat.dd
  - ext-part-test-2.dd
  - fat-img-kw.dd
  - L0_Graphic.dd
  - test_image.vhd
- modules/
  - __init__.py
  - file_carver.py
  - partition_parser.py
  - report_generator.py
  - ssd_info.py
  - trim_detector.py
  - wear_levelling.py
- output/
- signatures/
  - file_signatures.json
- tests/
  - test_aabish_modules.py
  - test_phase1.py

Note: There is also a directory named {modules,signatures,output,tests,docs} in the workspace root. It appears to be an accidental literal folder name and is not part of the intended package layout.

## 2) Root Files

- .gitignore
  - Excludes local virtual environment and Python cache files.
  - Size: 33 B

- main.py
  - Main CLI entry point.
  - Parses command-line options and runs phase-based analysis pipeline.
  - Coordinates hashing, drive metadata, TRIM analysis, carving, entropy analysis, and report generation.
  - Size: 20,666 B

- README.md
  - User-facing documentation (setup, usage examples, options, troubleshooting).
  - Contains project overview and expected structure.
  - Size: 10,321 B

- requirements.txt
  - Python dependency list for forensic parsing, reporting, and CLI UX.
  - Includes pytsk3, pyewf, python-magic, reportlab, jinja2, and others.
  - Size: 4,104 B

- verify_setup.py
  - Environment and structure verification script for Phase 1 checks.
  - Validates Python version, required folders/files, signatures JSON, and importable libraries.
  - Size: 10,176 B

- test_parser.py
  - Small direct runner script for partition parsing flow.
  - Calls run(...) and prints hash plus normal/deleted file listings.
  - Size: 471 B

- file_details.md
  - This documentation file.

## 3) modules/

- modules/__init__.py
  - Package metadata and phase-to-module mapping.
  - Size: 1,241 B
  - Current note: contains merge conflict markers and should be cleaned before release.

- modules/ssd_info.py
  - Phase 2 logic.
  - Image hashing (MD5, SHA-256), image opening (raw/EWF), drive metadata extraction, and SMART collection.
  - Size: 11,792 B

- modules/trim_detector.py
  - Phase 3 logic.
  - TRIM detection by sampled sector zero-fill analysis.
  - Includes scan_unallocated(...) to enumerate deleted metadata entries.
  - Size: 8,762 B

- modules/file_carver.py
  - Phase 3 carving module placeholder.
  - Exposes carve_files(...) but currently raises NotImplementedError.
  - Size: 1,097 B
  - Current note: contains merge conflict markers and should be cleaned before release.

- modules/partition_parser.py
  - Partition/file metadata parser module.
  - Exposes run, verify_image_hash, open_image, list_files, display_results.
  - Returns structured output with image_hash, normal_files, deleted_files, all_files.
  - Size: 7,082 B

- modules/wear_levelling.py
  - Phase 4 logic.
  - Block entropy analysis and wipe-pattern detection (zero/FF/AA/55 and related patterns).
  - Size: 10,517 B

- modules/report_generator.py
  - Phase 5 report module placeholder.
  - Exposes build_summary(...) and generate_report(...), both currently NotImplemented.
  - Size: 1,310 B
  - Current note: contains merge conflict markers and should be cleaned before release.

## 4) signatures/

- signatures/file_signatures.json
  - Signature database used for file carving.
  - Includes multiple formats such as JPEG, PNG, PDF, DOCX, ZIP, EXE, MP4, GIF, BMP, SQLITE, XLSX, RAR, and 7Z.
  - Defines header/footer hex patterns, extension, description, and max_size_mb.
  - Size: 2,073 B

## 5) tests/

- tests/test_phase1.py
  - Structure/config baseline tests.
  - Checks required files/folders, signature JSON validity, main.py syntax/function presence, and key requirements entries.
  - Size: 9,262 B

- tests/test_aabish_modules.py
  - Unit tests for ssd_info, trim_detector, and wear_levelling.
  - Uses mock image objects so tests can run without pytsk3.
  - Covers hashing, TRIM detection behavior, entropy calculations, and wipe detection outputs.
  - Size: 12,501 B

## 6) images/

These are forensic test artifacts used as input disk images.

- images/11-carve-fat.dd
  - Raw disk image.
  - Size: 64,979,456 B (about 61.97 MB)

- images/ext-part-test-2.dd
  - Raw disk image.
  - Size: 159,989,760 B (about 152.58 MB)

- images/fat-img-kw.dd
  - Raw disk image.
  - Size: 15,728,640 B (about 15.00 MB)

- images/L0_Graphic.dd
  - Raw disk image.
  - Size: 64,769,536 B (about 61.77 MB)

- images/test_image.vhd
  - Virtual hard disk image.
  - Size: 52,429,312 B (about 50.01 MB)

## 7) docs/ and output/

- docs/
  - Documentation folder (currently no files listed in this snapshot).

- output/
  - Runtime output folder for reports/carved artifacts.
  - Expected to be populated after analysis runs.
