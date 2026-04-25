# SSD Forensics & TRIM Recovery Tool

A command-line digital forensics tool for analysing SSD disk images. It supports image hashing, drive metadata extraction, partition parsing, deleted-file detection, TRIM analysis, file carving, wear-levelling checks, and forensic report generation.

## Project Layout

- `main.py` - CLI entry point and analysis pipeline
- `modules/ssd_info.py` - Phase 2 hashing, image opening, drive metadata, SMART data
- `modules/partition_parser.py` - Phase 2.5 filesystem traversal and deleted-file listing
- `modules/trim_detector.py` - Phase 3 TRIM detection and unallocated scanning
- `modules/file_carver.py` - Phase 3 signature-based carving placeholder/engine
- `modules/wear_levelling.py` - Phase 4 entropy and wiping detection
- `modules/report_generator.py` - Phase 5 report generation
- `signatures/file_signatures.json` - File signature database
- `tests/` - Automated tests
- `docs/` - User guide and project notes
- `images/` - Sample forensic images

## Requirements

- Python 3.8 or newer
- The Sleuth Kit (`pytsk3` dependency)
- `libmagic` runtime for `python-magic`
- `smartmontools` for live-device SMART collection (`--live` mode)

## Install

### Windows

1. Install Python 3.10 or 3.11 and add it to PATH.
2. Install The Sleuth Kit from the official release site.
3. Create and activate a virtual environment:
   - `python -m venv .venv`
   - `.\.venv\Scripts\Activate.ps1`
4. Install Python dependencies:
   - `pip install -r requirements.txt`
5. If `python-magic` fails, install `python-magic-bin`.
6. Optional for live device mode: install `smartmontools`.

### Linux

```bash
sudo apt-get update
sudo apt-get install -y python3 python3-venv python3-pip sleuthkit libmagic1 libmagic-dev smartmontools
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### macOS

```bash
brew install python sleuthkit libmagic smartmontools
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Verify Setup

Run:

```bash
python verify_setup.py
```

## Usage

Basic analysis:

```bash
python main.py --image images/fat-img-kw.dd
```

Full analysis with custom output folder:

```bash
python main.py --image images/fat-img-kw.dd --output ./output --report pdf
```

Skip carving for faster TRIM-focused analysis:

```bash
python main.py --image images/fat-img-kw.dd --no-carve
```

Live device mode:

```bash
python main.py --image /dev/sdb --live --output ./case_001
```

## Output

The tool writes reports and carved files into `output/` by default.

Typical results include:
- `report.pdf`
- `report.html`
- `carved_files/`

## Testing

```bash
python -m pytest tests -v
```

## Notes

- `modules/file_carver.py` and `modules/report_generator.py` are placeholder-style modules if later phases are still in progress.
- The included test images are for forensic training and validation only.
