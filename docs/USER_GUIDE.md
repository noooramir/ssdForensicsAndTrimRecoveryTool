# User Guide

## 1. What this tool does

SSD Forensics and TRIM Recovery Tool analyses disk images and live devices for:

- image integrity hashing
- partition parsing and deleted-file detection
- TRIM activity detection
- file carving from unallocated space
- wear-levelling and wiping pattern detection
- forensic report generation

## 2. What to install

Before running the tool, install:

- Python 3.8 or newer
- The Sleuth Kit
- libmagic
- smartmontools if you plan to use `--live`
- the Python packages from `requirements.txt`

## 3. Recommended setup

### Windows

1. Install Python and add it to PATH.
2. Install The Sleuth Kit.
3. Open PowerShell in the project folder.
4. Create a virtual environment:

```powershell
python -m venv .venv
```

5. Activate it:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
.\.venv\Scripts\Activate.ps1
```

6. Install dependencies:

```powershell
pip install -r requirements.txt
```

7. If `python-magic` has issues on Windows, install:

```powershell
pip install python-magic-bin
```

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

## 4. Check the install

Run the setup verifier:

```bash
python verify_setup.py
```

If all required packages are installed, the project should be ready for use.

## 5. How to run it

Use a disk image or live device path with `--image`.

Examples:

```bash
python main.py --image images/fat-img-kw.dd
python main.py --image images/fat-img-kw.dd --output ./output --report pdf
python main.py --image images/fat-img-kw.dd --no-carve
python main.py --image /dev/sdb --live --output ./case_001
```

## 6. What the output contains

By default, results are saved in `output/`.

You can expect:

- `report.pdf` or `report.html`
- `carved_files/`
- console output summarizing hashes, TRIM status, deleted files, and analysis results

## 7. Project files you may care about

- `main.py` - main pipeline
- `modules/ssd_info.py` - hashing and drive metadata
- `modules/partition_parser.py` - deleted-file listings and filesystem parsing
- `modules/trim_detector.py` - TRIM detection
- `modules/file_carver.py` - carving logic
- `modules/wear_levelling.py` - entropy and wipe analysis
- `modules/report_generator.py` - report creation
- `tests/` - automated checks

## 8. Troubleshooting

- If `pytsk3` is missing, install The Sleuth Kit first, then reinstall Python packages.
- If `python-magic` fails on Windows, use `python-magic-bin`.
- If `--live` fails, make sure `smartmontools` is installed and the device path is correct.
- If the image path is wrong, the tool will fail early with a file not found error.
