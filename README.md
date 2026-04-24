<<<<<<< HEAD
# SSD Forensics & TRIM Recovery Tool

**Course:** CY-2002/3006 Digital Forensics
**Tool #8:** SSD Forensics and TRIM Recovery Tool
**Deadline:** 26 April 2026

---

## Overview

A command-line digital forensics tool for analysing SSD disk images. It detects
TRIM activity, recovers deleted files from unallocated space, analyses block-level
entropy for wear levelling patterns, detects anti-forensics wiping techniques, and
generates a structured forensic report with full chain-of-custody hash verification.

---

## Project Structure

```
ssd_forensics_tool/
├── main.py                      # CLI entry point and analysis pipeline
├── requirements.txt             # Python dependencies
├── verify_setup.py              # Phase 1 environment check script
│
├── modules/
│   ├── __init__.py
│   ├── ssd_info.py              # Phase 2 — image hashing, drive metadata, SMART
│   ├── trim_detector.py         # Phase 3 — TRIM detection, unallocated scan
│   ├── file_carver.py           # Phase 3 — signature-based file recovery
│   ├── wear_levelling.py        # Phase 4 — entropy analysis, wiping detection
│   └── report_generator.py     # Phase 5 — PDF/HTML report output
│
├── signatures/
│   └── file_signatures.json    # File magic byte database (13 types)
│
├── output/                     # Default output directory (auto-created)
│   └── carved_files/           # Recovered files saved here
│
├── tests/                      # Unit tests
└── docs/                       # User guide and documentation
```

---

## Dependencies & Prerequisites

### System requirements

| Requirement | Version | Notes |
|---|---|---|
| Python | 3.8+ | Tested on 3.10 and 3.11 |
| The Sleuth Kit (TSK) | Latest | Required by pytsk3 |
| libmagic | Latest | Required by python-magic |

### Install system packages first

**Ubuntu / Debian / Kali Linux:**
```bash
sudo apt-get update
sudo apt-get install sleuthkit libmagic1 libmagic-dev smartmontools
```

**Windows:**
- Download TSK from https://www.sleuthkit.org/sleuthkit/download.php
- Install python-magic-bin instead of python-magic (includes libmagic)

### Install Python dependencies

```bash
pip install -r requirements.txt
```

---

## Installation Steps

```bash
# 1. Clone or extract the project
cd ssd_forensics_tool

# 2. Install system packages (Linux)
sudo apt-get install sleuthkit libmagic1 smartmontools

# 3. Install Python packages
pip install -r requirements.txt

# 4. Verify setup
python verify_setup.py
```

---

## Usage

### Basic usage (disk image)
```bash
python main.py --image disk.dd
```

### Full analysis with PDF report
```bash
python main.py --image disk.dd --output ./case_001 --report pdf
```

### HTML report, custom carved types
```bash
python main.py --image disk.E01 --output ./case_002 \
               --report html --carve-types JPEG PDF DOCX SQLITE
```

### Live device (requires sudo/admin)
```bash
sudo python main.py --image /dev/sdb --live --output ./case_003
```

### Skip carving (TRIM analysis only, faster)
```bash
python main.py --image disk.dd --no-carve --sample-sectors 50000
```

---

## Command-Line Options

| Option | Default | Description |
|---|---|---|
| `--image PATH` | required | Disk image or device path |
| `--output DIR` | `./output` | Output directory |
| `--report FORMAT` | `pdf` | Report format: `pdf`, `html`, `both` |
| `--no-carve` | off | Skip file carving |
| `--carve-types` | JPEG PDF PNG DOCX ZIP EXE | File types to carve |
| `--sample-sectors N` | 10000 | Sectors to sample for TRIM detection |
| `--block-size MB` | 4 | Block size for entropy analysis |
| `--live` | off | Live device mode (enables SMART) |
| `--verbose` | off | Detailed debug output |

---

## Platform Compatibility

| Platform | Status |
|---|---|
| Ubuntu 20.04+ / Kali Linux | Fully supported |
| Windows 10/11 | Supported (use python-magic-bin) |
| macOS | Supported (install tsk via Homebrew) |

---

## Test Images

Download forensic test images from the NIST CFREDS portal:

**https://cfreds.nist.gov/**

Recommended test images:
- **Hacking Case** — contains deleted files suitable for carving tests
- **Data Leakage Case** — good for TRIM pattern testing

---

## Output

After a successful run, the `output/` directory contains:

```
output/
├── report.pdf              # Forensic report with hash, TRIM analysis, findings
├── report.html             # (if --report html or both)
└── carved_files/
    ├── JPEG_12345678.jpg   # Recovered JPEG files
    ├── PDF_98765432.pdf    # Recovered PDF documents
    └── ...
```

---

## Troubleshooting

**`ImportError: No module named 'pytsk3'`**
→ Install The Sleuth Kit system package first, then `pip install pytsk3`

**`Permission denied` on `/dev/sdX`**
→ Run with `sudo` or add user to `disk` group: `sudo usermod -aG disk $USER`

**`magic.MagicException`**
→ Install libmagic: `sudo apt-get install libmagic1`

**Empty output directory**
→ Ensure the image path is correct and the file is readable

---

## Work Division

| Member | Module | Responsibility |
|---|---|---|
| Member 1 | `ssd_info.py` | Image hashing, pytsk3 integration, SMART data |
| Member 2 | `trim_detector.py` | TRIM detection, unallocated sector scan |
| Member 3 | `file_carver.py` | Signature database, carving engine |
| Member 4 | `report_generator.py` | PDF/HTML report, main.py pipeline |

---

## Legal & Ethical Notice

This tool is developed for **academic and authorised forensic use only**.
Always obtain written authorisation before examining any storage device.
Unauthorised access to computer systems may violate applicable laws.
=======
# SSD Forensics & TRIM Recovery Tool

**Course:** CY-2002/3006 Digital Forensics
**Tool #8:** SSD Forensics and TRIM Recovery Tool
**Deadline:** 26 April 2026

---

## Overview

A command-line digital forensics tool for analysing SSD disk images. It detects
TRIM activity, recovers deleted files from unallocated space, analyses block-level
entropy for wear levelling patterns, detects anti-forensics wiping techniques, and
generates a structured forensic report with full chain-of-custody hash verification.

---

## Project Structure

```
ssd_forensics_tool/
├── main.py                      # CLI entry point and analysis pipeline
├── requirements.txt             # Python dependencies
├── verify_setup.py              # Phase 1 environment check script
│
├── modules/
│   ├── __init__.py
│   ├── ssd_info.py              # Phase 2 — image hashing, drive metadata, SMART
│   ├── trim_detector.py         # Phase 3 — TRIM detection, unallocated scan
│   ├── file_carver.py           # Phase 3 — signature-based file recovery
│   ├── wear_levelling.py        # Phase 4 — entropy analysis, wiping detection
│   └── report_generator.py     # Phase 5 — PDF/HTML report output
│
├── signatures/
│   └── file_signatures.json    # File magic byte database (13 types)
│
├── output/                     # Default output directory (auto-created)
│   └── carved_files/           # Recovered files saved here
│
├── tests/                      # Unit tests
└── docs/                       # User guide and documentation
```

---

## Dependencies & Prerequisites

### System requirements

| Requirement | Version | Notes |
|---|---|---|
| Python | 3.8+ | Tested on 3.10 and 3.11 |
| The Sleuth Kit (TSK) | Latest | Required by pytsk3 |
| libmagic | Latest | Required by python-magic |

### Install system packages first

**Ubuntu / Debian / Kali Linux:**
```bash
sudo apt-get update
sudo apt-get install sleuthkit libmagic1 libmagic-dev smartmontools
```

**Windows:**
- Download TSK from https://www.sleuthkit.org/sleuthkit/download.php
- Install python-magic-bin instead of python-magic (includes libmagic)

### Install Python dependencies

```bash
pip install -r requirements.txt
```

---

## Installation Steps

```bash
# 1. Clone or extract the project
cd ssd_forensics_tool

# 2. Install system packages (Linux)
sudo apt-get install sleuthkit libmagic1 smartmontools

# 3. Install Python packages
pip install -r requirements.txt

# 4. Verify setup
python verify_setup.py
```

---

## Usage

### Basic usage (disk image)
```bash
python main.py --image disk.dd
```

### Full analysis with PDF report
```bash
python main.py --image disk.dd --output ./case_001 --report pdf
```

### HTML report, custom carved types
```bash
python main.py --image disk.E01 --output ./case_002 \
               --report html --carve-types JPEG PDF DOCX SQLITE
```

### Live device (requires sudo/admin)
```bash
sudo python main.py --image /dev/sdb --live --output ./case_003
```

### Skip carving (TRIM analysis only, faster)
```bash
python main.py --image disk.dd --no-carve --sample-sectors 50000
```

---

## Command-Line Options

| Option | Default | Description |
|---|---|---|
| `--image PATH` | required | Disk image or device path |
| `--output DIR` | `./output` | Output directory |
| `--report FORMAT` | `pdf` | Report format: `pdf`, `html`, `both` |
| `--no-carve` | off | Skip file carving |
| `--carve-types` | JPEG PDF PNG DOCX ZIP EXE | File types to carve |
| `--sample-sectors N` | 10000 | Sectors to sample for TRIM detection |
| `--block-size MB` | 4 | Block size for entropy analysis |
| `--live` | off | Live device mode (enables SMART) |
| `--verbose` | off | Detailed debug output |

---

## Platform Compatibility

| Platform | Status |
|---|---|
| Ubuntu 20.04+ / Kali Linux | Fully supported |
| Windows 10/11 | Supported (use python-magic-bin) |
| macOS | Supported (install tsk via Homebrew) |

---

## Test Images

Download forensic test images from the NIST CFREDS portal:

**https://cfreds.nist.gov/**

Recommended test images:
- **Hacking Case** — contains deleted files suitable for carving tests
- **Data Leakage Case** — good for TRIM pattern testing

---

## Output

After a successful run, the `output/` directory contains:

```
output/
├── report.pdf              # Forensic report with hash, TRIM analysis, findings
├── report.html             # (if --report html or both)
└── carved_files/
    ├── JPEG_12345678.jpg   # Recovered JPEG files
    ├── PDF_98765432.pdf    # Recovered PDF documents
    └── ...
```

---

## Troubleshooting

**`ImportError: No module named 'pytsk3'`**
→ Install The Sleuth Kit system package first, then `pip install pytsk3`

**`Permission denied` on `/dev/sdX`**
→ Run with `sudo` or add user to `disk` group: `sudo usermod -aG disk $USER`

**`magic.MagicException`**
→ Install libmagic: `sudo apt-get install libmagic1`

**Empty output directory**
→ Ensure the image path is correct and the file is readable

---

## Work Division

| Member | Module | Responsibility |
|---|---|---|
| Member 1 | `ssd_info.py` | Image hashing, pytsk3 integration, SMART data |
| Member 2 | `trim_detector.py` | TRIM detection, unallocated sector scan |
| Member 3 | `file_carver.py` | Signature database, carving engine |
| Member 4 | `report_generator.py` | PDF/HTML report, main.py pipeline |

---

## Legal & Ethical Notice

This tool is developed for **academic and authorised forensic use only**.
Always obtain written authorisation before examining any storage device.
Unauthorised access to computer systems may violate applicable laws.
>>>>>>> 1788ecad990b5f282bd05032e0795964a14cfc68
