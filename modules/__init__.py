"""
SSD Forensics Tool - Module Package
====================================
Each module maps to a project phase:

  Phase 2 → ssd_info.py          (image acquisition, hashing, drive metadata)
  Phase 2.5 → partition_parser.py (file system parsing, deleted file detection)
  Phase 3 → trim_detector.py     (TRIM detection, unallocated scan)
  Phase 3 → file_carver.py       (signature-based file recovery)
  Phase 4 → wear_levelling.py    (entropy analysis, anti-forensics detection)
  Phase 5 → report_generator.py  (PDF/HTML forensic report)
"""

__version__ = "1.0.0"
__author__  = "Digital Forensics Project Group"
__course__  = "CY-2002/3006"