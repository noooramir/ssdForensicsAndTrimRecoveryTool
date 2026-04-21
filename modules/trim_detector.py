"""
trim_detector.py — Phase 3
============================
TRIM status detection via zero-fill scanning of sampled sectors.
Unallocated space enumeration via pytsk3.
Full implementation delivered in Phase 3.
"""


def detect_trim(img, sample_sectors=10000):
    """
    Sample sectors across the image and compute the zero-fill percentage.
    Returns dict with trim_active (bool) and trim_percentage (float).
    """
    raise NotImplementedError("Implement in Phase 3")


def scan_unallocated(fs):
    """Return list of unallocated file metadata entries from the filesystem."""
    raise NotImplementedError("Implement in Phase 3")
