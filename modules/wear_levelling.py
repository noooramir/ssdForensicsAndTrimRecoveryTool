"""
wear_levelling.py — Phase 4
=============================
Block-level entropy analysis and anti-forensics wiping pattern detection.
Full implementation delivered in Phase 4.
"""


def block_entropy(data):
    """Compute Shannon entropy of a byte sequence. Returns float 0.0–8.0."""
    raise NotImplementedError("Implement in Phase 4")


def analyse_blocks(img, block_size=4 * 1024 * 1024):
    """
    Segment the image into blocks and compute entropy per block.
    Returns list of dicts: [{offset, entropy}]
    """
    raise NotImplementedError("Implement in Phase 4")


def detect_wiping(img, sample_size=512):
    """
    Detect known wiping patterns (zero-fill, 0xFF-fill, DoD alternating).
    Returns list of dicts: [{offset, pattern}]
    """
    raise NotImplementedError("Implement in Phase 4")
