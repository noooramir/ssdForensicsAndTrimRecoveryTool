"""
wear_levelling.py — Phase 4
=============================
Block-level entropy analysis and anti-forensics wiping pattern detection.
<<<<<<< HEAD

Member: Aabish (Member 1)
Course: CY-2002/3006 Digital Forensics
"""

import math


# ─────────────────────────────────────────────────────────────────────────────
#  SHANNON ENTROPY
# ─────────────────────────────────────────────────────────────────────────────

def block_entropy(data):
    """
    Compute the Shannon entropy of a byte sequence.

    Entropy measures the randomness of bytes:
      - 0.0  → perfectly uniform data (all zeros or all same byte)
      - 8.0  → maximum randomness (encrypted / compressed data)
      - 3-5  → typical plaintext, executables, office documents
      - 7.5+ → likely encrypted or compressed

    Parameters
    ----------
    data : bytes
        The raw byte sequence to analyse.

    Returns
    -------
    float
        Shannon entropy in the range [0.0, 8.0].
        Returns 0.0 for empty input.
    """
    if not data:
        return 0.0

    # Count occurrences of each byte value (0-255)
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1

    length = len(data)
    entropy = 0.0

    for count in counts:
        if count == 0:
            continue
        probability = count / length
        entropy -= probability * math.log2(probability)

    return round(entropy, 4)


# ─────────────────────────────────────────────────────────────────────────────
#  BLOCK ENTROPY ANALYSIS
# ─────────────────────────────────────────────────────────────────────────────

def analyse_blocks(img, block_size=4 * 1024 * 1024):
    """
    Segment the disk image into fixed-size blocks and compute entropy per block.

    High-entropy blocks may contain encrypted or compressed data.
    Zero-entropy blocks indicate TRIM-zeroed or unwritten space.
    This map helps investigators focus on interesting regions.

    Parameters
    ----------
    img : pytsk3.Img_Info
        An opened disk image handle.
    block_size : int
        Bytes per analysis block (default 4 MB).

    Returns
    -------
    list of dict
        Each dict:
        {
          'block_num'    : int,   # sequential block index (0-based)
          'offset'       : int,   # byte offset into image
          'entropy'      : float, # Shannon entropy [0.0 – 8.0]
          'size_bytes'   : int,   # actual bytes read (last block may be smaller)
          'classification': str,  # 'zero', 'low', 'normal', 'high', 'encrypted'
        }
    """
    total_size = img.get_size()
    if total_size == 0:
        return []

    blocks = []
    offset = 0
    block_num = 0

    while offset < total_size:
        # Read one block (capped at image boundary)
        read_size = min(block_size, total_size - offset)
        try:
            data = img.read(offset, read_size)
        except Exception:
            # Unreadable block — mark as unknown and advance
            blocks.append({
                "block_num":      block_num,
                "offset":         offset,
                "entropy":        -1.0,
                "size_bytes":     read_size,
                "classification": "unreadable",
            })
            offset    += read_size
            block_num += 1
            continue

        entropy = block_entropy(data)
        classification = _classify_entropy(entropy, data)

        blocks.append({
            "block_num":      block_num,
            "offset":         offset,
            "entropy":        entropy,
            "size_bytes":     len(data),
            "classification": classification,
        })

        offset    += read_size
        block_num += 1

    return blocks


# ─────────────────────────────────────────────────────────────────────────────
#  WIPING PATTERN DETECTION
# ─────────────────────────────────────────────────────────────────────────────

# Known wiping patterns used by forensic-aware tools and OS-level secure erase.
# Each entry: (pattern_name, byte_value_or_None, description)
WIPE_PATTERNS = [
    ("zero_fill",     b"\x00", "All-zero fill (TRIM / basic wipe)"),
    ("ff_fill",       b"\xFF", "0xFF fill (some SSD secure-erase)"),
    ("aa_fill",       b"\xAA", "0xAA alternating fill (DoD pass 1)"),
    ("55_fill",       b"\x55", "0x55 alternating fill (DoD pass 2)"),
    ("92_fill",       b"\x92", "0x92 fill (Gutmann step)"),
    ("6D_fill",       b"\x6D", "0x6D fill (Gutmann step)"),
    ("B6_fill",       b"\xB6", "0xB6 fill (Gutmann step)"),
    ("49_fill",       b"\x49", "0x49 fill (Gutmann step)"),
]


def detect_wiping(img, sample_size=512, stride=None):
    """
    Scan the disk image for known wiping patterns to detect anti-forensics.

    A "wiping pattern" is a large contiguous run of the same repeating byte —
    a clear sign that data was intentionally destroyed, not just deleted.

    Parameters
    ----------
    img : pytsk3.Img_Info
        An opened disk image handle.
    sample_size : int
        Bytes to read per sample point (default 512 = one sector).
    stride : int | None
        Gap between sample points in bytes.
        Default: auto-calculated as total_size / 5000 (sample ~5000 points).

    Returns
    -------
    list of dict
        Each dict describes one detected region:
        {
          'offset'     : int,  # byte offset where the pattern was detected
          'pattern'    : str,  # e.g. 'zero_fill', 'ff_fill'
          'description': str,  # human-readable label
          'severity'   : str,  # 'low', 'medium', 'high'
        }
        Returns an empty list when no wiping patterns are found.
    """
    total_size = img.get_size()
    if total_size == 0:
        return []

    if stride is None:
        stride = max(sample_size, total_size // 5000)

    detections = []
    offset = 0

    while offset < total_size:
        read_size = min(sample_size, total_size - offset)
        try:
            data = img.read(offset, read_size)
        except Exception:
            offset += stride
            continue

        if len(data) < 16:
            offset += stride
            continue

        for name, pattern_byte, description in WIPE_PATTERNS:
            if _is_uniform(data, pattern_byte):
                # Determine severity based on pattern type
                if name == "zero_fill":
                    # Zero fills are common (unwritten sectors, TRIM) —
                    # only flag as high if we already know TRIM is off
                    severity = "low"
                elif name in ("ff_fill", "aa_fill", "55_fill"):
                    severity = "high"   # Deliberate secure-erase indicators
                else:
                    severity = "medium"

                detections.append({
                    "offset":      offset,
                    "pattern":     name,
                    "description": description,
                    "severity":    severity,
                })
                break  # Only report the first matching pattern per sector

        offset += stride

    # De-duplicate nearby offsets (same pattern within 1 MB → keep first)
    detections = _deduplicate(detections, window=1024 * 1024)

    return detections


# ─────────────────────────────────────────────────────────────────────────────
#  INTERNAL HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def _classify_entropy(entropy, data):
    """
    Map an entropy value to a forensic classification label.

    Returns one of: 'zero', 'low', 'normal', 'high', 'encrypted'
    """
    if entropy < 0:
        return "unreadable"

    # Special case: all zeros (quick check before entropy threshold)
    if entropy == 0.0:
        if data and data == bytes(len(data)):
            return "zero"
        return "low"

    if entropy < 1.0:
        return "low"        # Very repetitive — possible wipe pattern
    elif entropy < 5.5:
        return "normal"     # Typical documents, executables, filesystem data
    elif entropy < 7.2:
        return "high"       # Compressed archives, multimedia
    else:
        return "encrypted"  # Near-random — encrypted containers or compressed data


def _is_uniform(data, pattern_byte):
    """
    Return True if all bytes in `data` equal `pattern_byte`.
    Uses a fast memoryview comparison for large buffers.
    """
    if not data:
        return False
    expected = pattern_byte * len(data)
    return data == expected


def _deduplicate(detections, window):
    """
    Remove detections that are within `window` bytes of a previous detection
    with the same pattern name.  Keeps the first occurrence in each cluster.
    """
    if not detections:
        return detections

    kept = [detections[0]]
    for det in detections[1:]:
        prev = kept[-1]
        if det["pattern"] == prev["pattern"] and (det["offset"] - prev["offset"]) < window:
            continue  # Too close to previous — skip
        kept.append(det)

    return kept
=======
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
>>>>>>> 1788ecad990b5f282bd05032e0795964a14cfc68
