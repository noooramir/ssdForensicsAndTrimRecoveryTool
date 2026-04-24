"""
trim_detector.py — Phase 3
============================
TRIM status detection via zero-fill scanning of sampled sectors.
Unallocated space enumeration via pytsk3.
<<<<<<< HEAD

Member: Aabish (Member 1)
Course: CY-2002/3006 Digital Forensics
"""

import math


# ─────────────────────────────────────────────────────────────────────────────
#  TRIM DETECTION
# ─────────────────────────────────────────────────────────────────────────────

def detect_trim(img, sector_size=512, sample_sectors=10000):
    """
    Detect whether TRIM has been active on the drive by sampling sectors
    across the disk image and checking for zero-filled blocks.

    When TRIM is active, deleted data blocks are immediately zeroed by
    the SSD firmware, making them appear as solid zero sectors.
    A high zero-fill percentage strongly indicates TRIM was enabled.

    Parameters
    ----------
    img : pytsk3.Img_Info
        An opened disk image handle (from ssd_info.open_image).
    sector_size : int
        Bytes per sector (default 512).
    sample_sectors : int
        How many evenly-spaced sectors to sample (default 10,000).
        More samples = more accurate but slower.

    Returns
    -------
    dict
        {
          'trim_active'       : bool,   # True when zero_pct > 40 %
          'trim_percentage'   : float,  # % of sampled sectors that are all-zero
          'trimmed_sectors'   : int,    # count of zero-filled sampled sectors
          'total_sampled'     : int,    # total sectors actually read
          'sectors_skipped'   : int,    # sectors that raised read errors
          'verdict'           : str,    # human-readable TRIM verdict string
        }
    """
    size = img.get_size()
    if size == 0:
        return _trim_result(0, 0, 0, "Cannot determine (image size = 0)")

    # Spread sample points evenly across the image
    total_sectors  = size // sector_size
    step           = max(1, total_sectors // sample_sectors)

    trimmed  = 0
    sampled  = 0
    skipped  = 0
    null_sector = b"\x00" * sector_size

    for sector_num in range(0, total_sectors, step):
        offset = sector_num * sector_size
        try:
            data = img.read(offset, sector_size)
            sampled += 1
            if data == null_sector:
                trimmed += 1
        except Exception:
            skipped += 1
            # Stop if errors dominate (damaged image)
            if skipped > 500:
                break

    if sampled == 0:
        return _trim_result(0, 0, skipped, "Cannot determine (read errors)")

    pct = round((trimmed / sampled) * 100, 2)

    # Forensic threshold: >40% zeros is a strong TRIM indicator
    # (some zeroing is normal; SSDs over-provision, new images start zeroed)
    trim_active = pct > 40.0

    if pct > 80:
        verdict = "TRIM almost certainly active — most unallocated space zeroed"
    elif pct > 40:
        verdict = "TRIM likely active — significant zero-fill detected"
    elif pct > 15:
        verdict = "TRIM possibly active — moderate zero-fill (check manually)"
    else:
        verdict = "TRIM probably NOT active — low zero-fill percentage"

    return {
        "trim_active":      trim_active,
        "trim_percentage":  pct,
        "trimmed_sectors":  trimmed,
        "total_sampled":    sampled,
        "sectors_skipped":  skipped,
        "verdict":          verdict,
    }


# ─────────────────────────────────────────────────────────────────────────────
#  UNALLOCATED SPACE SCANNER
# ─────────────────────────────────────────────────────────────────────────────

def scan_unallocated(fs):
    """
    Walk the filesystem and collect metadata for unallocated (deleted) file
    entries.

    Even after TRIM zeroes the actual data, the filesystem metadata record
    (MFT entry for NTFS, directory entry for FAT) often survives.  This lets
    us prove a file existed even if we cannot recover its content.

    Parameters
    ----------
    fs : pytsk3.FS_Info | None
        An opened filesystem handle (from ssd_info.open_image).
        If None (filesystem not detected), returns an empty list.

    Returns
    -------
    list of dict
        Each dict has:
        {
          'name'       : str,   # filename (decoded from bytes, best-effort)
          'path'       : str,   # directory path within the image
          'size_bytes' : int,   # recorded file size (may be 0 after TRIM)
          'mtime'      : int,   # last-modified UNIX timestamp
          'atime'      : int,   # last-accessed UNIX timestamp
          'crtime'     : int,   # creation UNIX timestamp
          'inode'      : int,   # inode / MFT record number
          'is_dir'     : bool,
        }
    """
    if fs is None:
        return []

    try:
        import pytsk3
    except ImportError:
        return []

    remnants = []
    _walk_directory(fs, fs.open_dir("/"), "/", remnants, pytsk3)
    return remnants


# ─────────────────────────────────────────────────────────────────────────────
#  INTERNAL HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def _trim_result(trimmed, sampled, skipped, verdict):
    """Build a TRIM result dict when shortcutting early."""
    pct = round((trimmed / sampled) * 100, 2) if sampled else 0.0
    return {
        "trim_active":     pct > 40.0,
        "trim_percentage": pct,
        "trimmed_sectors": trimmed,
        "total_sampled":   sampled,
        "sectors_skipped": skipped,
        "verdict":         verdict,
    }


def _walk_directory(fs, directory, path, results, pytsk3_mod, depth=0):
    """
    Recursively walk a pytsk3 directory and collect unallocated file entries.

    depth is capped at 20 to avoid runaway recursion on corrupt images.
    """
    if depth > 20:
        return

    UNALLOC_FLAG = pytsk3_mod.TSK_FS_META_FLAG_UNALLOC

    for entry in directory:
        try:
            name_obj = entry.info.name
            if name_obj is None:
                continue

            raw_name = name_obj.name
            # name may be bytes or str depending on pytsk3 version
            if isinstance(raw_name, bytes):
                filename = raw_name.decode("utf-8", errors="replace")
            else:
                filename = str(raw_name)

            # Skip navigation entries
            if filename in (".", ".."):
                continue

            meta = entry.info.meta
            if meta is None:
                continue

            is_unalloc = bool(meta.flags & UNALLOC_FLAG)
            is_dir     = (meta.type == pytsk3_mod.TSK_FS_META_TYPE_DIR)

            if is_unalloc:
                results.append({
                    "name":       filename,
                    "path":       path,
                    "size_bytes": meta.size,
                    "mtime":      meta.mtime,
                    "atime":      meta.atime,
                    "crtime":     getattr(meta, "crtime", 0),
                    "inode":      meta.addr,
                    "is_dir":     is_dir,
                })

            # Recurse into allocated directories (not deleted ones — risky)
            if is_dir and not is_unalloc and depth < 20:
                try:
                    sub_dir  = fs.open_dir(inode=meta.addr)
                    sub_path = path.rstrip("/") + "/" + filename
                    _walk_directory(fs, sub_dir, sub_path, results,
                                    pytsk3_mod, depth + 1)
                except Exception:
                    pass  # Skip unreadable directories silently

        except Exception:
            continue  # Skip corrupted entries
=======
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
>>>>>>> 1788ecad990b5f282bd05032e0795964a14cfc68
