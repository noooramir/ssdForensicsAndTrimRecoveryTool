"""
ssd_info.py — Phase 2
======================
Handles image acquisition, hash computation, drive metadata, and SMART data.
<<<<<<< HEAD

Member: Aabish (Member 1)
Course: CY-2002/3006 Digital Forensics
"""

import hashlib
import subprocess
import json
import os


# ─────────────────────────────────────────────────────────────────────────────
#  HASH COMPUTATION
# ─────────────────────────────────────────────────────────────────────────────

def hash_image(path):
    """
    Compute MD5 and SHA-256 of the disk image (chain-of-custody anchor).

    Parameters
    ----------
    path : str
        Path to the disk image file (.dd / .raw / .E01 / live device).

    Returns
    -------
    dict
        {'md5': str, 'sha256': str, 'size_bytes': int}

    Raises
    ------
    FileNotFoundError
        If the image path does not exist.
    IOError
        If the file cannot be read.
    """
    if not os.path.exists(path):
        raise FileNotFoundError(f"Image not found: {path}")

    md5_hasher    = hashlib.md5()
    sha256_hasher = hashlib.sha256()
    total_bytes   = 0

    CHUNK = 65536  # 64 KB — efficient for large images

    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(CHUNK)
            if not chunk:
                break
            md5_hasher.update(chunk)
            sha256_hasher.update(chunk)
            total_bytes += len(chunk)

    return {
        "md5":        md5_hasher.hexdigest(),
        "sha256":     sha256_hasher.hexdigest(),
        "size_bytes": total_bytes,
    }


# ─────────────────────────────────────────────────────────────────────────────
#  IMAGE OPENING  (pytsk3)
# ─────────────────────────────────────────────────────────────────────────────

def open_image(image_path):
    """
    Open a disk image using pytsk3 and return (Img_Info, FS_Info).

    Tries to detect the filesystem automatically. Falls back gracefully
    if the filesystem cannot be parsed (e.g. raw unpartitioned device).

    Parameters
    ----------
    image_path : str
        Path to a raw DD/EWF image or a live device node.

    Returns
    -------
    tuple
        (pytsk3.Img_Info, pytsk3.FS_Info | None)
        FS_Info is None when the filesystem could not be detected.

    Raises
    ------
    ImportError
        If pytsk3 is not installed.
    RuntimeError
        If the image file cannot be opened at all.
    """
    try:
        import pytsk3
    except ImportError:
        raise ImportError(
            "pytsk3 is not installed. "
            "Install The Sleuth Kit then run: pip install pytsk3"
        )

    # Try EWF (Expert Witness Format / EnCase .E01) first
    img = None
    try:
        import pyewf
        filenames = pyewf.glob(image_path)
        ewf_handle = pyewf.handle()
        ewf_handle.open(filenames)

        class _EWFImgInfo(pytsk3.Img_Info):
            def __init__(self, handle):
                self._ewf_handle = handle
                super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

            def close(self):
                self._ewf_handle.close()

            def read(self, offset, length):
                self._ewf_handle.seek(offset)
                return self._ewf_handle.read(length)

            def get_size(self):
                return self._ewf_handle.get_media_size()

        img = _EWFImgInfo(ewf_handle)
    except Exception:
        # Not EWF — open as raw image
        try:
            img = pytsk3.Img_Info(image_path)
        except Exception as exc:
            raise RuntimeError(f"Cannot open image '{image_path}': {exc}")

    # Try to open the filesystem (may fail on unpartitioned images)
    fs = None
    try:
        fs = pytsk3.FS_Info(img)
    except Exception:
        # Some images have a partition table; try offset 0x100000 (common for MBR)
        try:
            fs = pytsk3.FS_Info(img, offset=0x100000)
        except Exception:
            fs = None  # Caller handles None FS gracefully

    return img, fs


# ─────────────────────────────────────────────────────────────────────────────
#  DRIVE METADATA
# ─────────────────────────────────────────────────────────────────────────────

def get_drive_info(img):
    """
    Return a dict of basic drive metadata from the opened image.

    Parameters
    ----------
    img : pytsk3.Img_Info
        An already-opened image handle (from open_image).

    Returns
    -------
    dict
        Keys: size_bytes, size_gb, size_mb, sector_size, sector_count,
              image_type, filesystem_type
    """
    size_bytes   = img.get_size()
    sector_size  = 512
    sector_count = size_bytes // sector_size

    # Rough image type label
    img_type = "EWF/E01" if "EWFImgInfo" in type(img).__name__ else "raw/dd"

    # Try to detect filesystem
    fs_type = "unknown"
    try:
        import pytsk3
        fs = pytsk3.FS_Info(img)
        ftype = fs.info.ftype
        FS_LABELS = {
            pytsk3.TSK_FS_TYPE_NTFS:  "NTFS",
            pytsk3.TSK_FS_TYPE_FAT12: "FAT12",
            pytsk3.TSK_FS_TYPE_FAT16: "FAT16",
            pytsk3.TSK_FS_TYPE_FAT32: "FAT32",
            pytsk3.TSK_FS_TYPE_EXT2:  "EXT2",
            pytsk3.TSK_FS_TYPE_EXT3:  "EXT3",
            pytsk3.TSK_FS_TYPE_EXT4:  "EXT4",
            pytsk3.TSK_FS_TYPE_HFS:   "HFS+",
        }
        fs_type = FS_LABELS.get(ftype, f"type-{ftype}")
    except Exception:
        pass

    return {
        "size_bytes":      size_bytes,
        "size_gb":         round(size_bytes / (1024 ** 3), 2),
        "size_mb":         round(size_bytes / (1024 ** 2), 2),
        "sector_size":     sector_size,
        "sector_count":    sector_count,
        "image_type":      img_type,
        "filesystem_type": fs_type,
    }


# ─────────────────────────────────────────────────────────────────────────────
#  SMART DATA  (live device only)
# ─────────────────────────────────────────────────────────────────────────────

def get_smart_data(device_path):
    """
    Collect SMART attributes from a live device using smartctl.

    Only meaningful when the tool is run against a real device (--live flag).
    Returns a dict with an 'error' key when smartctl is unavailable.

    Parameters
    ----------
    device_path : str
        e.g. '/dev/sda' on Linux or '\\\\.\\PhysicalDrive0' on Windows.

    Returns
    -------
    dict
        Parsed smartctl output with key forensic fields, or {'error': reason}.
        Important keys: model, serial, smart_passed, power_on_hours,
                        temperature_c, wear_level_pct, reallocated_sectors.
    """
    # Check smartctl is available
    try:
        check = subprocess.run(
            ["smartctl", "--version"],
            capture_output=True, text=True, timeout=5
        )
        if check.returncode not in (0, 1):
            return {"error": "smartctl not found — install smartmontools"}
    except FileNotFoundError:
        return {"error": "smartctl not installed. Install smartmontools: https://www.smartmontools.org"}
    except Exception as exc:
        return {"error": f"smartctl check failed: {exc}"}

    # Run full SMART scan in JSON mode
    try:
        result = subprocess.run(
            ["smartctl", "-j", "-a", device_path],
            capture_output=True, text=True, timeout=30
        )
        raw = result.stdout.strip()
        if not raw:
            return {"error": "smartctl returned no output"}

        data = json.loads(raw)

        summary = {
            "raw":                data,
            "device":             data.get("device", {}).get("name", device_path),
            "model":              data.get("model_name", "unknown"),
            "serial":             data.get("serial_number", "unknown"),
            "firmware":           data.get("firmware_version", "unknown"),
            "capacity_bytes":     data.get("user_capacity", {}).get("bytes", 0),
            "smart_passed":       data.get("smart_status", {}).get("passed", None),
            "power_on_hours":     data.get("power_on_time", {}).get("hours", 0),
            "temperature_c":      data.get("temperature", {}).get("current", None),
            "wear_level_pct":     _extract_wear_level(data),
            "reallocated_sectors":_extract_attr(data, "Reallocated_Sector_Ct"),
            "pending_sectors":    _extract_attr(data, "Current_Pending_Sector"),
            "uncorrectable":      _extract_attr(data, "Offline_Uncorrectable"),
        }
        return summary

    except json.JSONDecodeError as exc:
        return {"error": f"smartctl JSON parse failed: {exc}"}
    except subprocess.TimeoutExpired:
        return {"error": "smartctl timed out (device may be unresponsive)"}
    except Exception as exc:
        return {"error": f"SMART collection failed: {exc}"}


# ─────────────────────────────────────────────────────────────────────────────
#  INTERNAL HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def _extract_attr(smart_data, attr_name):
    """Pull a named ATA SMART attribute raw value from smartctl JSON output."""
    table = smart_data.get("ata_smart_attributes", {}).get("table", [])
    for entry in table:
        if entry.get("name") == attr_name:
            return entry.get("raw", {}).get("value", None)
    return None


def _extract_wear_level(smart_data):
    """
    Return SSD wear level percentage (0-100, higher = more life remaining).
    Tries NVMe percentage_used, then ATA attributes 177 and 231.
    """
    # NVMe path
    nvme = smart_data.get("nvme_smart_health_information_log", {})
    if "percentage_used" in nvme:
        return max(0, 100 - nvme["percentage_used"])

    # ATA attribute 177 (Wear_Leveling_Count)
    wear = _extract_attr(smart_data, "Wear_Leveling_Count")
    if wear is not None:
        return wear

    # ATA attribute 231 (SSD Life Left — Intel/Samsung)
    return _extract_attr(smart_data, "SSD_Life_Left")
=======
Full implementation delivered in Phase 2.
"""


def hash_image(path):
    """Compute MD5 and SHA-256 of the disk image."""
    raise NotImplementedError("Implement in Phase 2")


def open_image(image_path):
    """Open a disk image using pytsk3 and return (Img_Info, FS_Info)."""
    raise NotImplementedError("Implement in Phase 2")


def get_drive_info(img):
    """Return dict of basic drive metadata from the opened image."""
    raise NotImplementedError("Implement in Phase 2")


def get_smart_data(device_path):
    """Collect SMART attributes from a live device using smartctl."""
    raise NotImplementedError("Implement in Phase 2")
>>>>>>> 1788ecad990b5f282bd05032e0795964a14cfc68
