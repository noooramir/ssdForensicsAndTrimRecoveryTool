"""
ssd_info.py — Phase 2
======================
Handles image acquisition, hash computation, drive metadata, and SMART data.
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
