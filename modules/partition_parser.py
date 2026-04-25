"""
partition_parser.py
===================
Forensic partition and file metadata parser for disk images.

Responsibilities:
- Verify image integrity with SHA-256
- Open image and detect filesystem with pytsk3
- Recursively list file metadata, including deleted entries
- Summarize normal vs deleted files
- Expose a single run(image_path) orchestration function
"""

import hashlib
from typing import Any, Dict, List, Optional, Set, Tuple

import pytsk3

__all__ = ["run", "verify_image_hash", "open_image", "list_files", "display_results"]


def verify_image_hash(image_path: str) -> str:
    """
    Compute and print SHA-256 hash of the image file.

    Reads in 8192-byte chunks to support very large images.
    """
    sha256 = hashlib.sha256()
    with open(image_path, "rb") as image_file:
        while True:
            chunk = image_file.read(8192)
            if not chunk:
                break
            sha256.update(chunk)

    digest = sha256.hexdigest()
    print(f"SHA-256: {digest}")
    return digest


def open_image(image_path: str) -> Tuple[Optional[pytsk3.Img_Info], Optional[pytsk3.FS_Info]]:
    try:
        img = pytsk3.Img_Info(image_path)
    except Exception as exc:
        print(f"Error opening image: {exc}")
        return None, None

    # First try offset 0 (auto-detect)
    try:
        fs = pytsk3.FS_Info(img)
        print(f"Detected filesystem type: {fs.info.ftype}")
        return img, fs
    except Exception:
        print("Offset 0 failed — scanning partition table...")

    # Try partition table
    try:
        volume = pytsk3.Volume_Info(img)
        for part in volume:
            if part.len < 2048:
                continue
            offset = part.start * 512
            try:
                fs = pytsk3.FS_Info(img, offset=offset)
                print(f"Found filesystem at offset {offset} (sector {part.start})")
                print(f"Detected filesystem type: {fs.info.ftype}")
                return img, fs
            except Exception:
                continue
        print("No filesystem found in any partition")
    except Exception:
        print("Partition table scan failed — trying direct filesystem types...")

    # Last resort — try common filesystem types directly at offset 0
    for fs_type in [pytsk3.TSK_FS_TYPE_FAT_DETECT, pytsk3.TSK_FS_TYPE_NTFS, pytsk3.TSK_FS_TYPE_EXT_DETECT]:
        try:
            fs = pytsk3.FS_Info(img, fstype=fs_type)
            print(f"Opened filesystem with explicit type: {fs_type}")
            return img, fs
        except Exception:
            continue

    print("No filesystem detected")
    return img, None


def list_files(fs: pytsk3.FS_Info, path: str = "/") -> List[Dict[str, Any]]:
    """
    Recursively walk filesystem and collect metadata for all entries,
    including deleted entries (where available in metadata flags).
    """
    files: List[Dict[str, Any]] = []
    visited_dirs: Set[int] = set()

    def _walk(directory: pytsk3.Directory, current_path: str) -> None:
        for entry in directory:
            try:
                if not entry or not getattr(entry, "info", None):
                    continue
                if not getattr(entry.info, "name", None):
                    continue

                raw_name = entry.info.name.name
                if raw_name in (None, b"", ""):
                    continue

                if isinstance(raw_name, bytes):
                    name = raw_name.decode("utf-8", errors="replace")
                else:
                    name = str(raw_name)

                if name in (".", ".."):
                    continue

                meta = entry.info.meta
                if meta is None:
                    continue

                is_deleted = bool(meta.flags & pytsk3.TSK_FS_META_FLAG_UNALLOC)
                is_dir = meta.type == pytsk3.TSK_FS_META_TYPE_DIR

                if current_path == "/":
                    full_path = f"/{name}"
                else:
                    full_path = f"{current_path.rstrip('/')}/{name}"

                files.append(
                    {
                        "name": name,
                        "path": full_path,
                        "size": int(getattr(meta, "size", 0) or 0),
                        "is_deleted": is_deleted,
                        "created": getattr(meta, "crtime", None),
                        "modified": getattr(meta, "mtime", None),
                        "accessed": getattr(meta, "atime", None),
                    }
                )

                if is_dir:
                    inode = getattr(meta, "addr", None)
                    if inode is None or inode in visited_dirs:
                        continue

                    visited_dirs.add(inode)
                    try:
                        subdir = entry.as_directory()
                        _walk(subdir, full_path)
                    except Exception:
                        # Silently skip unreadable directories as requested.
                        continue

            except Exception:
                # Skip malformed entries to keep traversal resilient.
                continue

    try:
        root_dir = fs.open_dir(path)
    except Exception as exc:
        print(f"Error opening directory '{path}': {exc}")
        return files

    _walk(root_dir, path)
    return files


def display_results(files: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    """
    Print summary and return structured normal/deleted/all file lists.
    """
    normal_files = [f for f in files if not f.get("is_deleted", False)]
    deleted_files = [f for f in files if f.get("is_deleted", False)]

    print(f"Total files: {len(files)}")
    print(f"Normal files: {len(normal_files)}")
    print(f"Deleted files: {len(deleted_files)}")

    if deleted_files:
        print("\nDeleted file entries:")
        for item in deleted_files:
            print(
                f"- name={item.get('name')} "
                f"path={item.get('path')} "
                f"size={item.get('size')} "
                f"modified={item.get('modified')}"
            )

    return {
        "normal_files": normal_files,
        "deleted_files": deleted_files,
        "all_files": files,
    }


def run(image_path: str) -> Dict[str, Any]:
    """
    Master orchestration function for external callers.
    Return shape:
    {
        'image_hash': '<sha256>',
        'normal_files': [...],
        'deleted_files': [...],
        'all_files': [...]
    }
    """
    image_hash = verify_image_hash(image_path)
    img, fs = open_image(image_path)
    files = []
    if fs is not None:
        files = list_files(fs)
    else:
        print("No filesystem detected — continuing with empty file list")
    results = display_results(files)
    results["image_hash"] = image_hash
    return results