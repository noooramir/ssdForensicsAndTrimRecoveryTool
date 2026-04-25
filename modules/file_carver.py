"""
file_carver.py
==============
Forensic file carver for disk images.
Responsibilities:
- Scan raw disk image for known file signatures
- Recover files from allocated and unallocated space
- Attempt recovery from TRIM-affected blocks
- Assign confidence scores to recovered files
- Expose a single run(image_path, output_dir) orchestration function
"""

import os
import hashlib
from typing import Any, Dict, List, Tuple

# -------------------------------------------------------------------
# File signature table
# Each entry: (file_type, header_bytes, footer_bytes, max_size_bytes)
# footer is None if there is no reliable end marker
# -------------------------------------------------------------------
SIGNATURES = [
    ("JPG",  b"\xff\xd8\xff",          b"\xff\xd9",                    10 * 1024 * 1024),  # 10MB
    ("PNG",  b"\x89PNG\r\n\x1a\n",     b"\x00\x00\x00\x00IEND\xaeB`\x82", 10 * 1024 * 1024),
    ("PDF",  b"%PDF",                   b"%%EOF",                       50 * 1024 * 1024),  # 50MB
    ("MP4",  b"\x00\x00\x00\x18ftypmp4", b"\x00\x00\x00\x00",         500 * 1024 * 1024), # 500MB
    ("DOCX", b"PK\x03\x04",            b"PK\x05\x06",                  50 * 1024 * 1024),
    ("ZIP",  b"PK\x03\x04",            b"PK\x05\x06",                  100 * 1024 * 1024),
]

CHUNK_SIZE = 512 * 1024  # 512KB chunks for reading


def _compute_hash(data: bytes) -> str:
    """Compute SHA-256 hash of bytes."""
    return hashlib.sha256(data).hexdigest()


def _assign_confidence(data: bytes, footer_found: bool, file_type: str) -> str:
    """
    Assign confidence level to a recovered file.
    High   = footer found + reasonable size
    Medium = no footer but size is reasonable
    Low    = very small fragment, likely incomplete
    """
    size = len(data)
    if size < 512:
        return "Low"
    if footer_found and size > 512:
        return "High"
    if size > 4096:
        return "Medium"
    return "Low"


def carve_image(image_path: str, output_dir: str) -> List[Dict[str, Any]]:
    """
    Scan the raw disk image for known file signatures and recover files.
    Saves recovered files to output_dir.
    Returns a list of recovered file metadata dictionaries.
    """
    os.makedirs(output_dir, exist_ok=True)
    recovered = []
    file_counts = {sig[0]: 0 for sig in SIGNATURES}

    print(f"[*] Carving image: {image_path}")
    print(f"[*] Output directory: {output_dir}")

    image_size = os.path.getsize(image_path)
    print(f"[*] Image size: {image_size} bytes")

    with open(image_path, "rb") as f:
        offset = 0
        buffer = b""

        while offset < image_size:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            buffer += chunk

            for file_type, header, footer, max_size in SIGNATURES:
                search_start = 0
                while True:
                    # Find header in buffer
                    header_pos = buffer.find(header, search_start)
                    if header_pos == -1:
                        break

                    absolute_offset = offset + header_pos

                    # Try to find footer after header
                    footer_found = False
                    extracted_data = None

                    if footer:
                        footer_pos = buffer.find(footer, header_pos + len(header))
                        if footer_pos != -1:
                            end_pos = footer_pos + len(footer)
                            extracted_data = buffer[header_pos:end_pos]
                            footer_found = True
                        else:
                            # Footer not in current buffer — grab up to max_size
                            remaining_size = min(max_size, image_size - absolute_offset)
                            if remaining_size > len(buffer) - header_pos:
                                # Read more data ahead
                                current_pos = f.tell()
                                extra = f.read(min(max_size, remaining_size))
                                f.seek(current_pos)
                                candidate = buffer[header_pos:] + extra
                                footer_pos2 = candidate.find(footer)
                                if footer_pos2 != -1:
                                    extracted_data = candidate[:footer_pos2 + len(footer)]
                                    footer_found = True
                                else:
                                    extracted_data = candidate[:max_size]
                                    footer_found = False
                            else:
                                extracted_data = buffer[header_pos:header_pos + max_size]
                                footer_found = False
                    else:
                        extracted_data = buffer[header_pos:header_pos + max_size]
                        footer_found = False

                    if extracted_data and len(extracted_data) >= 512:
                        confidence = _assign_confidence(extracted_data, footer_found, file_type)
                        file_counts[file_type] += 1
                        filename = f"{file_type}_{file_counts[file_type]:04d}.{file_type.lower()}"
                        output_path = os.path.join(output_dir, filename)

                        with open(output_path, "wb") as out:
                            out.write(extracted_data)

                        file_hash = _compute_hash(extracted_data)

                        record = {
                            "file_type": file_type,
                            "filename": filename,
                            "output_path": output_path,
                            "offset": absolute_offset,
                            "size": len(extracted_data),
                            "footer_found": footer_found,
                            "confidence": confidence,
                            "hash": file_hash,
                        }
                        recovered.append(record)
                        print(f"  [+] Found {file_type} at offset {absolute_offset} "
                              f"| size={len(extracted_data)} | confidence={confidence}")

                    search_start = header_pos + len(header)

            # Keep last 1KB of buffer to catch signatures that span chunk boundaries
            buffer = buffer[-1024:]
            offset += len(chunk)

    print(f"\n[*] Carving complete. Total recovered: {len(recovered)}")
    return recovered


def check_trim_blocks(image_path: str) -> Dict[str, Any]:
    """
    Scan unallocated blocks to check if any still contain data
    despite TRIM having been run. Looks for non-zero blocks.
    """
    print("[*] Checking for TRIM-affected blocks with residual data...")
    block_size = 512
    total_blocks = 0
    zero_blocks = 0
    nonzero_blocks = 0
    residual_offsets = []

    with open(image_path, "rb") as f:
        offset = 0
        while True:
            block = f.read(block_size)
            if not block:
                break
            total_blocks += 1
            if block == b"\x00" * len(block):
                zero_blocks += 1
            else:
                nonzero_blocks += 1
                if len(residual_offsets) < 20:  # record first 20 only
                    residual_offsets.append(offset)
            offset += len(block)

    trim_coverage = (zero_blocks / total_blocks * 100) if total_blocks > 0 else 0

    result = {
        "total_blocks": total_blocks,
        "zero_blocks": zero_blocks,
        "nonzero_blocks": nonzero_blocks,
        "trim_coverage_percent": round(trim_coverage, 2),
        "residual_data_offsets": residual_offsets,
    }

    print(f"  Total blocks: {total_blocks}")
    print(f"  Zero (TRIM'd) blocks: {zero_blocks}")
    print(f"  Non-zero (residual) blocks: {nonzero_blocks}")
    print(f"  Estimated TRIM coverage: {trim_coverage:.2f}%")

    return result


def display_carve_results(recovered: List[Dict[str, Any]]) -> None:
    """Print a summary of all recovered files grouped by type and confidence."""
    if not recovered:
        print("No files recovered.")
        return

    high   = [r for r in recovered if r["confidence"] == "High"]
    medium = [r for r in recovered if r["confidence"] == "Medium"]
    low    = [r for r in recovered if r["confidence"] == "Low"]

    print(f"\n--- RECOVERY SUMMARY ---")
    print(f"Total recovered : {len(recovered)}")
    print(f"High confidence : {len(high)}")
    print(f"Medium confidence: {len(medium)}")
    print(f"Low confidence  : {len(low)}")

    print("\n--- HIGH CONFIDENCE ---")
    for r in high:
        print(f"  {r['filename']} | offset={r['offset']} | size={r['size']} | hash={r['hash'][:16]}...")

    print("\n--- MEDIUM CONFIDENCE ---")
    for r in medium:
        print(f"  {r['filename']} | offset={r['offset']} | size={r['size']}")

    print("\n--- LOW CONFIDENCE ---")
    for r in low:
        print(f"  {r['filename']} | offset={r['offset']} | size={r['size']}")


def run(image_path: str, output_dir: str = "carved_output") -> Dict[str, Any]:
    """
    Master orchestration function for external callers.
    Return shape:
    {
        'recovered_files': [...],
        'trim_analysis': {...},
        'total_recovered': int,
        'output_dir': str
    }
    """
    print("[*] Starting Member 3: File Carver")

    recovered = carve_image(image_path, output_dir)
    trim_info = check_trim_blocks(image_path)
    display_carve_results(recovered)

    return {
        "recovered_files": recovered,
        "trim_analysis": trim_info,
        "total_recovered": len(recovered),
        "output_dir": output_dir,
    }

def carve_files(image_path: str, output_dir: str, types=None) -> list:
    """
    Adapter function called by main.py pipeline.
    """
    recovered = carve_image(image_path, output_dir)
    return recovered