<<<<<<< HEAD
"""
file_carver.py — Phase 3
==========================
Signature-based file carving from raw disk images.
Uses signatures/file_signatures.json for header/footer patterns.
Full implementation delivered in Phase 3.
"""


def carve_files(img, output_dir, types=None, chunk_size=1024 * 1024):
    """
    Scan the raw image for file headers and extract matching byte sequences.
    Returns list of dicts: [{type, offset, file_path, size_bytes}]
    """
    raise NotImplementedError("Implement in Phase 3")
=======
"""
file_carver.py — Phase 3
==========================
Signature-based file carving from raw disk images.
Uses signatures/file_signatures.json for header/footer patterns.
Full implementation delivered in Phase 3.
"""


def carve_files(img, output_dir, types=None, chunk_size=1024 * 1024):
    """
    Scan the raw image for file headers and extract matching byte sequences.
    Returns list of dicts: [{type, offset, file_path, size_bytes}]
    """
    raise NotImplementedError("Implement in Phase 3")
>>>>>>> 1788ecad990b5f282bd05032e0795964a14cfc68
