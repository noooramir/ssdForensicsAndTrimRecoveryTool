<<<<<<< HEAD
"""
verify_setup.py
================
Run this script after Phase 1 to confirm your environment is correctly
configured before moving on to Phase 2.

Usage:
    python verify_setup.py

A green checkmark on every line means Phase 1 is complete.
"""

import sys
import os
import json

PASS = "\033[32m  [PASS]\033[0m"
FAIL = "\033[31m  [FAIL]\033[0m"
INFO = "\033[36m  [INFO]\033[0m"

results = []


def check(label, condition, detail=""):
    symbol = PASS if condition else FAIL
    print(f"{symbol} {label}")
    if detail:
        print(f"         {detail}")
    results.append(bool(condition))


def section(title):
    print(f"\n\033[35m{'─'*50}\033[0m")
    print(f"\033[35m  {title}\033[0m")
    print(f"\033[35m{'─'*50}\033[0m")


print("\n\033[36m  SSD Forensics Tool — Phase 1 Setup Verification\033[0m")

# ── Python version ─────────────────────────────────────────────
section("Python environment")
ver = sys.version_info
check(
    f"Python version {ver.major}.{ver.minor}.{ver.micro}",
    ver >= (3, 8),
    detail="" if ver >= (3, 8) else "Python 3.8+ required"
)

# ── Folder structure ───────────────────────────────────────────
section("Project structure")
required_dirs = [
    "modules",
    "signatures",
    "output",
    "tests",
    "docs",
]
for d in required_dirs:
    check(f"Directory exists: {d}/", os.path.isdir(d))

required_files = [
    "main.py",
    "requirements.txt",
    "modules/__init__.py",
    "modules/ssd_info.py",
    "modules/trim_detector.py",
    "modules/file_carver.py",
    "modules/wear_levelling.py",
    "modules/report_generator.py",
    "signatures/file_signatures.json",
]
for f in required_files:
    check(f"File exists: {f}", os.path.isfile(f))

# ── Signature database ─────────────────────────────────────────
section("Signature database")
try:
    with open("signatures/file_signatures.json") as fp:
        sigs = json.load(fp)
    check("file_signatures.json is valid JSON", True)
    check(
        f"Contains {len(sigs)} file signatures",
        len(sigs) >= 5,
        detail=", ".join(sigs.keys())
    )
    for name, sig in sigs.items():
        has_header = "header" in sig and sig["header"]
        check(f"  {name} has valid header bytes", has_header)
except json.JSONDecodeError as e:
    check("file_signatures.json is valid JSON", False, detail=str(e))
except FileNotFoundError:
    check("file_signatures.json found", False)

# ── Library availability ───────────────────────────────────────
section("Python libraries")
libraries = {
    "colorama":     "Terminal colour output",
    "reportlab":    "PDF report generation",
    "jinja2":       "HTML report templating",
    "construct":    "Binary structure parsing",
    "psutil":       "System information",
    "tabulate":     "Table formatting",
}
for lib, purpose in libraries.items():
    try:
        __import__(lib)
        check(f"{lib} ({purpose})", True)
    except ImportError:
        check(f"{lib} ({purpose})", False,
              detail=f"Install with: pip install {lib}")

# Forensic libraries (may need system packages first)
forensic_libs = {
    "pytsk3":       "Disk image parsing (requires sleuthkit)",
    "magic":        "File type detection (requires libmagic)",
}
for lib, purpose in forensic_libs.items():
    try:
        __import__(lib)
        check(f"{lib} ({purpose})", True)
    except ImportError:
        print(f"\033[33m  [WARN]\033[0m {lib} not installed — {purpose}")
        print(f"         Install system package first, then: pip install {lib}")
        # Forensic libs need system packages first — don't fail Phase 1 for these

# ── main.py imports ────────────────────────────────────────────
section("main.py")
try:
    import importlib.util
    spec = importlib.util.spec_from_file_location("main", "main.py")
    # Just check it parses without syntax errors
    with open("main.py", "rb") as f:
        source = f.read()
    compile(source, "main.py", "exec")
    check("main.py has no syntax errors", True)
except SyntaxError as e:
    check("main.py has no syntax errors", False, detail=str(e))

# ── Summary ────────────────────────────────────────────────────
section("Summary")
passed = sum(results)
total  = len(results)
all_ok = passed == total
print(f"\n  {passed}/{total} checks passed")
if all_ok:
    print("\n  \033[32mPhase 1 complete! Ready to implement Phase 2.\033[0m\n")
else:
    failed = total - passed
    print(f"\n  \033[31m{failed} check(s) failed. Fix the issues above before Phase 2.\033[0m\n")

sys.exit(0 if all_ok else 1)
=======
"""
verify_setup.py
================
Run this script after Phase 1 to confirm your environment is correctly
configured before moving on to Phase 2.

Usage:
    python verify_setup.py

A green checkmark on every line means Phase 1 is complete.
"""

import sys
import os
import json

PASS = "\033[32m  [PASS]\033[0m"
FAIL = "\033[31m  [FAIL]\033[0m"
INFO = "\033[36m  [INFO]\033[0m"

results = []


def check(label, condition, detail=""):
    symbol = PASS if condition else FAIL
    print(f"{symbol} {label}")
    if detail:
        print(f"         {detail}")
    results.append(bool(condition))


def section(title):
    print(f"\n\033[35m{'─'*50}\033[0m")
    print(f"\033[35m  {title}\033[0m")
    print(f"\033[35m{'─'*50}\033[0m")


print("\n\033[36m  SSD Forensics Tool — Phase 1 Setup Verification\033[0m")

# ── Python version ─────────────────────────────────────────────
section("Python environment")
ver = sys.version_info
check(
    f"Python version {ver.major}.{ver.minor}.{ver.micro}",
    ver >= (3, 8),
    detail="" if ver >= (3, 8) else "Python 3.8+ required"
)

# ── Folder structure ───────────────────────────────────────────
section("Project structure")
required_dirs = [
    "modules",
    "signatures",
    "output",
    "tests",
    "docs",
]
for d in required_dirs:
    check(f"Directory exists: {d}/", os.path.isdir(d))

required_files = [
    "main.py",
    "requirements.txt",
    "modules/__init__.py",
    "modules/ssd_info.py",
    "modules/trim_detector.py",
    "modules/file_carver.py",
    "modules/wear_levelling.py",
    "modules/report_generator.py",
    "signatures/file_signatures.json",
]
for f in required_files:
    check(f"File exists: {f}", os.path.isfile(f))

# ── Signature database ─────────────────────────────────────────
section("Signature database")
try:
    with open("signatures/file_signatures.json") as fp:
        sigs = json.load(fp)
    check("file_signatures.json is valid JSON", True)
    check(
        f"Contains {len(sigs)} file signatures",
        len(sigs) >= 5,
        detail=", ".join(sigs.keys())
    )
    for name, sig in sigs.items():
        has_header = "header" in sig and sig["header"]
        check(f"  {name} has valid header bytes", has_header)
except json.JSONDecodeError as e:
    check("file_signatures.json is valid JSON", False, detail=str(e))
except FileNotFoundError:
    check("file_signatures.json found", False)

# ── Library availability ───────────────────────────────────────
section("Python libraries")
libraries = {
    "colorama":     "Terminal colour output",
    "reportlab":    "PDF report generation",
    "jinja2":       "HTML report templating",
    "construct":    "Binary structure parsing",
    "psutil":       "System information",
    "tabulate":     "Table formatting",
}
for lib, purpose in libraries.items():
    try:
        __import__(lib)
        check(f"{lib} ({purpose})", True)
    except ImportError:
        check(f"{lib} ({purpose})", False,
              detail=f"Install with: pip install {lib}")

# Forensic libraries (may need system packages first)
forensic_libs = {
    "pytsk3":       "Disk image parsing (requires sleuthkit)",
    "magic":        "File type detection (requires libmagic)",
}
for lib, purpose in forensic_libs.items():
    try:
        __import__(lib)
        check(f"{lib} ({purpose})", True)
    except ImportError:
        print(f"\033[33m  [WARN]\033[0m {lib} not installed — {purpose}")
        print(f"         Install system package first, then: pip install {lib}")
        # Forensic libs need system packages first — don't fail Phase 1 for these

# ── main.py imports ────────────────────────────────────────────
section("main.py")
try:
    import importlib.util
    spec = importlib.util.spec_from_file_location("main", "main.py")
    # Just check it parses without syntax errors
    with open("main.py", "rb") as f:
        source = f.read()
    compile(source, "main.py", "exec")
    check("main.py has no syntax errors", True)
except SyntaxError as e:
    check("main.py has no syntax errors", False, detail=str(e))

# ── Summary ────────────────────────────────────────────────────
section("Summary")
passed = sum(results)
total  = len(results)
all_ok = passed == total
print(f"\n  {passed}/{total} checks passed")
if all_ok:
    print("\n  \033[32mPhase 1 complete! Ready to implement Phase 2.\033[0m\n")
else:
    failed = total - passed
    print(f"\n  \033[31m{failed} check(s) failed. Fix the issues above before Phase 2.\033[0m\n")

sys.exit(0 if all_ok else 1)
>>>>>>> 1788ecad990b5f282bd05032e0795964a14cfc68
