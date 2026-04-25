"""
SSD Forensics & TRIM Recovery Tool
===================================
CY-2002/3006 Digital Forensics - Semester Project
Tool #8: SSD Forensics and TRIM Recovery Tool

Usage:
    python main.py --image <path_to_image> [options]

Example:
    python main.py --image disk.dd --output ./output --report pdf
"""

import argparse
import os
import sys
import time
from colorama import Fore, Style, init

init(autoreset=True)

BANNER = """
╔══════════════════════════════════════════════════════════╗
║         SSD FORENSICS & TRIM RECOVERY TOOL               ║
║         CY-2002/3006 Digital Forensics Project           ║
║         Version 1.0                                      ║
╚══════════════════════════════════════════════════════════╝
"""


def status(msg, level="info"):
    """Print coloured status messages to console."""
    colors = {
        "info":    Fore.CYAN,
        "ok":      Fore.GREEN,
        "warn":    Fore.YELLOW,
        "err":     Fore.RED,
        "section": Fore.MAGENTA,
    }
    icons = {
        "info":    "[*]",
        "ok":      "[+]",
        "warn":    "[!]",
        "err":     "[-]",
        "section": "[=]",
    }
    color = colors.get(level, Fore.WHITE)
    icon  = icons.get(level, "[*]")
    print(f"{color}{icon} {msg}{Style.RESET_ALL}")


def parse_arguments():
    """Parse and validate command-line arguments."""
    parser = argparse.ArgumentParser(
        prog="ssd_forensics",
        description="SSD Forensics & TRIM Recovery Tool - Digital Forensics Project",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py --image disk.dd
  python main.py --image /dev/sdb --output ./case_output --report pdf
  python main.py --image disk.E01 --report html --no-carve
  python main.py --image disk.dd --carve-types JPEG PDF DOCX
        """
    )

    # Required
    parser.add_argument(
        "--image",
        required=True,
        metavar="PATH",
        help="Path to disk image (.dd, .E01, .raw) or live device (e.g. /dev/sdb)"
    )

    # Output options
    parser.add_argument(
        "--output",
        default="./output",
        metavar="DIR",
        help="Directory to save recovered files and report (default: ./output)"
    )
    parser.add_argument(
        "--report",
        choices=["pdf", "html", "both"],
        default="pdf",
        help="Report format to generate (default: pdf)"
    )

    # Analysis options
    parser.add_argument(
        "--no-carve",
        action="store_true",
        help="Skip file carving (faster, use when only TRIM analysis is needed)"
    )
    parser.add_argument(
        "--carve-types",
        nargs="+",
        metavar="EXT",
        default=["JPEG", "PDF", "PNG", "DOCX", "ZIP", "EXE"],
        help="File types to carve (default: JPEG PDF PNG DOCX ZIP EXE)"
    )
    parser.add_argument(
        "--sample-sectors",
        type=int,
        default=10000,
        metavar="N",
        help="Number of sectors to sample for TRIM detection (default: 10000)"
    )
    parser.add_argument(
        "--block-size",
        type=int,
        default=4,
        metavar="MB",
        help="Block size in MB for wear levelling analysis (default: 4)"
    )

    # Mode flags
    parser.add_argument(
        "--live",
        action="store_true",
        help="Treat --image as a live device path (enables SMART data collection)"
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print detailed debug information"
    )

    return parser.parse_args()


def validate_args(args):
    """Validate arguments before starting analysis."""
    errors = []

    # Check image exists (skip for live devices)
    if not args.live and not os.path.exists(args.image):
        errors.append(f"Image file not found: {args.image}")

    # Check output directory can be created
    try:
        os.makedirs(args.output, exist_ok=True)
        os.makedirs(os.path.join(args.output, "carved_files"), exist_ok=True)
    except PermissionError:
        errors.append(f"Cannot create output directory: {args.output}")

    # Check sample sectors is reasonable
    if args.sample_sectors < 100:
        errors.append("--sample-sectors must be at least 100")
    if args.sample_sectors > 1000000:
        errors.append("--sample-sectors too large (max 1,000,000)")

    return errors


def print_config(args):
    """Print analysis configuration before starting."""
    print(f"\n{Fore.CYAN}{'─'*55}{Style.RESET_ALL}")
    print(f"  {'Image:':<22} {args.image}")
    print(f"  {'Output:':<22} {args.output}")
    print(f"  {'Report format:':<22} {args.report}")
    print(f"  {'File carving:':<22} {'disabled' if args.no_carve else 'enabled'}")
    if not args.no_carve:
        print(f"  {'Carve types:':<22} {', '.join(args.carve_types)}")
    print(f"  {'Sample sectors:':<22} {args.sample_sectors:,}")
    print(f"  {'Block size:':<22} {args.block_size} MB")
    print(f"  {'Live device mode:':<22} {'yes' if args.live else 'no'}")
    print(f"{Fore.CYAN}{'─'*55}{Style.RESET_ALL}\n")


def run_analysis(args):
    """
    Main analysis pipeline.
    Each phase is imported and called here.
    Phases 2-5 will be implemented in subsequent modules.
    """
    results = {}
    start_time = time.time()

    # ── Phase 2: Image acquisition & SSD info ──────────────────
    status("Phase 2 — Acquiring image and computing hashes...", "section")
    try:
        from modules.ssd_info import hash_image, open_image, get_drive_info
        results["hashes"]     = hash_image(args.image)
        results["img"], results["fs"] = open_image(args.image)
        results["drive_info"] = get_drive_info(results["img"])
        status(f"MD5:    {results['hashes']['md5']}", "ok")
        status(f"SHA256: {results['hashes']['sha256']}", "ok")
        status(f"Drive size: {results['drive_info']['size_gb']} GB", "ok")
    except ImportError:
        status("ssd_info module not yet implemented (Phase 2)", "warn")
    except Exception as e:
        status(f"Phase 2 error: {e}", "err")
        if args.verbose:
            import traceback; traceback.print_exc()
    
    # ── Phase 2.5: Partition parsing & deleted file detection ──
    status("Phase 2.5 — Parsing file system and detecting deleted files...", "section")
    try:
        from modules.partition_parser import run as parse_partitions
        results["partition"] = parse_partitions(args.image)
        status(f"Total files found: {len(results['partition']['all_files'])}", "ok")
        status(f"Deleted file records: {len(results['partition']['deleted_files'])}", "ok")
        status(f"Image SHA-256: {results['partition']['image_hash']}", "ok")
    except ImportError:
        status("partition_parser module not yet implemented", "warn")
    except Exception as e:
        status(f"Partition parsing error: {e}", "err")
        if args.verbose:
            import traceback; traceback.print_exc()

    # ── Phase 3: TRIM detection & file carving ─────────────────
    status("Phase 3 — Running TRIM analysis...", "section")
    try:
        from modules.trim_detector import detect_trim
        results["trim"] = detect_trim(results["img"], sample_sectors=args.sample_sectors)
        trim_pct = results["trim"]["trim_percentage"]
        active   = results["trim"]["trim_active"]
        color    = "warn" if active else "ok"
        status(f"TRIM detected: {active}  ({trim_pct}% zero-filled sectors)", color)
    except (ImportError, KeyError):
        status("trim_detector module not yet implemented (Phase 3)", "warn")
    except Exception as e:
        status(f"Phase 3 TRIM error: {e}", "err")

    if not args.no_carve:
        status("Phase 3 — Carving files from unallocated space...", "section")
        try:
            from modules.file_carver import carve_files
            carved_dir = os.path.join(args.output, "carved_files")
            results["carved"] = carve_files(
                results["img"], carved_dir,
                types=args.carve_types
            )
            status(f"Carved {len(results['carved'])} files", "ok")
        except (ImportError, KeyError):
            status("file_carver module not yet implemented (Phase 3)", "warn")
        except Exception as e:
            status(f"Phase 3 carving error: {e}", "err")

    # ── Phase 4: Wear levelling & anti-forensics ───────────────
    status("Phase 4 — Analysing block entropy and wiping patterns...", "section")
    try:
        from modules.wear_levelling import analyse_blocks, detect_wiping
        block_size_bytes   = args.block_size * 1024 * 1024
        results["blocks"]  = analyse_blocks(results["img"], block_size_bytes)
        results["wipes"]   = detect_wiping(results["img"])
        status(f"Analysed {len(results['blocks'])} blocks", "ok")
        if results["wipes"]:
            status(f"Wiping patterns found: {len(results['wipes'])} regions", "warn")
        else:
            status("No wiping patterns detected", "ok")
    except (ImportError, KeyError):
        status("wear_levelling module not yet implemented (Phase 4)", "warn")
    except Exception as e:
        status(f"Phase 4 error: {e}", "err")

    # ── Phase 5: Report generation ─────────────────────────────
    status("Phase 5 — Generating forensic report...", "section")
    try:
        from modules.report_generator import generate_report, build_summary
        summary         = build_summary(results, args)
        report_path     = generate_report(summary, args.output, args.report)
        status(f"Report saved: {report_path}", "ok")
    except (ImportError, KeyError):
        status("report_generator module not yet implemented (Phase 5)", "warn")
    except Exception as e:
        status(f"Phase 5 error: {e}", "err")

    elapsed = round(time.time() - start_time, 2)
    print(f"\n{Fore.GREEN}{'═'*55}")
    print(f"  Analysis complete in {elapsed}s")
    print(f"  Results saved to: {args.output}")
    print(f"{'═'*55}{Style.RESET_ALL}\n")

    return results


def main():
    print(Fore.CYAN + BANNER + Style.RESET_ALL)

    args = parse_arguments()

    # Validate before doing anything
    errors = validate_args(args)
    if errors:
        for err in errors:
            status(err, "err")
        sys.exit(1)

    print_config(args)

    # Confirm before starting on live device
    if args.live:
        status(f"WARNING: Live device mode active on {args.image}", "warn")
        confirm = input(f"{Fore.YELLOW}  Proceed? [y/N]: {Style.RESET_ALL}").strip().lower()
        if confirm != "y":
            status("Aborted by user.", "warn")
            sys.exit(0)

    run_analysis(args)


if __name__ == "__main__":
    main()
"""
SSD Forensics & TRIM Recovery Tool
===================================
CY-2002/3006 Digital Forensics - Semester Project
Tool #8: SSD Forensics and TRIM Recovery Tool

Usage:
    python main.py --image <path_to_image> [options]

Example:
    python main.py --image disk.dd --output ./output --report pdf
"""

import argparse
import os
import sys
import time
from colorama import Fore, Style, init

init(autoreset=True)

BANNER = """
╔══════════════════════════════════════════════════════════╗
║         SSD FORENSICS & TRIM RECOVERY TOOL               ║
║         CY-2002/3006 Digital Forensics Project           ║
║         Version 1.0                                      ║
╚══════════════════════════════════════════════════════════╝
"""


def status(msg, level="info"):
    """Print coloured status messages to console."""
    colors = {
        "info":    Fore.CYAN,
        "ok":      Fore.GREEN,
        "warn":    Fore.YELLOW,
        "err":     Fore.RED,
        "section": Fore.MAGENTA,
    }
    icons = {
        "info":    "[*]",
        "ok":      "[+]",
        "warn":    "[!]",
        "err":     "[-]",
        "section": "[=]",
    }
    color = colors.get(level, Fore.WHITE)
    icon  = icons.get(level, "[*]")
    print(f"{color}{icon} {msg}{Style.RESET_ALL}")


def parse_arguments():
    """Parse and validate command-line arguments."""
    parser = argparse.ArgumentParser(
        prog="ssd_forensics",
        description="SSD Forensics & TRIM Recovery Tool - Digital Forensics Project",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py --image disk.dd
  python main.py --image /dev/sdb --output ./case_output --report pdf
  python main.py --image disk.E01 --report html --no-carve
  python main.py --image disk.dd --carve-types JPEG PDF DOCX
        """
    )

    # Required
    parser.add_argument(
        "--image",
        required=True,
        metavar="PATH",
        help="Path to disk image (.dd, .E01, .raw) or live device (e.g. /dev/sdb)"
    )

    # Output options
    parser.add_argument(
        "--output",
        default="./output",
        metavar="DIR",
        help="Directory to save recovered files and report (default: ./output)"
    )
    parser.add_argument(
        "--report",
        choices=["pdf", "html", "both"],
        default="pdf",
        help="Report format to generate (default: pdf)"
    )

    # Analysis options
    parser.add_argument(
        "--no-carve",
        action="store_true",
        help="Skip file carving (faster, use when only TRIM analysis is needed)"
    )
    parser.add_argument(
        "--carve-types",
        nargs="+",
        metavar="EXT",
        default=["JPEG", "PDF", "PNG", "DOCX", "ZIP", "EXE"],
        help="File types to carve (default: JPEG PDF PNG DOCX ZIP EXE)"
    )
    parser.add_argument(
        "--sample-sectors",
        type=int,
        default=10000,
        metavar="N",
        help="Number of sectors to sample for TRIM detection (default: 10000)"
    )
    parser.add_argument(
        "--block-size",
        type=int,
        default=4,
        metavar="MB",
        help="Block size in MB for wear levelling analysis (default: 4)"
    )

    # Mode flags
    parser.add_argument(
        "--live",
        action="store_true",
        help="Treat --image as a live device path (enables SMART data collection)"
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print detailed debug information"
    )

    return parser.parse_args()


def validate_args(args):
    """Validate arguments before starting analysis."""
    errors = []

    # Check image exists (skip for live devices)
    if not args.live and not os.path.exists(args.image):
        errors.append(f"Image file not found: {args.image}")

    # Check output directory can be created
    try:
        os.makedirs(args.output, exist_ok=True)
        os.makedirs(os.path.join(args.output, "carved_files"), exist_ok=True)
    except PermissionError:
        errors.append(f"Cannot create output directory: {args.output}")

    # Check sample sectors is reasonable
    if args.sample_sectors < 100:
        errors.append("--sample-sectors must be at least 100")
    if args.sample_sectors > 1000000:
        errors.append("--sample-sectors too large (max 1,000,000)")

    return errors


def print_config(args):
    """Print analysis configuration before starting."""
    print(f"\n{Fore.CYAN}{'─'*55}{Style.RESET_ALL}")
    print(f"  {'Image:':<22} {args.image}")
    print(f"  {'Output:':<22} {args.output}")
    print(f"  {'Report format:':<22} {args.report}")
    print(f"  {'File carving:':<22} {'disabled' if args.no_carve else 'enabled'}")
    if not args.no_carve:
        print(f"  {'Carve types:':<22} {', '.join(args.carve_types)}")
    print(f"  {'Sample sectors:':<22} {args.sample_sectors:,}")
    print(f"  {'Block size:':<22} {args.block_size} MB")
    print(f"  {'Live device mode:':<22} {'yes' if args.live else 'no'}")
    print(f"{Fore.CYAN}{'─'*55}{Style.RESET_ALL}\n")


def run_analysis(args):
    """
    Main analysis pipeline.
    Each phase is imported and called here.
    Phases 2-5 will be implemented in subsequent modules.
    """
    results = {}
    start_time = time.time()

    # ── Phase 2: Image acquisition & SSD info ──────────────────
    status("Phase 2 — Acquiring image and computing hashes...", "section")
    try:
        from modules.ssd_info import hash_image, open_image, get_drive_info
        results["hashes"]     = hash_image(args.image)
        results["img"], results["fs"] = open_image(args.image)
        results["drive_info"] = get_drive_info(results["img"])
        status(f"MD5:    {results['hashes']['md5']}", "ok")
        status(f"SHA256: {results['hashes']['sha256']}", "ok")
        status(f"Drive size: {results['drive_info']['size_gb']} GB", "ok")
    except ImportError:
        status("ssd_info module not yet implemented (Phase 2)", "warn")
    except Exception as e:
        status(f"Phase 2 error: {e}", "err")
        if args.verbose:
            import traceback; traceback.print_exc()

    # ── Phase 3: TRIM detection & file carving ─────────────────
    status("Phase 3 — Running TRIM analysis...", "section")
    try:
        from modules.trim_detector import detect_trim
        results["trim"] = detect_trim(results["img"], sample_sectors=args.sample_sectors)
        trim_pct = results["trim"]["trim_percentage"]
        active   = results["trim"]["trim_active"]
        color    = "warn" if active else "ok"
        status(f"TRIM detected: {active}  ({trim_pct}% zero-filled sectors)", color)
    except (ImportError, KeyError):
        status("trim_detector module not yet implemented (Phase 3)", "warn")
    except Exception as e:
        status(f"Phase 3 TRIM error: {e}", "err")

    if not args.no_carve:
        status("Phase 3 — Carving files from unallocated space...", "section")
        try:
            from modules.file_carver import carve_files
            carved_dir = os.path.join(args.output, "carved_files")
            results["carved"] = carve_files(
                results["img"], carved_dir,
                types=args.carve_types
            )
            status(f"Carved {len(results['carved'])} files", "ok")
        except (ImportError, KeyError):
            status("file_carver module not yet implemented (Phase 3)", "warn")
        except Exception as e:
            status(f"Phase 3 carving error: {e}", "err")

    # ── Phase 4: Wear levelling & anti-forensics ───────────────
    status("Phase 4 — Analysing block entropy and wiping patterns...", "section")
    try:
        from modules.wear_levelling import analyse_blocks, detect_wiping
        block_size_bytes   = args.block_size * 1024 * 1024
        results["blocks"]  = analyse_blocks(results["img"], block_size_bytes)
        results["wipes"]   = detect_wiping(results["img"])
        status(f"Analysed {len(results['blocks'])} blocks", "ok")
        if results["wipes"]:
            status(f"Wiping patterns found: {len(results['wipes'])} regions", "warn")
        else:
            status("No wiping patterns detected", "ok")
    except (ImportError, KeyError):
        status("wear_levelling module not yet implemented (Phase 4)", "warn")
    except Exception as e:
        status(f"Phase 4 error: {e}", "err")

    # ── Phase 5: Report generation ─────────────────────────────
    status("Phase 5 — Generating forensic report...", "section")
    try:
        from modules.report_generator import generate_report, build_summary
        summary         = build_summary(results, args)
        report_path     = generate_report(summary, args.output, args.report)
        status(f"Report saved: {report_path}", "ok")
    except (ImportError, KeyError):
        status("report_generator module not yet implemented (Phase 5)", "warn")
    except Exception as e:
        status(f"Phase 5 error: {e}", "err")

    elapsed = round(time.time() - start_time, 2)
    print(f"\n{Fore.GREEN}{'═'*55}")
    print(f"  Analysis complete in {elapsed}s")
    print(f"  Results saved to: {args.output}")
    print(f"{'═'*55}{Style.RESET_ALL}\n")

    return results


def main():
    print(Fore.CYAN + BANNER + Style.RESET_ALL)

    args = parse_arguments()

    # Validate before doing anything
    errors = validate_args(args)
    if errors:
        for err in errors:
            status(err, "err")
        sys.exit(1)

    print_config(args)

    # Confirm before starting on live device
    if args.live:
        status(f"WARNING: Live device mode active on {args.image}", "warn")
        confirm = input(f"{Fore.YELLOW}  Proceed? [y/N]: {Style.RESET_ALL}").strip().lower()
        if confirm != "y":
            status("Aborted by user.", "warn")
            sys.exit(0)

    run_analysis(args)


if __name__ == "__main__":
    main()
