#!/usr/bin/env python3
"""
fix_extensions.py — Detect and fix files with wrong extensions.

Uses magic bytes (file signatures) to identify the true file type,
then renames files whose extension doesn't match.

Usage:
    python fix_extensions.py [directory] [options]

Options:
    --dry-run       Show what would be renamed without making changes (default)
    --fix           Actually rename the files
    --recursive     Scan subdirectories
    --report FILE   Save a CSV report of findings to FILE
    --skip EXT      Comma-separated list of extensions to skip (e.g. --skip .bak,.tmp)
    --verbose       Print details for every file, not just mismatches

Examples:
    python fix_extensions.py ~/Downloads --dry-run
    python fix_extensions.py ~/Documents --fix --recursive
    python fix_extensions.py . --fix --report results.csv
"""

import argparse
import csv
import os
import shutil
import struct
import sys
from pathlib import Path
from typing import Optional


# ---------------------------------------------------------------------------
# Magic-byte signatures
# Each entry: (bytes_to_read, offset, signature_bytes_or_list, true_extension)
# offset is where in the file to look (usually 0)
# ---------------------------------------------------------------------------
SIGNATURES = [
    # ── Images ──────────────────────────────────────────────────────────────
    (4,  0, b'\x89PNG',              '.png'),
    (3,  0, b'\xff\xd8\xff',         '.jpg'),
    (6,  0, b'GIF87a',              '.gif'),
    (6,  0, b'GIF89a',              '.gif'),
    (4,  0, b'RIFF',                '.webp'),   # refined below
    (4,  0, b'II\x2a\x00',          '.tiff'),
    (4,  0, b'MM\x00\x2a',          '.tiff'),
    (2,  0, b'BM',                   '.bmp'),
    (4,  0, b'\x00\x00\x01\x00',    '.ico'),
    (4,  0, b'\x00\x00\x02\x00',    '.ico'),

    # ── Audio / Video ────────────────────────────────────────────────────────
    (4,  0, b'fLaC',                '.flac'),
    (3,  0, b'ID3',                  '.mp3'),
    (2,  0, b'\xff\xfb',            '.mp3'),
    (2,  0, b'\xff\xf3',            '.mp3'),
    (2,  0, b'\xff\xf2',            '.mp3'),
    (4,  0, b'OggS',                '.ogg'),
    (4,  0, b'RIFF',                '.wav'),    # refined below
    (4,  0, b'\x1a\x45\xdf\xa3',   '.mkv'),
    (8,  4, b'ftyp',                '.mp4'),    # refined below

    # ── Documents ────────────────────────────────────────────────────────────
    (4,  0, b'%PDF',                '.pdf'),
    # WordPerfect — must come BEFORE the OLE2 check so WPD files aren't
    # misidentified as .doc when wrapped in an OLE2 container (WP6+)
    (4,  0, b'\xff\x57\x50\x43',   '.wpd'),    # WP5.x / WP6+ native header
    (4,  0, b'\x1e\x00\x00\x00',   '.wpd'),    # WordPerfect for DOS (WP4.x)
    (3,  0, b'\xff\x57\x50',       '.wpd'),    # WP secondary variant
    (4,  0, b'\xd0\xcf\x11\xe0',   '.doc'),    # legacy Office (also .xls, .ppt) — refined below
    (4,  0, b'PK\x03\x04',         '.zip'),    # also docx/xlsx/pptx/jar/apk — refined below

    # ── Archives ─────────────────────────────────────────────────────────────
    (6,  0, b'7z\xbc\xaf\x27\x1c', '.7z'),
    (3,  0, b'BZh',                 '.bz2'),
    (4,  0, b'\x1f\x8b\x08',       '.gz'),
    (6,  0, b'Rar!\x1a\x07',       '.rar'),
    (5,  0, b'ustar',              '.tar'),
    (4,  0, b'xar!',               '.xar'),
    (4,  0, b'\xfd7zXZ',           '.xz'),

    # ── Code / Text (heuristic) ──────────────────────────────────────────────
    (14, 0, b'#!/usr/bin/env python', '.py'),
    (10, 0, b'#!/usr/bin/python',    '.py'),
    (2,  0, b'#!',                   None),     # generic shebang — skip

    # ── Executables ──────────────────────────────────────────────────────────
    (4,  0, b'\x7fELF',             '.elf'),
    (2,  0, b'MZ',                   '.exe'),
    (4,  0, b'\xca\xfe\xba\xbe',   '.class'),  # Java class
    (4,  0, b'\xfe\xed\xfa\xce',   '.dylib'),  # macOS Mach-O
    (4,  0, b'\xfe\xed\xfa\xcf',   '.dylib'),

    # ── Fonts ────────────────────────────────────────────────────────────────
    (4,  0, b'wOFF',                '.woff'),
    (4,  0, b'wOF2',                '.woff2'),
    (4,  0, b'\x00\x01\x00\x00',   '.ttf'),
    (4,  0, b'OTTO',                '.otf'),

    # ── SQLite ───────────────────────────────────────────────────────────────
    (6,  0, b'SQLite',              '.sqlite'),

    # ── XML / HTML (text-based, lower priority) ──────────────────────────────
    (5,  0, b'<?xml',               '.xml'),
    (6,  0, b'<html>',              '.html'),
    (7,  0, b'<!DOCTYPE',           '.html'),
]

# Known ZIP-based formats detected by internal path patterns
ZIP_SUBTYPES = {
    'word/':        '.docx',
    'xl/':          '.xlsx',
    'ppt/':         '.pptx',
    'META-INF/':    '.jar',   # also .apk — prefer .jar for generic
    'mimetype':     '_epub',  # will check content
}

# RIFF subtypes at bytes 8–12
RIFF_SUBTYPES = {
    b'WAVE': '.wav',
    b'WEBP': '.webp',
    b'AVI ': '.avi',
}

# ftyp (MP4 family) at bytes 8–12
FTYP_SUBTYPES = {
    b'M4V ': '.m4v',
    b'M4A ': '.m4a',
    b'isom': '.mp4',
    b'mp42': '.mp4',
    b'avc1': '.mp4',
    b'qt  ': '.mov',
    b'3gp5': '.3gp',
    b'3g2a': '.3g2',
    b'f4v ': '.f4v',
}

# Legacy OLE2 (.doc/.xls/.ppt) — differentiated by CLSID at offset 0x50 (80)
OLE2_CLSID_EXT = {
    # Truncated GUIDs (first 4 bytes of CLSID)
    b'\x06\x09\x02\x00': '.doc',
    b'\x10\x08\x02\x00': '.doc',
    b'\x20\x08\x02\x00': '.doc',
    b'\xec\xa5\xc1\x01': '.ppt',
    b'\x00\x6f\x61\x17': '.xls',
}

# Canonical extensions per MIME (for normalising variants like .jpeg→.jpg)
CANONICAL = {
    '.jpeg': '.jpg',
    '.jpe':  '.jpg',
    '.jfif': '.jpg',
    '.tif':  '.tiff',
    '.htm':  '.html',
    '.tar.gz': '.tgz',
    '.wp':   '.wpd',    # WordPerfect short extension
    '.wp5':  '.wpd',    # WordPerfect 5.x explicit version extension
    '.wp6':  '.wpd',    # WordPerfect 6.x explicit version extension
}


# ---------------------------------------------------------------------------
# Core detection
# ---------------------------------------------------------------------------

def _read_bytes(path: Path, count: int, offset: int = 0) -> bytes:
    try:
        with open(path, 'rb') as f:
            if offset:
                f.seek(offset)
            return f.read(count)
    except (OSError, IOError):
        return b''


def _detect_zip_subtype(path: Path) -> str:
    """Open the ZIP and inspect member names to identify docx/xlsx/pptx/jar/epub."""
    import zipfile
    try:
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
            for name in names:
                for prefix, ext in ZIP_SUBTYPES.items():
                    if name.startswith(prefix):
                        if ext == '_epub':
                            # Check mimetype file
                            try:
                                mime = zf.read('mimetype').strip()
                                if b'epub' in mime:
                                    return '.epub'
                            except Exception:
                                pass
                            return '.zip'
                        return ext
    except Exception:
        pass
    return '.zip'


def _detect_riff_subtype(path: Path) -> str:
    form = _read_bytes(path, 4, offset=8)
    return RIFF_SUBTYPES.get(form, '.riff')


def _detect_ftyp_subtype(path: Path) -> str:
    brand = _read_bytes(path, 4, offset=8)
    return FTYP_SUBTYPES.get(brand, '.mp4')


def _is_wordperfect_ole2(path: Path) -> bool:
    """
    Some WP6+ files are wrapped in an OLE2 container.
    Detect them by scanning the first 4 KB for the WPC magic bytes.
    """
    chunk = _read_bytes(path, 4096)
    return b'\xff\x57\x50\x43' in chunk


def _detect_ole2_subtype(path: Path) -> str:
    # Check for OLE2-wrapped WordPerfect before consulting the CLSID table
    if _is_wordperfect_ole2(path):
        return '.wpd'
    clsid = _read_bytes(path, 4, offset=80)
    return OLE2_CLSID_EXT.get(clsid, '.doc')  # default to .doc if unknown


def detect_true_extension(path: Path) -> Optional[str]:
    """
    Return the correct file extension (including dot) for *path*,
    or None if the type cannot be determined.
    """
    header = _read_bytes(path, 16)
    if not header:
        return None

    for read_len, offset, sig, ext in SIGNATURES:
        chunk = _read_bytes(path, read_len, offset) if offset else header[:read_len]
        if chunk.startswith(sig) if isinstance(sig, bytes) else chunk == sig:
            if ext is None:
                return None  # explicitly skip (e.g. generic shebang)
            # Refine ambiguous types
            if ext == '.zip':
                return _detect_zip_subtype(path)
            if ext == '.webp' and sig == b'RIFF':
                return _detect_riff_subtype(path)
            if ext == '.wav' and sig == b'RIFF':
                return _detect_riff_subtype(path)
            if ext == '.mp4':
                return _detect_ftyp_subtype(path)
            if ext == '.doc' and sig == b'\xd0\xcf\x11\xe0':
                return _detect_ole2_subtype(path)
            return ext

    # Heuristic: if the file is valid UTF-8 text, keep as-is (don't rename)
    try:
        with open(path, 'rb') as f:
            sample = f.read(4096)
        sample.decode('utf-8')
        return None  # It's text; don't guess extension
    except (UnicodeDecodeError, OSError):
        pass

    return None


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------

def scan_directory(directory: Path, recursive: bool, skip_exts: set) -> list[dict]:
    """Walk *directory* and return a list of result dicts."""
    results = []
    pattern = '**/*' if recursive else '*'

    for entry in sorted(directory.glob(pattern)):
        if not entry.is_file():
            continue
        current_ext = ''.join(entry.suffixes).lower() or '(none)'
        current_ext_norm = CANONICAL.get(current_ext, current_ext)

        if current_ext in skip_exts or current_ext_norm in skip_exts:
            continue

        true_ext = detect_true_extension(entry)
        if true_ext is None:
            status = 'unknown'
        elif current_ext_norm == true_ext:
            status = 'ok'
        elif current_ext == '(none)':
            status = 'missing'
        else:
            status = 'mismatch'

        results.append({
            'path':        str(entry),
            'filename':    entry.name,
            'current_ext': current_ext,
            'true_ext':    true_ext or '?',
            'status':      status,
        })

    return results


# ---------------------------------------------------------------------------
# Renaming
# ---------------------------------------------------------------------------

def build_new_path(entry: Path, true_ext: str) -> Path:
    """Compute a non-colliding rename target."""
    # Strip ALL suffixes to get the bare stem for multi-dot names like a.tar.gz
    stem = entry.name
    for suffix in entry.suffixes:
        stem = stem[: -len(suffix)]
    if not stem:
        stem = 'file'

    candidate = entry.parent / (stem + true_ext)
    counter = 1
    while candidate.exists() and candidate != entry:
        candidate = entry.parent / f'{stem}_{counter}{true_ext}'
        counter += 1
    return candidate


def fix_file(entry: Path, true_ext: str, dry_run: bool) -> tuple[str, str]:
    """Rename *entry* to have *true_ext*. Returns (old_name, new_name)."""
    new_path = build_new_path(entry, true_ext)
    if dry_run:
        return entry.name, new_path.name
    try:
        entry.rename(new_path)
        return entry.name, new_path.name
    except OSError as e:
        return entry.name, f'ERROR: {e}'


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def print_summary(results: list[dict], dry_run: bool, verbose: bool):
    total    = len(results)
    ok       = sum(1 for r in results if r['status'] == 'ok')
    mismatch = sum(1 for r in results if r['status'] in ('mismatch', 'missing'))
    unknown  = sum(1 for r in results if r['status'] == 'unknown')

    print()
    print('─' * 60)
    print(f'  Files scanned : {total}')
    print(f'  Correct       : {ok}')
    print(f'  Wrong/missing : {mismatch}')
    print(f'  Unknown type  : {unknown}')
    print('─' * 60)

    if verbose:
        for r in results:
            marker = {'ok': '✓', 'mismatch': '✗', 'missing': '⚠', 'unknown': '?'}[r['status']]
            print(f"  {marker}  {r['filename']:<40}  {r['current_ext']:<10} → {r['true_ext']}")
    else:
        mismatches = [r for r in results if r['status'] in ('mismatch', 'missing')]
        for r in mismatches:
            print(f"  ✗  {r['filename']:<40}  {r['current_ext']:<10} → {r['true_ext']}")

    if not dry_run and mismatch:
        print()
        print('  Files renamed above.')
    elif dry_run and mismatch:
        print()
        print('  Dry run — no files were changed. Re-run with --fix to rename.')
    print()


def write_csv(results: list[dict], report_path: str):
    with open(report_path, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=['path', 'filename', 'current_ext', 'true_ext', 'status'])
        writer.writeheader()
        writer.writerows(results)
    print(f'  Report saved → {report_path}')


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_args():
    p = argparse.ArgumentParser(
        description='Detect and fix files with wrong extensions.',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument('directory', nargs='?', default='.', help='Directory to scan (default: current directory)')
    p.add_argument('--fix',       action='store_true', help='Actually rename mismatched files')
    p.add_argument('--dry-run',   action='store_true', default=True, help='Preview changes without renaming (default)')
    p.add_argument('--recursive', action='store_true', help='Scan subdirectories')
    p.add_argument('--report',    metavar='FILE', help='Save CSV report to FILE')
    p.add_argument('--skip',      metavar='EXTS', help='Comma-separated extensions to ignore (e.g. .bak,.tmp)')
    p.add_argument('--verbose',   action='store_true', help='Show all files, not just mismatches')
    return p.parse_args()


def main():
    args = parse_args()
    dry_run = not args.fix  # --fix disables dry-run

    directory = Path(args.directory).resolve()
    if not directory.is_dir():
        print(f'Error: "{directory}" is not a directory.', file=sys.stderr)
        sys.exit(1)

    skip_exts = set()
    if args.skip:
        for e in args.skip.split(','):
            e = e.strip()
            if e and not e.startswith('.'):
                e = '.' + e
            skip_exts.add(e.lower())

    mode = 'DRY RUN (preview only)' if dry_run else 'FIX MODE (renaming files)'
    print(f'\nfix_extensions.py — {mode}')
    print(f'Directory : {directory}')
    print(f'Recursive : {args.recursive}')
    if skip_exts:
        print(f'Skipping  : {", ".join(sorted(skip_exts))}')
    print()

    print('Scanning files…')
    results = scan_directory(directory, args.recursive, skip_exts)

    if not dry_run:
        for r in results:
            if r['status'] in ('mismatch', 'missing'):
                entry    = Path(r['path'])
                true_ext = r['true_ext']
                old, new = fix_file(entry, true_ext, dry_run=False)
                r['renamed_to'] = new
                print(f'  Renamed: {old} → {new}')

    print_summary(results, dry_run, args.verbose)

    if args.report:
        write_csv(results, args.report)


if __name__ == '__main__':
    main()
