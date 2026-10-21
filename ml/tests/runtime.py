"""Locate the PHP used by tests on Linux, macOS or Windows.

Order: PHISHING_PHP, this repository's local build, then php on PATH. Plain Windows
PHP zips ship without mbstring enabled, so it is switched on per command when needed.
"""
import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _runs(command):
    try:
        return subprocess.run(command, capture_output=True).returncode == 0
    except OSError:
        return False


def find_php():
    """PHP command as a list, or None when no usable PHP exists."""
    local = ROOT / 'ml/.runtime/php-8.4.26/sapi/cli/php'
    for candidate in (os.environ.get('PHISHING_PHP'), str(local) if local.exists() else None, shutil.which('php')):
        if candidate and _runs([candidate, '-v']):
            if _runs([candidate, '-r', 'exit(extension_loaded("mbstring") ? 0 : 1);']):
                return [candidate]
            ext = subprocess.run([candidate, '-r', 'echo dirname(PHP_BINARY) . DIRECTORY_SEPARATOR . "ext";'],
                                 capture_output=True, text=True).stdout
            return [candidate, '-d', f'extension_dir={ext}', '-d', 'extension=mbstring']
    return None


def php_command():
    command = find_php()
    if command is None:
        raise SystemExit('PHP not found: install PHP 8.1+, put it on PATH, or set PHISHING_PHP')
    return command
