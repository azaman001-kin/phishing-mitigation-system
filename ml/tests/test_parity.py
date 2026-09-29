#!/usr/bin/env python3
"""
Tokeniser parity harness.

Runs the same strings through his real TextPreprocessor.php and through our
Python port, and fails loudly on any difference.

This matters because his PHP tokenises at inference time while we tokenise at
training time. If the two disagree, the vocabulary keys in model.json will not
match the strings PHP looks up at predict time, every mismatched token silently
scores as unseen, and accuracy degrades with no error anywhere. There is no way
to notice that from the outside, so it gets a test.

PHP runs from the local binary if one is installed, otherwise from the php:8-cli
container. Nothing in backend/ is modified.

    python ml/tests/test_parity.py
"""

import json
import pathlib
import shutil
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "ml" / "src"))

from preprocess import preprocess  # noqa: E402

PHP_SCRIPT = REPO / "ml" / "tests" / "php_tokenize.php"

CASES: list[tuple[str, str]] = [
    ("plain phishing text",
     "URGENT: Your account will be suspended within 24 hours unless you verify."),
    ("plain legitimate text",
     "Welcome to our online store. Browse our latest products and collections."),

    # Punctuation becomes a space, so hyphenated words split into two tokens.
    ("hyphen splits", "Re-verify your e-mail address now"),
    ("url", "Click http://bit.ly/x9-Zq?ref=1 to confirm"),
    ("email address", "Contact support@firstbank-secure.com immediately"),
    ("currency and percent", "Transfer $1,500.00 now — 100% guaranteed"),

    # Tokens of length 1 are dropped, so this should yield only "cd".
    ("single chars dropped", "a b c cd e"),
    ("digits kept", "code 4 42 verify 7"),

    # The whole stop word list, which should reduce to nothing at all.
    ("all stop words", "the is and a an of to in it on for with as at by this that"),

    # Non-breaking space: PHP's replace step runs under /u (so \s matches it and
    # it survives), but the split step has no /u (so it is NOT a split point).
    # The NBSP therefore stays inside the token. Web pages are full of &nbsp;.
    ("nbsp inside token", "verify account suspended"),
    ("nbsp run", "click  here now"),
    ("other unicode space", "verify account now"),

    ("tabs and newlines", "verify\taccount\nsuspended\r\nnow"),
    ("vertical tab", "verify\x0baccount now"),

    ("accented latin", "Vérifiez votre compte café immédiatement"),
    ("german sharp s", "Straße GROSSBUCHSTABEN ẞ"),
    ("turkish dotted i", "İSTANBUL Iıi İ"),
    ("cyrillic", "Подтвердите вашу учетную запись"),
    ("greek", "Επιβεβαιώστε τον λογαριασμό σας"),
    ("arabic rtl", "تحقق من حسابك الآن"),
    ("cjk", "请立即验证您的账户"),
    ("emoji stripped", "⚠️ Verify now 🔒 account suspended"),
    ("combining marks", "café verify"),
    ("fullwidth digits", "verify ４２ account"),

    ("empty string", ""),
    ("whitespace only", "   \t\n  "),
    ("punctuation only", "!!! ??? ---"),
    ("mixed case", "VeRiFy YoUr AcCoUnT"),
    ("repeated spaces", "verify     account      now"),
    ("leading trailing space", "   verify account   "),
]


def run_php(inputs: list[str]) -> list[list[str]]:
    payload = json.dumps(inputs)
    if shutil.which("php"):
        cmd = ["php", str(PHP_SCRIPT)]
        runner = "local php"
    else:
        cmd = [
            "docker", "run", "--rm", "-i",
            "-v", f"{REPO}:/repo", "-w", "/repo",
            "php:8-cli", "php", "ml/tests/php_tokenize.php",
        ]
        runner = "php:8-cli container"
    print(f"PHP runner: {runner}")
    proc = subprocess.run(cmd, input=payload, capture_output=True, text=True)
    if proc.returncode != 0:
        sys.exit(f"PHP side failed:\n{proc.stderr}")
    return json.loads(proc.stdout)


def main() -> int:
    labels = [label for label, _ in CASES]
    inputs = [text for _, text in CASES]

    php_results = run_php(inputs)
    py_results = [preprocess(text) for text in inputs]

    failures = []
    for label, text, want, got in zip(labels, inputs, php_results, py_results):
        if want != got:
            failures.append((label, text, want, got))

    for label, text, want, got in failures:
        print(f"\nMISMATCH: {label}")
        print(f"  input : {text!r}")
        print(f"  php   : {want}")
        print(f"  python: {got}")

    total = len(CASES)
    passed = total - len(failures)
    print(f"\n{passed}/{total} cases match.")
    if failures:
        print("Tokenisers disagree. Fix ml/src/preprocess.py to match the PHP, "
              "not the other way round.")
        return 1
    print("Tokenisers agree.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
