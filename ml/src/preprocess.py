"""
Python port of backend/src/TextPreprocessor.php.

His PHP does the tokenising at inference time; this module must produce
byte-identical tokens at training time, or the vocabulary keys written into
model.json will not match the strings PHP looks up, and every mismatched
token silently falls through to a count of zero.

Every step below mirrors the PHP line for line. Do not "improve" any of it.
Run tests/test_parity.py after any change.
"""

import re

import regex

# Copied verbatim from TextPreprocessor::STOP_WORDS. Not NLTK's list.
STOP_WORDS = frozenset([
    'the', 'is', 'and', 'a', 'an', 'of', 'to', 'in', 'it', 'on', 'for', 'with', 'as',
    'at', 'by', 'this', 'that', 'be', 'are', 'was', 'were', 'from', 'or', 'but',
    'not', 'have', 'has', 'had', 'you', 'your', 'we', 'our', 'i', 'they', 'their',
    'will', 'would', 'can', 'could', 'do', 'does', 'did', 'if', 'than', 'then',
    'so', 'no', 'yes', 'all', 'any', 'been', 'being', 'into', 'out', 'up', 'down',
])

# preg_replace('/[^\p{L}\p{N}\s]/u', ' ', $text)
#
# The /u modifier switches PCRE2 into UTF + UCP mode, which makes \s match
# Unicode whitespace (NBSP included). The `regex` module's \s is Unicode-aware
# by default, so it matches. Python's built-in `re` has no \p{L} at all, which
# is why this module exists as a dependency.
_NON_TOKEN_CHAR = regex.compile(r'[^\p{L}\p{N}\s]')

# preg_split('/\s+/', ...)
#
# Note the missing /u on the PHP side: this split is ASCII-only whitespace.
# A non-breaking space therefore survives the step above AND is not a split
# point here, so it stays *inside* a token. Web pages are full of &nbsp;, so
# this asymmetry is load-bearing, not a curiosity. Matching it is why the
# character class is spelled out instead of using \s.
_ASCII_SPACE_RUN = re.compile(r'[ \t\n\r\f\v]+')


def preprocess(text: str) -> list[str]:
    """Lowercase, strip punctuation, remove stop words, tokenise."""
    text = text.lower()                        # mb_strtolower
    text = _NON_TOKEN_CHAR.sub(' ', text)
    tokens = [t for t in _ASCII_SPACE_RUN.split(text.strip()) if t]  # PREG_SPLIT_NO_EMPTY
    return [t for t in tokens if t not in STOP_WORDS and len(t) > 1]
