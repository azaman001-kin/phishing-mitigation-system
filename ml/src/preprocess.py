"""Tokenize training text consistently with PHP TextPreprocessor.

Update both implementations together and run tests/test_parity.py.
"""

import regex

# Keep synchronized with TextPreprocessor::STOP_WORDS.
STOP_WORDS = frozenset([
    'the', 'is', 'and', 'a', 'an', 'of', 'to', 'in', 'it', 'on', 'for', 'with', 'as',
    'at', 'by', 'this', 'that', 'be', 'are', 'was', 'were', 'from', 'or', 'but',
    'not', 'have', 'has', 'had', 'you', 'your', 'we', 'our', 'i', 'they', 'their',
    'will', 'would', 'can', 'could', 'do', 'does', 'did', 'if', 'than', 'then',
    'so', 'no', 'yes', 'all', 'any', 'been', 'being', 'into', 'out', 'up', 'down',
])

# Use regex for the Unicode character classes supported by PHP.
_NON_TOKEN_CHAR = regex.compile(r'[^\p{L}\p{N}\s]')

# Split Unicode whitespace, including browser non-breaking spaces.
_UNICODE_SPACE_RUN = regex.compile(r'\s+')


def preprocess(text: str) -> list[str]:
    """Lowercase, strip punctuation, remove stop words, tokenise."""
    text = text.lower()
    text = _NON_TOKEN_CHAR.sub(' ', text)
    tokens = [t for t in _UNICODE_SPACE_RUN.split(text.strip(" \t\n\r\0\v")) if t]  # PHP trim + PREG_SPLIT_NO_EMPTY
    return [t for t in tokens if t not in STOP_WORDS and len(t) > 1]
