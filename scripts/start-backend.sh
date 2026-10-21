#!/bin/sh
# Starts the phishing backend on http://127.0.0.1:8088 for the Chrome extension (Linux/macOS).
# Uses PHISHING_PHP if set, else this repository's local PHP build, else php on PATH.
dir=$(cd "$(dirname "$0")" && pwd)
php=${PHISHING_PHP:-}
local_php="$dir/../ml/.runtime/php-8.4.26/sapi/cli/php"
if [ -z "$php" ] && [ -x "$local_php" ]; then php=$local_php; fi
if [ -z "$php" ]; then php=$(command -v php); fi
if [ -z "$php" ]; then echo "PHP 8.1 or newer not found; install it or set PHISHING_PHP" >&2; exit 1; fi
exec "$php" "$dir/start-backend.php" "$@"
