# Phishing Mitigation System

A Chrome extension and PHP backend that check pages using confirmed phishing
feeds, a trusted-domain list, and a calibrated Naive Bayes text classifier.
Scan history and user reports are stored in MySQL and displayed in `backend/audit.php`.

## Requirements

- PHP 8 or later with PDO MySQL and mbstring.
- MySQL or MariaDB.
- Chrome or another browser supporting Manifest V3 extensions.
- zlib for importing datasets and refreshing feeds; GD for regenerating icons.

The classifier has no Composer dependencies. A trained model is included at
`backend/training/model/model.json`.

## Backend setup

1. Copy `backend/` to `C:\laragon\www\backend` and start the web server and MySQL.
2. Check the database settings in `backend/config/config.php`.
3. Import `database/schema.sql` using HeidiSQL, phpMyAdmin, or the MySQL client.
4. Confirm that `http://backend.test/audit.php` opens.

With Laragon auto virtual hosts enabled, the classification endpoint is
`http://backend.test/api/classify.php`. For a local PHP development server,
run `php -S localhost:8000 -t backend` from this directory.

Test the API with a JSON POST containing `page_url` and `page_text`:

```sh
curl -X POST http://backend.test/api/classify.php \
  -H 'Content-Type: application/json' \
  -d '{"page_url":"https://example.com","page_text":"Your account will be suspended unless you verify your password immediately. Open the security portal now to confirm your account details and restore access."}'
```

## Extension setup

1. Check `API_ENDPOINTS` in `extension/background.js`. It tries local server
   addresses and `backend.test`, remembering the first working endpoint.
2. Open `chrome://extensions`, enable Developer mode, and select **Load unpacked**.
3. Select the `extension/` directory and visit a page to scan it.

The popup shows the latest result and offers a rescan. To preview the interface
without a backend, temporarily set `MOCK_MODE = true` in `background.js`.

## Classification

1. A URL matching a fresh PhishTank or OpenPhish entry is blocked. Feed entries
   older than 48 hours are ignored. Known phishing URLs cannot be marked safe.
2. Domains in `backend/config/trusted_domains.txt` bypass text classification.
   Entries include subdomains; a leading `!` excludes a domain. On trusted sites,
   password and card forms submitting to untrusted hosts or email addresses
   trigger a warning. The extension reads destinations, never entered values.
3. Other pages are classified using the first 200 words. Fewer than 20 usable
   features gives an inconclusive result. A calibrated phishing probability of
   at least 0.70 triggers a warning.

The backend attempts to record each verdict in `scan_log`. Database logging
failures do not interrupt classification. The form check cannot detect collection
on the same trusted site or transmission through scripts instead of form targets.

Users can mark a warned page safe in their own browser. Trust applies to its
origin and path, ignoring query strings and fragments. The extension sends the
URL, verdict, and page text to `api/report.php` for storage in `mistake_report`.
Reports require manual review and never retrain the model automatically. The
popup's **Stop trusting this page** action removes the local override.

## Training and evaluation

Run these commands from `backend/`:

```sh
php training/import_dataset.php
php training/train.php
php training/benchmark.php
php training/evaluate.php
php training/quick_test.php "Your account will be suspended unless you verify your password immediately"
```

Training combines 20,456 pages from the
[PhreshPhish dataset](https://huggingface.co/datasets/phreshphish/phreshphish)
(CC-BY-4.0, for anti-phishing research) with 115 hand-written samples. Features
appearing in fewer than three documents are discarded. Platt scaling is fitted
using held-out websites, with displayed probabilities bounded to 0.1%–99.9%.

Previously recorded results on the independent 2,210-page benchmark were 86.7%
accuracy, 96.8% precision, 60.4% phishing recall, and a 0.9% false-positive rate.
Five-fold cross-validation recorded 90.0% accuracy. These figures exclude the
known-URL feed check; rerun evaluation after changing the model or training data.

Refresh the confirmed phishing feeds before a demo:

```sh
php training/refresh_feeds.php
```

Downloads are stored in `backend/data/`. Failed downloads preserve the last valid
copy, subject to the 48-hour freshness limit. The refresh script contacts feed
providers rather than the listed phishing websites.

## Testbench

`testbench/` and `backend/testbench/` contain matching scenarios and an extension
UI preview. With `backend/` served at the document root on port 8000, open
`http://trusted-demo.localhost:8000/testbench/hacked_trusted_site.html` to test
off-site form detection. The demo host is on the trusted list; its login form
submits to `collect-passwords.example`. On the same host,
`unn_legitimate_login.html` demonstrates a trusted login page.
