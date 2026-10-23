<?php
declare(strict_types=1);

/**
 * Writes the real web pages from datasets/phreshphish_training.jsonl.gz into
 * corpus/phishing and corpus/legitimate as pp_*.txt files, next to the
 * hand-written samples, so train.php learns from both.
 *
 * Usage: php training/import_dataset.php
 */

$source = __DIR__ . '/datasets/phreshphish_training.jsonl.gz';
$corpus = __DIR__ . '/corpus';

$in = gzopen($source, 'rb');
if ($in === false) {
    fwrite(STDERR, "Cannot open {$source}\n");
    exit(1);
}

foreach (['phishing', 'legitimate'] as $class) {
    if (!is_dir("{$corpus}/{$class}")) {
        mkdir("{$corpus}/{$class}", 0755, true);
    }
    foreach (glob("{$corpus}/{$class}/pp_*.txt") as $old) {
        unlink($old);
    }
}

$written = ['phishing' => 0, 'legitimate' => 0];
while (($line = gzgets($in)) !== false) {
    $row = json_decode($line, true);
    // Some archived pages have no visible text; they carry no evidence.
    if (!is_array($row) || !isset($written[$row['label'] ?? '']) || trim($row['text'] ?? '') === '') {
        continue;
    }
    $class = $row['label'];
    $n = ++$written[$class];
    file_put_contents(sprintf('%s/%s/pp_%05d.txt', $corpus, $class, $n), $row['text']);
}
gzclose($in);

echo "Imported {$written['phishing']} phishing and {$written['legitimate']} legitimate pages into corpus/.\n";
echo "Next: php training/train.php\n";
