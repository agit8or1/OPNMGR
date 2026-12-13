<?php
/**
 * CI only (3.94.0): turn the step records written by scripts/ci/step_shell.sh into
 *   - a Markdown table in the job summary ($GITHUB_STEP_SUMMARY): one row per suite, with checks passed and failed,
 *     duration and the first failures;
 *   - a JUnit XML file (argument 1, default $RUNNER_TEMP/junit.xml) for the uploaded artifact.
 * A suite whose step failed without printing "N passed, M failed" is reported as an error, never as a pass.
 * Exit status is 0: the suites' own steps already decide the job's result; this step only reports.
 */
if (PHP_SAPI !== 'cli') {
    exit(1);
}
$dir = (getenv('RUNNER_TEMP') ?: '/tmp') . '/test-results';
$out = $argv[1] ?? ((getenv('RUNNER_TEMP') ?: '/tmp') . '/junit.xml');
$job = getenv('OPNMGR_REPORT_JOB') ?: 'tests';

$suites = [];
foreach (glob($dir . '/*.script') ?: [] as $scriptFile) {
    $base = substr($scriptFile, 0, -7);
    $script = (string)file_get_contents($scriptFile);
    if (!preg_match_all('#(?:php|python3)(?:\s+-\S+)*\s+((?:tests|tools)/[\w./-]+?(?:_test\.php|test_\w+\.py))#', $script, $m)) {
        continue;
    }
    $meta = @parse_ini_file($base . '.meta') ?: ['rc' => 'missing', 'seconds' => 0];
    $log = (string)@file_get_contents($base . '.log');
    $passed = $failed = null;
    if (preg_match_all('/^\s*(\d+) passed, (\d+) failed/m', $log, $pm, PREG_SET_ORDER)) {
        foreach ($pm as $row) { $passed = ($passed ?? 0) + (int)$row[1]; $failed = ($failed ?? 0) + (int)$row[2]; }
    }
    preg_match_all('/^\s*(?:FAILED: |FAIL:? )(.{1,200})$/m', $log, $fm);
    $suites[] = [
        'name' => implode(', ', array_unique($m[1])),
        'rc' => (string)$meta['rc'],
        'seconds' => (int)$meta['seconds'],
        'passed' => $passed,
        'failed' => $failed,
        'failures' => array_slice(array_unique($fm[1] ?? []), 0, 5),
    ];
}
usort($suites, fn($a, $b) => strcmp($a['name'], $b['name']));

$totP = $totF = $errors = 0;
$md = "### Test report: {$job}\n\n| Suite | Result | Passed | Failed | Seconds |\n|---|---|---:|---:|---:|\n";
$xml = new XMLWriter();
$xml->openMemory();
$xml->setIndent(true);
$xml->startDocument('1.0', 'UTF-8');
$xml->startElement('testsuites');
$xml->writeAttribute('name', $job);
foreach ($suites as $s) {
    $ok = $s['rc'] === '0';
    $totP += (int)$s['passed'];
    $totF += (int)$s['failed'];
    $result = $ok ? 'pass' : (($s['failed'] ?? 0) > 0 ? 'FAIL' : 'ERROR');
    $errors += $ok ? 0 : 1;
    $md .= sprintf("| `%s` | %s | %s | %s | %d |\n", $s['name'], $result, $s['passed'] ?? '-', $s['failed'] ?? '-', $s['seconds']);
    $xml->startElement('testsuite');
    $xml->writeAttribute('name', $s['name']);
    $xml->writeAttribute('tests', (string)max(1, (int)$s['passed'] + (int)$s['failed']));
    $xml->writeAttribute('failures', (string)(int)$s['failed']);
    $xml->writeAttribute('errors', $ok || ($s['failed'] ?? 0) > 0 ? '0' : '1');
    $xml->writeAttribute('time', (string)$s['seconds']);
    $xml->startElement('testcase');
    $xml->writeAttribute('classname', $job);
    $xml->writeAttribute('name', $s['name']);
    if (!$ok) {
        $xml->startElement(($s['failed'] ?? 0) > 0 ? 'failure' : 'error');
        $xml->writeAttribute('message', 'exit status ' . $s['rc']);
        $xml->text(implode("\n", $s['failures']));
        $xml->endElement();
    }
    $xml->endElement();
    $xml->endElement();
}
$xml->endElement();
file_put_contents($out, $xml->outputMemory());

$md .= sprintf("\n**%d suites, %d checks passed, %d failed, %d suites not passing.**\n", count($suites), $totP, $totF, $errors);
foreach ($suites as $s) {
    if ($s['rc'] !== '0' && $s['failures']) {
        $md .= "\n<details><summary>{$s['name']}</summary>\n\n```\n" . implode("\n", $s['failures']) . "\n```\n</details>\n";
    }
}
$summary = getenv('GITHUB_STEP_SUMMARY');
if ($summary) {
    file_put_contents($summary, $md, FILE_APPEND);
}
echo $md;
exit(0);
