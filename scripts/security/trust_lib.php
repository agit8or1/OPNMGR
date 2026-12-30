<?php
/**
 * Public security evidence contract, security/trust-v1.json: validation, deterministic build, live overlay and the
 * "security-relevant code changed without a trust review" reconciliation. Shared by scripts/security/trust_build.php,
 * scripts/security/check_destinations.php and tests/trust_contract_test.php. No database, no network.
 *
 * The contract (schemaVersion 1) is built only from the human-reviewed inputs in security/inputs/*.json. Input items
 * may carry extra keys starting with "_" (dashboard and inventory details, reviewed with the item); they are rendered
 * into docs/OUTBOUND_CONNECTIONS.md and docs/SECURITY_EVIDENCE.md and stripped from the contract, whose keys are
 * exactly the ones below.
 */

declare(strict_types=1);

const TRUST_SCHEMA_VERSION = 1;
const TRUST_REPO = 'agit8or1/OPNMGR';
const TRUST_ROOT_KEYS = ['schemaVersion', 'repo', 'claims', 'checks', 'connections', 'artifacts', 'policyUrl', 'reportUrl'];
const TRUST_ARRAYS = ['claims', 'checks', 'connections', 'artifacts'];
const TRUST_COMMON_KEYS = ['id', 'version', 'commit', 'reviewedAt', 'evidence', 'status', 'limitations'];
const TRUST_EXTRA_KEYS = [
    'claims' => ['title', 'summary', 'defaultState', 'setup', 'method'],
    'checks' => ['name', 'scope', 'result', 'runUrl'],
    'connections' => ['component', 'destination', 'purpose', 'trigger', 'data', 'disable', 'offlineImpact', 'enabledByDefault'],
    'artifacts' => ['kind', 'url', 'sha256', 'verification'],
];
const TRUST_STATUS = ['verified', 'partial', 'failed', 'unknown', 'stale', 'not_applicable'];
const TRUST_DEFAULT_STATE = ['on', 'off', 'conditional', 'unknown'];
const TRUST_RESULT = ['pass', 'fail', 'skipped', 'cancelled', 'unavailable', 'pending'];
/** Hosts an evidence link may point at. Evidence is public and bound to this repository. */
const TRUST_EVIDENCE_HOSTS = ['github.com', 'api.github.com'];
/** policyUrl may additionally point at the publisher's site. */
const TRUST_POLICY_HOSTS = ['github.com', 'mspzero.com', 'www.mspzero.com'];
const TRUST_INPUT_FILES = ['claims', 'checks', 'connections', 'artifacts'];
const TRUST_OUT_JSON = 'security/trust-v1.json';
const TRUST_OUT_CONNECTIONS = 'docs/OUTBOUND_CONNECTIONS.md';
const TRUST_OUT_EVIDENCE = 'docs/SECURITY_EVIDENCE.md';
/** Hours after asOf at which a current-feed indicator (scanner result, advisory data) is stale. */
const TRUST_FEED_STALE_HOURS = 48;

/**
 * Files whose change can alter what the published evidence describes (update trust, signing, authorisation, the
 * evidence workflows, the outbound HTTP guard and the CSP). A range that touches one of them must change
 * security/inputs/*.json too, or carry a "Trust-review:" trailer.
 */
const TRUST_RELEVANT_PATHS = [
    'inc/agent_update.php', 'inc/release_manifest.php', 'inc/agent_rollout.php', 'inc/fleet_updates.php',
    'plugin/os-opnmanager-agent/src/opnsense/scripts/OPNsense/OPNManagerAgent/manifest_verify.py',
    'config/agent_release_keys.pub', 'inc/permissions.php', 'inc/scope.php',
    '.github/workflows/release.yml', '.github/workflows/msz-source-evidence.yml',
    'inc/integrations/http.php', 'inc/csp.php', 'deploy/opnmanager.cron',
];

/** @return array<string,mixed> */
function trust_read_json(string $path): array
{
    $raw = @file_get_contents($path);
    if ($raw === false) {
        throw new RuntimeException("cannot read {$path}");
    }
    $d = json_decode($raw, true);
    if (!is_array($d)) {
        throw new RuntimeException("{$path} is not a JSON object: " . json_last_error_msg());
    }
    return $d;
}

/**
 * The four input files of a tree.
 * @return array<string, array<string,mixed>>
 */
function trust_load_inputs(string $root): array
{
    $in = [];
    foreach (TRUST_INPUT_FILES as $f) {
        $in[$f] = trust_read_json("{$root}/security/inputs/{$f}.json");
    }
    return $in;
}

/** True for an ISO 8601 UTC timestamp of the exact form 2026-12-29T00:00:00Z that names a real instant. */
function trust_is_utc(mixed $v): bool
{
    if (!is_string($v) || !preg_match('/^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)Z$/', $v, $m)) {
        return false;
    }
    if (!checkdate((int)$m[2], (int)$m[3], (int)$m[1]) || (int)$m[4] > 23 || (int)$m[5] > 59 || (int)$m[6] > 59) {
        return false;
    }
    return true;
}

/**
 * Problems with one public URL: HTTPS, no credentials or port, an allowed host, and (github.com / api.github.com)
 * this repository. $hosts null = the evidence allowlist.
 * @param list<string>|null $hosts
 */
function trust_url_problem(mixed $url, ?array $hosts = null): ?string
{
    if (!is_string($url) || $url === '') {
        return 'is not a URL string';
    }
    $p = parse_url($url);
    if ($p === false || ($p['scheme'] ?? '') !== 'https') {
        return "'{$url}' is not an https URL";
    }
    if (isset($p['user']) || isset($p['pass']) || isset($p['port']) || preg_match('/\s/', $url)) {
        return "'{$url}' carries credentials, a port or whitespace";
    }
    $host = strtolower((string)($p['host'] ?? ''));
    if (!in_array($host, $hosts ?? TRUST_EVIDENCE_HOSTS, true)) {
        return "'{$url}' is on host '{$host}', which is not an allowed evidence host";
    }
    $path = (string)($p['path'] ?? '');
    if ($host === 'github.com' && !str_starts_with($path . '/', '/' . TRUST_REPO . '/')) {
        return "'{$url}' does not belong to " . TRUST_REPO;
    }
    if ($host === 'api.github.com' && !str_starts_with($path . '/', '/repos/' . TRUST_REPO . '/')) {
        return "'{$url}' does not belong to " . TRUST_REPO;
    }
    return null;
}

/**
 * A github.com link into the source at a revision: [sha-or-ref, path]. Null for any other link.
 * @return array{0:string,1:string}|null
 */
function trust_source_link(string $url): ?array
{
    $re = '#^https://github\.com/' . preg_quote(TRUST_REPO, '#') . '/(?:blob|tree)/([^/]+)/([^\#?]*)#';
    return preg_match($re, $url, $m) ? [$m[1], rawurldecode($m[2])] : null;
}

/**
 * Validate a whole contract document (the built trust-v1.json, or a candidate).
 * @param array<string,mixed> $doc
 * @return list<string> problems; empty when valid
 */
function trust_validate(array $doc): array
{
    $p = [];
    $keys = array_keys($doc);
    $missing = array_diff(TRUST_ROOT_KEYS, $keys);
    $extra = array_diff($keys, TRUST_ROOT_KEYS);
    if ($missing) { $p[] = 'root: missing key(s) ' . implode(', ', $missing); }
    if ($extra) { $p[] = 'root: unknown key(s) ' . implode(', ', $extra); }
    if (($doc['schemaVersion'] ?? null) !== TRUST_SCHEMA_VERSION) { $p[] = 'root: schemaVersion must be the integer 1'; }
    if (($doc['repo'] ?? null) !== TRUST_REPO) { $p[] = 'root: repo must be "' . TRUST_REPO . '"'; }
    foreach (['policyUrl' => TRUST_POLICY_HOSTS, 'reportUrl' => TRUST_EVIDENCE_HOSTS] as $k => $hosts) {
        if (array_key_exists($k, $doc) && $doc[$k] !== null && ($e = trust_url_problem($doc[$k], $hosts)) !== null) {
            $p[] = "root: {$k} {$e}";
        }
    }
    foreach (TRUST_ARRAYS as $arr) {
        if (!array_key_exists($arr, $doc)) { continue; }
        if (!is_array($doc[$arr]) || !array_is_list($doc[$arr])) { $p[] = "{$arr}: must be an array"; continue; }
        $seen = [];
        foreach ($doc[$arr] as $i => $item) {
            $where = "{$arr}[{$i}]";
            if (!is_array($item) || array_is_list($item) && $item !== []) { $p[] = "{$where}: must be an object"; continue; }
            $id = $item['id'] ?? null;
            if (is_string($id)) {
                $where = "{$arr}.{$id}";
                if (isset($seen[$id])) { $p[] = "{$where}: duplicate id"; }
                $seen[$id] = true;
            }
            array_push($p, ...trust_validate_item($arr, $item, $where));
        }
    }
    return $p;
}

/**
 * @param array<string,mixed> $item
 * @return list<string>
 */
function trust_validate_item(string $arr, array $item, string $where): array
{
    $p = [];
    $want = array_merge(TRUST_COMMON_KEYS, TRUST_EXTRA_KEYS[$arr]);
    $missing = array_diff($want, array_keys($item));
    $extra = array_diff(array_keys($item), $want);
    if ($missing) { $p[] = "{$where}: missing key(s) " . implode(', ', $missing); }
    if ($extra) { $p[] = "{$where}: unknown key(s) " . implode(', ', $extra); }
    if (!is_string($item['id'] ?? null) || !preg_match('/^[a-z0-9][a-z0-9._-]{1,79}$/', $item['id'])) {
        $p[] = "{$where}: id must be a stable lower-case identifier";
    }
    if (array_key_exists('version', $item) && $item['version'] !== null && (!is_string($item['version']) || $item['version'] === '')) {
        $p[] = "{$where}: version must be a non-empty string or null";
    }
    if (array_key_exists('commit', $item) && $item['commit'] !== null
        && (!is_string($item['commit']) || !preg_match('/^[0-9a-f]{40}$/', $item['commit']))) {
        $p[] = "{$where}: commit must be a full 40-character lower-case SHA or null";
    }
    if (array_key_exists('reviewedAt', $item) && $item['reviewedAt'] !== null && !trust_is_utc($item['reviewedAt'])) {
        $p[] = "{$where}: reviewedAt must be a UTC timestamp like 2026-12-29T00:00:00Z or null";
    }
    array_push($p, ...trust_validate_evidence($item, $where));
    if (!in_array($item['status'] ?? null, TRUST_STATUS, true)) {
        $p[] = "{$where}: status must be one of " . implode('|', TRUST_STATUS);
    }
    if (!is_string($item['limitations'] ?? null) || trim($item['limitations']) === '') {
        $p[] = "{$where}: limitations must be a non-empty string (say what the evidence does not show)";
    }
    if (($item['status'] ?? null) === 'verified') {
        if (empty($item['evidence'])) { $p[] = "{$where}: verified without evidence"; }
        if (empty($item['commit'])) { $p[] = "{$where}: verified without an exact commit"; }
        if (empty($item['reviewedAt'])) { $p[] = "{$where}: verified without reviewedAt"; }
    }
    $fn = 'trust_validate_' . $arr;
    array_push($p, ...$fn($item, $where));
    return $p;
}

/**
 * @param array<string,mixed> $item
 * @return list<string>
 */
function trust_validate_evidence(array $item, string $where): array
{
    $p = [];
    $ev = $item['evidence'] ?? null;
    if (!is_array($ev) || !array_is_list($ev)) {
        return ["{$where}: evidence must be an array of URLs"];
    }
    if (count($ev) !== count(array_unique(array_map('strval', $ev)))) { $p[] = "{$where}: evidence lists a URL twice"; }
    foreach ($ev as $url) {
        if (($e = trust_url_problem($url)) !== null) { $p[] = "{$where}: evidence {$e}"; continue; }
        // Evidence into the source binds to the revision it covers: a full SHA, and the item's own commit.
        $src = trust_source_link((string)$url);
        if ($src !== null && !preg_match('/^[0-9a-f]{40}$/', $src[0])) {
            $p[] = "{$where}: evidence '{$url}' points at a moving ref, not a full commit SHA";
        } elseif ($src !== null && is_string($item['commit'] ?? null) && $src[0] !== $item['commit']) {
            $p[] = "{$where}: evidence '{$url}' is bound to {$src[0]}, not the item's commit";
        }
    }
    return $p;
}

/** @param array<string,mixed> $i @return list<string> */
function trust_validate_claims(array $i, string $w): array
{
    $p = trust_strings($i, ['title', 'summary', 'setup', 'method'], $w);
    if (!in_array($i['defaultState'] ?? null, TRUST_DEFAULT_STATE, true)) {
        $p[] = "{$w}: defaultState must be one of " . implode('|', TRUST_DEFAULT_STATE);
    }
    return $p;
}

/** @param array<string,mixed> $i @return list<string> */
function trust_validate_checks(array $i, string $w): array
{
    $p = trust_strings($i, ['name', 'scope'], $w);
    $result = $i['result'] ?? null;
    if (!in_array($result, TRUST_RESULT, true)) { $p[] = "{$w}: result must be one of " . implode('|', TRUST_RESULT); }
    $run = $i['runUrl'] ?? null;
    if ($run !== null && ($e = trust_url_problem($run)) !== null) { $p[] = "{$w}: runUrl {$e}"; }
    if ($run !== null && !preg_match('#^https://github\.com/' . preg_quote(TRUST_REPO, '#') . '/actions/runs/\d+(/job/\d+)?$#', (string)$run)) {
        $p[] = "{$w}: runUrl must be a workflow run (or job) of " . TRUST_REPO;
    }
    // A result is something that ran: pass/fail/cancelled/skipped need the run that produced them.
    if (in_array($result, ['pass', 'fail', 'cancelled', 'skipped'], true) && $run === null) {
        $p[] = "{$w}: result '{$result}' without the runUrl that produced it";
    }
    if (($i['status'] ?? null) === 'verified' && $result !== 'pass') {
        $p[] = "{$w}: a check is verified only when its result is pass";
    }
    return $p;
}

/** @param array<string,mixed> $i @return list<string> */
function trust_validate_connections(array $i, string $w): array
{
    $p = trust_strings($i, ['component', 'destination', 'purpose', 'trigger', 'data', 'disable', 'offlineImpact'], $w);
    if (!array_key_exists('enabledByDefault', $i) || !(is_bool($i['enabledByDefault']) || $i['enabledByDefault'] === null)) {
        $p[] = "{$w}: enabledByDefault must be true, false or null (unknown)";
    }
    return $p;
}

/** @param array<string,mixed> $i @return list<string> */
function trust_validate_artifacts(array $i, string $w): array
{
    $p = trust_strings($i, ['kind'], $w);
    if (($e = trust_url_problem($i['url'] ?? null)) !== null) { $p[] = "{$w}: url {$e}"; }
    $sha = $i['sha256'] ?? null;
    if ($sha !== null && (!is_string($sha) || !preg_match('/^[0-9a-f]{64}$/', $sha))) {
        $p[] = "{$w}: sha256 must be 64 lower-case hex characters or null";
    }
    $ver = $i['verification'] ?? null;
    if ($ver !== null && (!is_string($ver) || trim($ver) === '')) { $p[] = "{$w}: verification must be a non-empty string or null"; }
    if (($i['status'] ?? null) === 'verified' && ($sha === null || $ver === null)) {
        $p[] = "{$w}: a verified artifact needs its sha256 and how it was verified";
    }
    return $p;
}

/**
 * @param array<string,mixed> $i
 * @param list<string> $keys
 * @return list<string>
 */
function trust_strings(array $i, array $keys, string $w): array
{
    $p = [];
    foreach ($keys as $k) {
        if (array_key_exists($k, $i) && (!is_string($i[$k]) || trim($i[$k]) === '')) {
            $p[] = "{$w}: {$k} must be a non-empty string";
        }
    }
    return $p;
}

/**
 * The public contract from the reviewed inputs: input-only "_" keys dropped, keys in contract order, items sorted by
 * id. The same inputs always produce the same bytes.
 * @param array<string, array<string,mixed>> $inputs
 * @return array<string,mixed>
 */
function trust_build(array $inputs): array
{
    $meta = $inputs['claims']['contract'] ?? [];
    $doc = [
        'schemaVersion' => TRUST_SCHEMA_VERSION,
        'repo' => $meta['repo'] ?? null,
        'claims' => [], 'checks' => [], 'connections' => [], 'artifacts' => [],
        'policyUrl' => $meta['policyUrl'] ?? null,
        'reportUrl' => $meta['reportUrl'] ?? null,
    ];
    foreach (TRUST_ARRAYS as $arr) {
        $items = $inputs[$arr]['items'] ?? [];
        $out = [];
        foreach (is_array($items) ? $items : [] as $item) {
            $out[] = trust_public_item($arr, is_array($item) ? $item : []);
        }
        usort($out, fn($a, $b) => strcmp((string)($a['id'] ?? ''), (string)($b['id'] ?? '')));
        $doc[$arr] = $out;
    }
    return $doc;
}

/**
 * One item with only its contract keys, in contract order. Unknown non-"_" keys are kept so validation reports them.
 * @param array<string,mixed> $item
 * @return array<string,mixed>
 */
function trust_public_item(string $arr, array $item): array
{
    $out = [];
    foreach (array_merge(TRUST_COMMON_KEYS, TRUST_EXTRA_KEYS[$arr]) as $k) {
        if (array_key_exists($k, $item)) { $out[$k] = $item[$k]; }
    }
    foreach ($item as $k => $v) {
        if (!array_key_exists($k, $out) && !str_starts_with((string)$k, '_')) { $out[$k] = $v; }
    }
    return $out;
}

/** @param array<string,mixed> $doc */
function trust_encode(array $doc): string
{
    return json_encode($doc, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR) . "\n";
}

/**
 * Checks on the inputs that the contract alone cannot show: the review header, the evidence date, and (when the
 * tree is a git checkout holding the cited commit) that every source link names a file that exists at that commit.
 * @param array<string, array<string,mixed>> $inputs
 * @return list<string>
 */
function trust_validate_inputs(array $inputs, ?string $gitRoot = null): array
{
    $p = [];
    foreach (TRUST_INPUT_FILES as $f) {
        $rules = $inputs[$f]['review']['rules'] ?? null;
        if (!is_array($rules) || $rules === []) { $p[] = "security/inputs/{$f}.json: missing review.rules header"; }
        if (!is_array($inputs[$f]['items'] ?? null)) { $p[] = "security/inputs/{$f}.json: items must be an array"; }
    }
    if (!trust_is_utc($inputs['checks']['asOf'] ?? null)) { $p[] = 'security/inputs/checks.json: asOf must be a UTC timestamp'; }
    foreach ($inputs['connections']['items'] ?? [] as $c) {
        $id = (string)($c['id'] ?? '?');
        if (!in_array($c['_required'] ?? null, ['required', 'optional'], true)) {
            $p[] = "connections.{$id}: _required must be 'required' or 'optional'";
        }
        if (!in_array($c['_direction'] ?? null, ['outbound', 'inbound', 'browser', 'firewall'], true)) {
            $p[] = "connections.{$id}: _direction must be outbound|inbound|browser|firewall";
        }
        if (!is_array($c['_hosts'] ?? null)) { $p[] = "connections.{$id}: _hosts must be a list (empty when the destination is configured)"; }
    }
    if ($gitRoot !== null) {
        array_push($p, ...trust_check_source_links($inputs, $gitRoot));
    }
    return $p;
}

/**
 * Every github.com blob/tree link must name a path that exists at its commit. Skipped (with no problem) for a commit
 * this checkout does not have, e.g. a shallow clone.
 * @param array<string, array<string,mixed>> $inputs
 * @return list<string>
 */
function trust_check_source_links(array $inputs, string $root): array
{
    $p = [];
    $have = [];
    foreach (TRUST_ARRAYS as $arr) {
        foreach ($inputs[$arr]['items'] ?? [] as $item) {
            foreach ((array)($item['evidence'] ?? []) as $url) {
                $src = trust_source_link((string)$url);
                if ($src === null || !preg_match('/^[0-9a-f]{40}$/', $src[0])) { continue; }
                [$sha, $path] = $src;
                $have[$sha] ??= trust_git($root, ['cat-file', '-e', $sha . '^{commit}']) !== null;
                if (!$have[$sha]) { continue; }
                $spec = $sha . ':' . rtrim($path, '/');
                if ($path !== '' && trust_git($root, ['cat-file', '-e', $spec]) === null) {
                    $p[] = "{$arr}.{$item['id']}: evidence link names '{$path}', which does not exist at {$sha}";
                }
            }
        }
    }
    return $p;
}

/**
 * Run git with an argument list; stdout, or null when it fails.
 * @param list<string> $args
 */
function trust_git(string $root, array $args): ?string
{
    // Never send a repository path, revision or evidence path through a shell.
    if (!in_array($args[0] ?? '', ['cat-file', 'diff', 'log', 'ls-files', 'rev-parse'], true)) {
        return null;
    }
    $proc = proc_open(['git', '-C', $root, ...$args], [
        0 => ['file', '/dev/null', 'r'],
        1 => ['pipe', 'w'],
        2 => ['file', '/dev/null', 'w'],
    ], $pipes);
    if (!is_resource($proc)) { return null; }
    $output = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    $rc = proc_close($proc);
    return $rc === 0 && $output !== false ? rtrim($output, "\r\n") : null;
}

/**
 * Apply a live overlay of workflow run results to a built contract. Accepted only when every one of repo, workflow,
 * event, scope (ref) and head SHA matches the checks it updates, and never from a pull_request event, whose code is
 * not the reviewed revision. Returns [doc, problems]; on any problem the document is returned unchanged.
 * @param array<string,mixed> $doc
 * @param array<string, array<string,mixed>> $inputs
 * @param array<string,mixed> $overlay {repo, workflow, event, ref, sha, runUrl, jobs:[{name, conclusion, url?}]}
 * @return array{0:array<string,mixed>,1:list<string>}
 */
function trust_apply_overlay(array $doc, array $inputs, array $overlay): array
{
    $p = trust_overlay_envelope_problems($overlay);
    if ($p) { return [$doc, $p]; }
    $event = (string)$overlay['event'];
    $sha = (string)$overlay['sha'];
    $jobs = $overlay['jobs'];

    $meta = [];
    foreach ($inputs['checks']['items'] ?? [] as $c) { $meta[(string)$c['id']] = $c; }
    $map = ['success' => 'pass', 'failure' => 'fail', 'cancelled' => 'cancelled', 'skipped' => 'skipped'];
    $updates = [];
    foreach ($jobs as $j) {
        $name = (string)($j['name'] ?? '');
        $hit = null;
        foreach ($doc['checks'] as $k => $c) {
            $d = $meta[$c['id']]['_dashboard'] ?? [];
            if ($c['name'] === $name && ($d['workflow'] ?? null) === ($overlay['workflow'] ?? null)) { $hit = $k; break; }
        }
        if ($hit === null) { $p[] = "overlay: job '{$name}' matches no check of workflow " . (string)($overlay['workflow'] ?? '?'); continue; }
        $c = $doc['checks'][$hit];
        $d = $meta[$c['id']]['_dashboard'] ?? [];
        if (($d['ref'] ?? null) !== ($overlay['ref'] ?? null)) { $p[] = "overlay: {$c['id']}: scope (ref) does not match"; }
        if (!in_array($event, (array)($d['events'] ?? []), true)) { $p[] = "overlay: {$c['id']}: event '{$event}' is not this check's event"; }
        if ($c['commit'] !== $sha) { $p[] = "overlay: {$c['id']}: run is for {$sha}, the evidence covers " . (string)$c['commit']; }
        $url = (string)($j['url'] ?? $overlay['runUrl'] ?? '');
        $updates[$hit] = ['result' => $map[(string)($j['conclusion'] ?? '')] ?? 'unavailable', 'runUrl' => $url];
    }
    if ($p) { return [$doc, $p]; }
    $doc = trust_overlay_write($doc, $updates);
    $v = trust_validate($doc);
    return $v ? [$doc, array_map(fn($x) => "overlay result invalid: {$x}", $v)] : [$doc, []];
}

/**
 * Envelope checks of an overlay: repository, event (never pull_request), full SHA, at least one job.
 * @param array<string,mixed> $overlay
 * @return list<string>
 */
function trust_overlay_envelope_problems(array $overlay): array
{
    $p = [];
    $event = (string)($overlay['event'] ?? '');
    if (($overlay['repo'] ?? null) !== TRUST_REPO) { $p[] = 'overlay: repo does not match ' . TRUST_REPO; }
    if (str_starts_with($event, 'pull_request')) {
        $p[] = "overlay: event '{$event}' is not accepted (pull_request runs never update the evidence)";
    } elseif (!in_array($event, ['push', 'schedule', 'workflow_dispatch', 'release'], true)) {
        $p[] = "overlay: event '{$event}' is not accepted";
    }
    if (!preg_match('/^[0-9a-f]{40}$/', (string)($overlay['sha'] ?? ''))) { $p[] = 'overlay: sha must be a full commit SHA'; }
    $jobs = $overlay['jobs'] ?? null;
    if (!is_array($jobs) || $jobs === []) { $p[] = 'overlay: no jobs'; }
    return $p;
}

/**
 * Write matched run results into the checks they belong to.
 * @param array<string,mixed> $doc
 * @param array<int, array{result:string, runUrl:string}> $updates
 * @return array<string,mixed>
 */
function trust_overlay_write(array $doc, array $updates): array
{
    foreach ($updates as $k => $u) {
        $doc['checks'][$k]['result'] = $u['result'];
        $doc['checks'][$k]['runUrl'] = $u['runUrl'];
        $doc['checks'][$k]['status'] = $u['result'] === 'pass' ? 'verified' : ($u['result'] === 'fail' ? 'failed' : 'unknown');
        if ($u['result'] === 'pass' && !in_array($u['runUrl'], $doc['checks'][$k]['evidence'], true)) {
            $doc['checks'][$k]['evidence'][] = $u['runUrl'];
        }
    }
    return $doc;
}

/**
 * Security-relevant code changed in base..head without a trust review: security/inputs/*.json unchanged and no
 * "Trust-review: <id>[, <id>]" (ids of the contract) or "Trust-review: none - <reason of ten characters or more>"
 * trailer. Mirrors scripts/dev_status.php --reconcile.
 * @param list<string> $ids every id in the contract
 * @return list<string>
 */
function trust_reconcile(string $root, string $base, string $head, array $ids): array
{
    if (trust_git($root, ['cat-file', '-e', $base . '^{commit}']) === null) {
        return ["base commit {$base} is not available (fetch full history)"];
    }
    $diff = trust_git($root, ['diff', '--name-only', $base, $head, '--']);
    if ($diff === null) { return ['could not determine changed files for trust review']; }
    $files = array_filter(explode("\n", $diff));
    $relevant = array_values(array_intersect($files, TRUST_RELEVANT_PATHS));
    if (!$relevant) { echo "trust reconcile: no security-relevant file changed in {$base}..{$head}\n"; return []; }
    if (array_filter($files, fn($f) => str_starts_with($f, 'security/inputs/'))) {
        echo "trust reconcile: security-relevant files and security/inputs both changed\n";
        return [];
    }
    $log = (string)trust_git($root, ['log', '--format=%B%x00', "{$base}..{$head}"]);
    $p = [];
    $ok = false;
    if (preg_match_all('/^Trust-review:[ \t]*(.*)$/mi', $log, $m)) {
        foreach ($m[1] as $val) {
            $val = trim($val);
            if (preg_match('/^none\s*[-—:]\s*(.{10,})$/iu', $val)) { $ok = true; continue; }
            $named = array_filter(array_map('trim', explode(',', $val)));
            $unknown = array_diff($named, $ids);
            if ($named && !$unknown) { $ok = true; } else { $p[] = "trailer 'Trust-review: {$val}' names no known evidence item"; }
        }
    }
    if (!$ok) {
        $p[] = "security-relevant files changed in {$base}..{$head} but security/inputs/*.json did not, and no commit has a "
            . "'Trust-review: <item-id>' or 'Trust-review: none - <reason>' trailer.\n  changed: " . implode(', ', $relevant);
    }
    return $p;
}

/** @param array<string,mixed> $doc @return list<string> */
function trust_all_ids(array $doc): array
{
    $ids = [];
    foreach (TRUST_ARRAYS as $arr) {
        foreach ($doc[$arr] ?? [] as $i) { $ids[] = (string)($i['id'] ?? ''); }
    }
    return $ids;
}
