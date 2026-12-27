<?php
declare(strict_types=1);

/**
 * Scan history, kept as a JSON file inside a protected data/ directory.
 * Nothing here is exposed to the browser except through the authed history.php
 * endpoint, and data/ is blocked by its own .htaccess.
 */

function history_file(): string
{
    return dirname(__DIR__) . '/data/history.json';
}

function history_load(): array
{
    $file = history_file();
    if (!is_file($file)) {
        return [];
    }
    $raw = @file_get_contents($file);
    $data = json_decode((string) $raw, true);
    return is_array($data) ? $data : [];
}

function history_write(array $entries): void
{
    $file = history_file();
    $dir = dirname($file);
    if (!is_dir($dir)) {
        @mkdir($dir, 0755, true);
    }
    $json = json_encode($entries, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    if (!is_string($json)) {
        $json = '[]';
    }
    $fp = @fopen($file, 'c');
    if ($fp !== false) {
        flock($fp, LOCK_EX);
        ftruncate($fp, 0);
        fwrite($fp, $json);
        fflush($fp);
        flock($fp, LOCK_UN);
        fclose($fp);
    } else {
        @file_put_contents($file, $json, LOCK_EX);
    }
}

/** Add a scan result to the front of the history. Returns the new id. */
function history_save(array $result): string
{
    $id = bin2hex(random_bytes(6));
    $entry = $result;
    $entry['id'] = $id;
    $entry['ts'] = time();
    $entry['owner'] = function_exists('visitor_id') ? visitor_id() : '';
    $entries = history_load();
    array_unshift($entries, $entry);
    history_write(array_slice($entries, 0, 500));
    ht_activity_log('history.saved', ['id' => $id, 'visitor' => (string) $entry['owner'], 'owner' => (string) $entry['owner'], 'target' => (string) ($result['target']['url'] ?? ''), 'kind' => !empty($result['snapshot']) ? 'snapshot' : 'live', 'score' => (int) ($result['score'] ?? 0), 'grade' => (string) ($result['grade'] ?? '')]);
    return $id;
}

function history_clear(): void
{
    history_write([]);
    ht_activity_log('history.cleared', ['visitor' => function_exists('visitor_id') ? visitor_id() : '']);
}

function history_delete(string $id): void
{
    if ($id === '') {
        return;
    }
    $entries = history_load();
    $entries = array_values(array_filter($entries, static fn (array $e): bool => (string) ($e['id'] ?? '') !== $id));
    history_write($entries);
    ht_activity_log('history.deleted', ['id' => $id, 'visitor' => function_exists('visitor_id') ? visitor_id() : '']);
}
