<?php
declare(strict_types=1);

require __DIR__ . '/inc/bootstrap.php';
require __DIR__ . '/inc/history.php';

$method = $_SERVER['REQUEST_METHOD'] ?? '';
$isAdmin = admin_enabled() && admin_authed();
$vid = visitor_id();

if ($method === 'GET') {
    $entries = history_load();
    if (!$isAdmin) {
        $entries = array_values(array_filter($entries, static fn ($e) => ($e['owner'] ?? '') === $vid));
    }
    json_out(['ok' => true, 'entries' => $entries]);
}

if ($method === 'POST') {
    $action = post_string('action', 32);
    if ($action === 'clear') {
        if ($isAdmin) {
            history_clear();
        } else {
            $entries = history_load();
            $entries = array_values(array_filter($entries, static fn ($e) => ($e['owner'] ?? '') !== $vid));
            history_write($entries);
        }
        json_out(['ok' => true]);
    }
    if ($action === 'delete') {
        $id = post_string('id', 64);
        if ($isAdmin) {
            history_delete($id);
        } else {
            $entries = history_load();
            $entries = array_values(array_filter($entries, static fn ($e) => !(($e['id'] ?? '') === $id && ($e['owner'] ?? '') === $vid)));
            history_write($entries);
        }
        json_out(['ok' => true]);
    }
    json_out(['ok' => false, 'error' => 'Unknown action.'], 400);
}

json_out(['ok' => false, 'error' => 'Method not allowed.'], 405);
