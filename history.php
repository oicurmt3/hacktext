<?php
declare(strict_types=1);

/**
 * Admin-only archive of every scan (the visitor's own history now lives in
 * localStorage in their browser).
 */

require __DIR__ . '/inc/bootstrap.php';
require __DIR__ . '/inc/history.php';

require_admin(true);

$method = $_SERVER['REQUEST_METHOD'] ?? '';

if ($method === 'GET') {
    json_out(['ok' => true, 'entries' => history_load()]);
}

if ($method === 'POST') {
    $action = post_string('action', 32);
    if ($action === 'clear') {
        history_clear();
        json_out(['ok' => true]);
    }
    if ($action === 'delete') {
        history_delete(post_string('id', 64));
        json_out(['ok' => true]);
    }
    json_out(['ok' => false, 'error' => 'Unknown action.'], 400);
}

json_out(['ok' => false, 'error' => 'Method not allowed.'], 405);
