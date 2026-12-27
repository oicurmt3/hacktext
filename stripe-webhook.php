<?php
declare(strict_types=1);

/**
 * Stripe webhook receiver.
 *
 * Verifies the Stripe-Signature header against the admin-saved webhook signing
 * secret, then fulfils checkout.session.completed / async_payment_succeeded.
 * Credits are idempotent per Checkout Session id.
 */

require __DIR__ . '/inc/bootstrap.php';
require __DIR__ . '/inc/stripe.php';

header('Content-Type: application/json; charset=utf-8');

function stripe_webhook_reply(int $status, array $body): never
{
    http_response_code($status);
    echo json_encode($body);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    stripe_webhook_reply(405, ['ok' => false, 'error' => 'POST only.']);
}

$payload = (string) file_get_contents('php://input');
$signature = (string) ($_SERVER['HTTP_STRIPE_SIGNATURE'] ?? '');
$secret = stripe_webhook_secret();

if ($secret === '' || !stripe_verify_webhook($payload, $signature, $secret)) {
    ht_activity_log('stripe.webhook.rejected', ['reason' => $secret === '' ? 'not_configured' : 'invalid_signature']);
    stripe_webhook_reply(400, ['ok' => false, 'error' => 'Invalid signature.']);
}

$event = json_decode($payload, true);
if (!is_array($event) || empty($event['type']) || !is_array($event['data']['object'] ?? null)) {
    stripe_webhook_reply(400, ['ok' => false, 'error' => 'Invalid event payload.']);
}

$type = (string) $event['type'];
$session = $event['data']['object'];
$sessionId = (string) ($session['id'] ?? '');
$eventId = (string) ($event['id'] ?? '');
$livemode = !empty($event['livemode']);

if (!in_array($type, ['checkout.session.completed', 'checkout.session.async_payment_succeeded', 'checkout.session.async_payment_failed'], true)) {
    stripe_webhook_reply(200, ['ok' => true, 'ignored' => $type]);
}

ht_activity_log('stripe.webhook.received', ['type' => $type, 'event_id' => $eventId, 'session_id' => $sessionId, 'payment_status' => (string) ($session['payment_status'] ?? ''), 'livemode' => $livemode]);

if ($type === 'checkout.session.async_payment_failed') {
    ht_activity_log('stripe.webhook.async_failed', ['session_id' => $sessionId, 'event_id' => $eventId]);
    stripe_webhook_reply(200, ['ok' => true]);
}

if ((string) ($session['payment_status'] ?? '') !== 'paid') {
    // For delayed payment methods, checkout.session.completed may arrive before payment succeeds.
    stripe_webhook_reply(200, ['ok' => true, 'waiting' => true]);
}

$visitor = (string) ($session['metadata']['visitor'] ?? ($session['client_reference_id'] ?? ''));
$amount = (int) ($session['amount_total'] ?? 0);
$currency = strtolower((string) ($session['currency'] ?? ''));
$expect = stripe_checkout_expectation($session);

if (!preg_match('~^[a-f0-9]{32}$~', $visitor) || $amount !== $expect['price_cents'] || $currency !== $expect['currency']) {
    ht_activity_log('stripe.webhook.mismatch', ['session_id' => $sessionId, 'event_id' => $eventId, 'visitor' => $visitor, 'amount_total' => $amount, 'currency' => $currency, 'expected_cents' => $expect['price_cents'], 'expected_currency' => $expect['currency']]);
    stripe_webhook_reply(200, ['ok' => true, 'ignored' => 'mismatch']);
}

$added = visitor_credit_session_for($visitor, $sessionId, $expect['credits']);
ht_activity_log('credits.granted', ['visitor' => $visitor, 'session_id' => $sessionId, 'added' => $added, 'credits' => $expect['credits'], 'source' => 'webhook', 'event_id' => $eventId]);
stripe_webhook_reply(200, ['ok' => true, 'credited' => $added]);
