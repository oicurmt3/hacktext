<?php
declare(strict_types=1);

require __DIR__ . '/inc/bootstrap.php';
require __DIR__ . '/inc/stripe.php';
require __DIR__ . '/inc/testpay.php';
require __DIR__ . '/inc/buynow.php';

$visitorId = visitor_id();   // create the visitor cookie before any output

$message = '';
$error = '';
$testMode = stripe_test_mode();
$stripeLive = stripe_configured() && !$testMode;
$buynow = buynow_settings();
$buynowReady = $buynow['enabled'] && $buynow['url'] !== '';
$showDummy = !$stripeLive && !$buynowReady;

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && post_string('action', 20) === 'checkout') {
    ht_activity_log('click.pay_card', ['visitor' => $visitorId, 'mode' => $showDummy ? 'dummy' : ($stripeLive ? 'stripe' : 'unavailable'), 'test_mode' => $testMode]);
    if ($testMode) {
        if ($showDummy) {
            $session = testpay_create($visitorId);
            visitor_add_pending_session($session['id']);
            ht_activity_log('checkout.session_created', ['visitor' => $visitorId, 'provider' => 'testpay', 'session_id' => $session['id'], 'url' => $session['url'], 'amount_cents' => stripe_price_cents(), 'currency' => stripe_currency(), 'credits' => stripe_credits()]);
            ht_activity_log('checkout.redirect', ['visitor' => $visitorId, 'provider' => 'testpay', 'session_id' => $session['id'], 'to' => 'pay-test.php']);
            header('Location: ' . $session['url'], true, 303);
            exit;
        }
        $error = 'Stripe Checkout is not live right now. Use the Buy Now option instead.';
        ht_activity_log('checkout.error', ['visitor' => $visitorId, 'message' => $error]);
    } elseif (!stripe_configured()) {
        $error = 'Payments are not configured yet (the Stripe key is missing).';
        ht_activity_log('checkout.error', ['visitor' => $visitorId, 'message' => $error]);
    } else {
        $session = stripe_create_checkout($visitorId);
        if (!empty($session['id']) && !empty($session['url'])) {
            visitor_add_pending_session((string) $session['id']);
            ht_activity_log('checkout.session_created', ['visitor' => $visitorId, 'provider' => 'stripe', 'session_id' => $session['id'], 'url' => $session['url'], 'amount_cents' => stripe_price_cents(), 'currency' => stripe_currency(), 'credits' => stripe_credits()]);
            ht_activity_log('checkout.redirect', ['visitor' => $visitorId, 'provider' => 'stripe', 'session_id' => $session['id'], 'to' => 'stripe_checkout']);
            header('Location: ' . $session['url'], true, 303);
            exit;
        }
        $error = 'Could not start the payment: ' . (string) ($session['error']['message'] ?? 'unknown error');
        ht_activity_log('checkout.error', ['visitor' => $visitorId, 'message' => $error]);
    }
}

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && post_string('action', 20) === 'buynow_start') {
    ht_activity_log('click.buy_now', ['visitor' => $visitorId]);
    if (!csrf_verify(post_string('csrf', 128))) {
        $error = 'Your session expired. Refresh the page and try again.';
        ht_activity_log('buynow.start.error', ['visitor' => $visitorId, 'reason' => 'csrf']);
    } elseif (!$buynowReady) {
        $error = 'The Buy Now option is not available right now.';
        ht_activity_log('buynow.start.error', ['visitor' => $visitorId, 'reason' => 'not_available']);
    } else {
        $claim = buynow_claim_create($visitorId);
        ht_activity_log('buynow.claim_created', ['visitor' => $visitorId, 'claim_id' => (string) ($claim['id'] ?? ''), 'ref' => (string) ($claim['ref'] ?? ''), 'amount_cents' => (int) ($claim['amount_cents'] ?? 0), 'currency' => (string) ($claim['currency'] ?? ''), 'credits' => (int) ($claim['credits'] ?? 0)]);
        ht_activity_log('buynow.redirect', ['visitor' => $visitorId, 'claim_id' => (string) ($claim['id'] ?? ''), 'link' => $buynow['url']]);
        header('Location: ' . $buynow['url'], true, 303);
        exit;
    }
}

if (($_GET['cancel'] ?? '') === '1') {
    $message = 'Payment cancelled. No charge was made.';
    ht_activity_log('pay.cancel_return', ['visitor' => $visitorId]);
}

$sid = trim((string) ($_GET['session_id'] ?? ''));
if ($sid !== '') {
    ht_activity_log('pay.return_from_stripe', ['visitor' => $visitorId, 'session_id' => $sid, 'test_mode' => $testMode]);
    if (!$testMode && !stripe_configured()) {
        $error = 'Payments are not configured yet.';
        ht_activity_log('stripe.verify.error', ['visitor' => $visitorId, 'session_id' => $sid, 'message' => $error]);
    } else {
        $session = payment_lookup_session($sid);
        $expect = stripe_checkout_expectation($session);
        $returnVisitor = (string) ($session['metadata']['visitor'] ?? ($session['client_reference_id'] ?? ''));
        ht_activity_log('stripe.verify.result', ['visitor' => $visitorId, 'session_id' => $sid, 'payment_status' => (string) ($session['payment_status'] ?? ''), 'amount_total' => (int) ($session['amount_total'] ?? 0), 'currency' => strtolower((string) ($session['currency'] ?? '')), 'visitor_match' => $returnVisitor === $visitorId, 'error' => (string) ($session['error']['message'] ?? '')]);
        if (!empty($session['error'])) {
            $error = 'Could not verify the payment: ' . (string) ($session['error']['message'] ?? '');
            ht_activity_log('stripe.verify.error', ['visitor' => $visitorId, 'session_id' => $sid, 'message' => $error]);
        } elseif ((string) ($session['payment_status'] ?? '') !== 'paid') {
            $message = 'Payment not completed yet. If you just paid, refresh in a moment.';
            ht_activity_log('stripe.verify.not_paid', ['visitor' => $visitorId, 'session_id' => $sid, 'payment_status' => (string) ($session['payment_status'] ?? '')]);
        } elseif ((string) ($session['metadata']['visitor'] ?? ($session['client_reference_id'] ?? '')) !== visitor_id()) {
            $error = 'That payment belongs to a different browser.';
            ht_activity_log('stripe.verify.visitor_mismatch', ['visitor' => $visitorId, 'session_id' => $sid]);
        } elseif ((int) ($session['amount_total'] ?? 0) !== $expect['price_cents'] || strtolower((string) ($session['currency'] ?? '')) !== $expect['currency']) {
            $error = 'That payment amount did not match.';
            ht_activity_log('stripe.verify.amount_mismatch', ['visitor' => $visitorId, 'session_id' => $sid, 'got_cents' => (int) ($session['amount_total'] ?? 0), 'expected_cents' => $expect['price_cents'], 'got_currency' => (string) ($session['currency'] ?? ''), 'expected_currency' => $expect['currency']]);
        } else {
            $added = visitor_credit_session($sid, $expect['credits']);
            $message = $added ? ('Thanks! ' . $expect['credits'] . ' scans have been added.') : 'This payment was already credited.';
            ht_activity_log('credits.granted', ['visitor' => $visitorId, 'session_id' => $sid, 'added' => $added, 'credits' => $expect['credits']]);
        }
    }
}

if ($sid === '' && ($_GET['check'] ?? '') === '1' && !$testMode && stripe_configured()) {
    ht_activity_log('click.check_pending', ['visitor' => $visitorId]);
    $pending = visitor_record()['pending_sessions'] ?? [];
    ht_activity_log('check_pending.list', ['visitor' => $visitorId, 'count' => count((array) $pending)]);
    foreach ((array) $pending as $psid) {
        $ps = payment_lookup_session((string) $psid);
        $expect = stripe_checkout_expectation($ps);
        ht_activity_log('check_pending.lookup', ['visitor' => $visitorId, 'session_id' => (string) $psid, 'payment_status' => (string) ($ps['payment_status'] ?? ''), 'amount_total' => (int) ($ps['amount_total'] ?? 0), 'visitor_match' => ((string) ($ps['metadata']['visitor'] ?? '') === visitor_id()), 'error' => (string) ($ps['error']['message'] ?? '')]);
        if ((string) ($ps['payment_status'] ?? '') === 'paid'
            && (string) ($ps['metadata']['visitor'] ?? '') === visitor_id()
            && (int) ($ps['amount_total'] ?? 0) === $expect['price_cents']
            && strtolower((string) ($ps['currency'] ?? '')) === $expect['currency']
        ) {
            if (visitor_credit_session((string) $psid, $expect['credits'])) {
                $message = 'Thanks! ' . $expect['credits'] . ' scans have been added.';
                ht_activity_log('credits.granted', ['visitor' => $visitorId, 'session_id' => (string) $psid, 'added' => true, 'credits' => $expect['credits'], 'source' => 'check_pending']);
            }
        }
    }
    if ($message === '') {
        $message = 'No new completed payment was found.';
        ht_activity_log('check_pending.none', ['visitor' => $visitorId]);
    }
}

$access = visitor_summary();
$myClaim = $buynowReady ? buynow_claim_for_visitor(visitor_id()) : null;
ht_activity_log('pay.page_view', ['visitor' => $visitorId, 'test_mode' => $testMode, 'stripe_live' => $stripeLive, 'buynow_ready' => $buynowReady, 'show_dummy' => $showDummy, 'message' => $message, 'error' => $error, 'remaining' => (int) ($access['remaining'] ?? 0), 'has_buynow_claim' => $myClaim !== null]);
render_head('Buy more scans');
?>
<section class="login">
    <h1>Buy more scans</h1>
    <?php if ($message !== ''): ?><p class="hint" role="status"><?= e($message) ?></p><?php endif; ?>
    <?php if ($error !== ''): ?><p class="error-inline" role="alert"><?= e($error) ?></p><?php endif; ?>

    <?php if ($showDummy): ?>
        <p class="notice">TEST MODE — this is a dummy payment flow. No real money is charged.</p>
    <?php endif; ?>

    <p>
        <?php if ($access['unlimited']): ?>
            You are logged in as admin — scans are unlimited.
        <?php elseif ($access['remaining'] > 0): ?>
            You have <?= (int) $access['remaining'] ?> scan<?= $access['remaining'] === 1 ? '' : 's' ?> left.
        <?php else: ?>
            You have used your free scan and have no credits left.
        <?php endif; ?>
    </p>

    <p><strong><?= (int) stripe_credits() ?> scans for <?= e(stripe_price_label()) ?></strong></p>

    <?php if ($stripeLive): ?>
        <h2>Pay by card — Stripe Checkout</h2>
        <p class="hint">Secure card payment through Stripe. Scans are added automatically after payment.</p>
        <form method="post" action="pay.php">
            <button type="submit" name="action" value="checkout" class="primary">Pay <?= e(stripe_price_label()) ?> — get <?= (int) stripe_credits() ?> scans<?= $testMode ? ' (test)' : '' ?></button>
        </form>
    <?php endif; ?>

    <?php if ($showDummy): ?>
        <form method="post" action="pay.php">
            <button type="submit" name="action" value="checkout" class="primary">Pay <?= e(stripe_price_label()) ?> — get <?= (int) stripe_credits() ?> scans (test)</button>
        </form>
    <?php endif; ?>

    <?php if ($buynowReady): ?>
        <h2>Buy Now</h2>
        <?php if ($myClaim !== null): ?>
            <p class="notice" role="status">Your Buy Now payment is waiting for confirmation —
                once the site owner confirms it, you’ll get <?= (int) ($myClaim['credits'] ?? 0) ?> scans.</p>
            <p><a class="buynow-button" href="<?= e($buynow['url']) ?>" target="_blank" rel="noopener noreferrer">Buy Now again</a></p>
        <?php else: ?>
            <form method="post" action="pay.php">
                <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
                <button type="submit" name="action" value="buynow_start" class="buynow-button">Buy Now — <?= e(stripe_price_label()) ?> · <?= (int) stripe_credits() ?> scans</button>
            </form>
        <?php endif; ?>
    <?php endif; ?>

    <?php if ($stripeLive || $showDummy): ?>
    <p class="hint"><a href="pay.php?check=1">Already paid? Check for a pending payment</a></p>
    <?php endif; ?>
    <p><a href="index.php">Back to the scanner</a></p>
</section>
<?php render_foot(); ?>
