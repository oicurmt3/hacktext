<?php
declare(strict_types=1);

require __DIR__ . '/inc/bootstrap.php';
require __DIR__ . '/inc/stripe.php';
require __DIR__ . '/inc/testpay.php';
require __DIR__ . '/inc/paypal.php';

visitor_id();   // create the visitor cookie before any output

$message = '';
$error = '';
$testMode = stripe_test_mode();
$stripeLive = stripe_configured() && !$testMode;
$paypal = paypal_settings();
$paypalReady = $paypal['enabled'] && $paypal['link'] !== '';
$showDummy = !$stripeLive && !$paypalReady;

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && post_string('action', 20) === 'checkout') {
    if ($testMode) {
        if ($showDummy) {
            $session = testpay_create(visitor_id());
            visitor_add_pending_session($session['id']);
            header('Location: ' . $session['url'], true, 303);
            exit;
        }
        $error = 'Stripe Checkout is not live right now. Use PayPal instead.';
    } elseif (!stripe_configured()) {
        $error = 'Payments are not configured yet (the Stripe key is missing).';
    } else {
        $session = stripe_create_checkout(visitor_id());
        if (!empty($session['id']) && !empty($session['url'])) {
            visitor_add_pending_session((string) $session['id']);
            header('Location: ' . $session['url'], true, 303);
            exit;
        }
        $error = 'Could not start the payment: ' . (string) ($session['error']['message'] ?? 'unknown error');
    }
}

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && post_string('action', 20) === 'paypal_claim') {
    if (!csrf_verify(post_string('csrf', 128))) {
        $error = 'Your session expired. Refresh the page and try again.';
    } elseif (!$paypalReady) {
        $error = 'PayPal is not available right now.';
    } else {
        paypal_claim_create(visitor_id());
        header('Location: pay.php?paypal=claim', true, 303);
        exit;
    }
}

if ((string) ($_GET['paypal'] ?? '') === 'claim') {
    $message = 'Payment claim recorded — the site owner will check it and add your scans.';
}

if (($_GET['cancel'] ?? '') === '1') {
    $message = 'Payment cancelled. No charge was made.';
}

$sid = trim((string) ($_GET['session_id'] ?? ''));
if ($sid !== '') {
    if (!$testMode && !stripe_configured()) {
        $error = 'Payments are not configured yet.';
    } else {
        $session = payment_lookup_session($sid);
        if (!empty($session['error'])) {
            $error = 'Could not verify the payment: ' . (string) ($session['error']['message'] ?? '');
        } elseif ((string) ($session['payment_status'] ?? '') !== 'paid') {
            $message = 'Payment not completed yet. If you just paid, refresh in a moment.';
        } elseif ((string) ($session['metadata']['visitor'] ?? ($session['client_reference_id'] ?? '')) !== visitor_id()) {
            $error = 'That payment belongs to a different browser.';
        } elseif ((int) ($session['amount_total'] ?? 0) !== stripe_price_cents() || strtolower((string) ($session['currency'] ?? '')) !== stripe_currency()) {
            $error = 'That payment amount did not match.';
        } else {
            $added = visitor_credit_session($sid);
            $message = $added ? ('Thanks! ' . stripe_credits() . ' scans have been added.') : 'This payment was already credited.';
        }
    }
}

if ($sid === '' && ($_GET['check'] ?? '') === '1' && !$testMode && stripe_configured()) {
    $pending = visitor_record()['pending_sessions'] ?? [];
    foreach ((array) $pending as $psid) {
        $ps = payment_lookup_session((string) $psid);
        if ((string) ($ps['payment_status'] ?? '') === 'paid'
            && (string) ($ps['metadata']['visitor'] ?? '') === visitor_id()
            && (int) ($ps['amount_total'] ?? 0) === stripe_price_cents()
        ) {
            if (visitor_credit_session((string) $psid)) {
                $message = 'Thanks! ' . stripe_credits() . ' scans have been added.';
            }
        }
    }
    if ($message === '') {
        $message = 'No new completed payment was found.';
    }
}

$access = visitor_summary();
$myClaim = $paypalReady ? paypal_claim_for_visitor(visitor_id()) : null;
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

    <?php if ($paypalReady): ?>
        <h2>Pay with PayPal</h2>
        <p>Send <strong><?= e(stripe_price_label()) ?></strong> through PayPal using the button below.
            In the PayPal note, include the reference <code><?= e(paypal_reference(visitor_id())) ?></code>.
            Then come back and click “I’ve sent the payment”.</p>
        <p><a class="paypal-button" href="<?= e($paypal['link']) ?>" target="_blank" rel="noopener noreferrer">Open PayPal to pay <?= e(stripe_price_label()) ?></a></p>
        <?php if ($myClaim !== null): ?>
            <p class="notice" role="status">Your payment claim is waiting for the site owner to confirm it.
                Reference: <code><?= e((string) ($myClaim['ref'] ?? '')) ?></code>.
                You will get <?= (int) ($myClaim['credits'] ?? 0) ?> scans once it is approved.</p>
        <?php else: ?>
            <form method="post" action="pay.php">
                <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
                <button type="submit" name="action" value="paypal_claim" class="secondary">I’ve sent the payment</button>
            </form>
        <?php endif; ?>
    <?php endif; ?>

    <?php if ($stripeLive || $showDummy): ?>
    <p class="hint"><a href="pay.php?check=1">Already paid? Check for a pending payment</a></p>
    <?php endif; ?>
    <p><a href="index.php">Back to the scanner</a></p>
</section>
<?php render_foot(); ?>
