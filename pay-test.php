<?php
declare(strict_types=1);

require __DIR__ . '/inc/bootstrap.php';
require __DIR__ . '/inc/stripe.php';
require __DIR__ . '/inc/testpay.php';

visitor_id();

$sid = trim((string) ($_GET['session_id'] ?? ''));
$rec = $sid !== '' ? testpay_get($sid) : null;

if ($rec === null || (string) ($rec['visitor'] ?? '') !== visitor_id() || !stripe_test_mode()) {
    http_response_code(404);
    render_head('Test payment');
    ?>
    <section class="login">
        <h1>Test payment not found</h1>
        <p>This test payment session does not exist or belongs to a different browser.</p>
        <p><a href="pay.php">Back to payments</a></p>
    </section>
    <?php
    render_foot();
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $action = post_string('action', 20);
    if ($action === 'pay') {
        testpay_set_status($sid, 'paid');
        header('Location: pay.php?session_id=' . urlencode($sid), true, 303);
        exit;
    }
    if ($action === 'cancel') {
        testpay_set_status($sid, 'canceled');
        header('Location: pay.php?cancel=1', true, 303);
        exit;
    }
}

if (($rec['status'] ?? '') === 'paid') {
    header('Location: pay.php?session_id=' . urlencode($sid), true, 303);
    exit;
}
if (($rec['status'] ?? '') === 'canceled') {
    header('Location: pay.php?cancel=1', true, 303);
    exit;
}

render_head('Test payment');
?>
<section class="login">
    <h1>Test payment</h1>
    <p class="notice">Dummy Stripe Checkout — no real money is charged.</p>
    <p>Amount: <strong><?= e(stripe_price_label()) ?></strong> — <?= (int) stripe_credits() ?> scans</p>
    <form method="post" action="pay-test.php?session_id=<?= e($sid) ?>">
        <button type="submit" name="action" value="pay" class="primary">Simulate successful payment</button>
        <button type="submit" name="action" value="cancel" class="secondary">Cancel</button>
    </form>
    <p><a href="index.php">Back to the scanner</a></p>
</section>
<?php render_foot(); ?>
