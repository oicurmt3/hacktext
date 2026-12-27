<?php
declare(strict_types=1);

/**
 * Admin Payments page — Stripe settings saved to the protected data/settings.json.
 */

require __DIR__ . '/inc/bootstrap.php';
require __DIR__ . '/inc/stripe.php';

require_admin();

header('X-Robots-Tag: noindex, nofollow');

$error = '';

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && post_string('action', 20) === 'save_stripe') {
    if (!csrf_verify(post_string('csrf', 128))) {
        $error = 'Your session expired. Refresh the page and try again.';
    } else {
        $cur = stripe_settings();
        $secret = trim(post_string('stripe_secret_key', 300));
        $pub = trim(post_string('stripe_publishable_key', 300));
        $price = trim(post_string('stripe_price', 20));
        $currency = strtolower(trim(post_string('stripe_currency', 8)));
        $credits = trim(post_string('stripe_credits', 8));
        $testMode = !empty($_POST['stripe_test_mode']);

        if ($secret !== '' && !preg_match('~^(sk|rk)_(live|test)_[A-Za-z0-9_]+$~', $secret)) {
            $error = 'That does not look like a Stripe secret key (it should start sk_live_ or sk_test_).';
        } elseif ($pub !== '' && !preg_match('~^pk_(live|test)_[A-Za-z0-9_]+$~', $pub)) {
            $error = 'That does not look like a Stripe publishable key (it should start pk_live_ or pk_test_).';
        } elseif (!preg_match('~^\d+(?:\.\d{1,2})?$~', $price)) {
            $error = 'Enter the price as a number of dollars, for example 10 or 10.00.';
        } elseif (!preg_match('~^[a-z]{3}$~', $currency)) {
            $error = 'Currency must be a three-letter code, for example aud.';
        } elseif (!preg_match('~^\d+$~', $credits) || (int) $credits < 1 || (int) $credits > 100000) {
            $error = 'Enter how many scans the pack gives (a whole number).';
        } else {
            $cents = (int) round(((float) $price) * 100);
            if ($cents < 1) {
                $error = 'The price must be at least 0.01.';
            } else {
                $all = app_settings_load();
                $all['stripe'] = [
                    'secret_key' => $secret !== '' ? $secret : $cur['secret_key'],
                    'publishable_key' => $pub !== '' ? $pub : $cur['publishable_key'],
                    'test_mode' => $testMode,
                    'price_cents' => $cents,
                    'currency' => $currency,
                    'credits' => (int) $credits,
                ];
                if (app_settings_save($all)) {
                    header('Location: payments.php?saved=1');
                    exit;
                }
                $error = 'Could not save data/settings.json — check that the data folder is writable.';
            }
        }
    }
}

$st = stripe_settings();
$live = stripe_configured() && !stripe_test_mode();
$saved = isset($_GET['saved']);
$priceValue = rtrim(rtrim(number_format($st['price_cents'] / 100, 2, '.', ''), '0'), '.');
if ($priceValue === '') {
    $priceValue = '0';
}

render_head('Stripe settings');
?>
<section class="help">
    <h1>Payments — Stripe settings</h1>

    <?php if ($saved): ?><p class="notice">Stripe settings saved.</p><?php endif; ?>
    <?php if ($error !== ''): ?><p class="error-inline" role="alert"><?= e($error) ?></p><?php endif; ?>

    <p>
        <?php if ($live): ?>
            <strong>Status: LIVE.</strong> Stripe Checkout is taking real payments —
            <?= (int) $st['credits'] ?> scans for <?= e(stripe_price_label()) ?>.
        <?php elseif (stripe_configured()): ?>
            <strong>Status: TEST.</strong> The dummy test checkout is on — no real money is charged.
            Untick “Use dummy test checkout” to go live.
        <?php else: ?>
            <strong>Status: NOT CONFIGURED.</strong> The dummy test checkout is in use.
            Add a Stripe secret key and untick “Use dummy test checkout” to go live.
        <?php endif; ?>
    </p>

    <form method="post" action="payments.php" class="scan-form">
        <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
        <input type="hidden" name="action" value="save_stripe">

        <div class="field">
            <label for="stripe_secret_key">Stripe secret key</label>
            <input type="password" id="stripe_secret_key" name="stripe_secret_key" value="" autocomplete="new-password"
                   placeholder="<?= $st['secret_key'] !== '' ? '•••••••• saved — leave blank to keep' : 'sk_live_… or sk_test_…' ?>">
            <small class="hint">From the Stripe Dashboard → Developers → API keys. Leave blank to keep the current key.
                Stored server-side in the protected <code>data/settings.json</code>.</small>
        </div>

        <div class="field">
            <label for="stripe_publishable_key">Stripe publishable key <span class="hint">(optional)</span></label>
            <input type="text" id="stripe_publishable_key" name="stripe_publishable_key" autocomplete="off"
                   value="<?= e($st['publishable_key']) ?>" placeholder="pk_live_… or pk_test_…">
            <small class="hint">Stored for reference. Checkout is hosted by Stripe, so this flow does not need it to take a payment.</small>
        </div>

        <div class="field">
            <label for="stripe_price">Price (<?= e(strtoupper($st['currency'])) ?>)</label>
            <input type="text" id="stripe_price" name="stripe_price" inputmode="decimal" value="<?= e($priceValue) ?>" required>
            <small class="hint">What the customer pays for one pack, e.g. 10 or 10.00.</small>
        </div>

        <div class="field">
            <label for="stripe_credits">Scans per purchase</label>
            <input type="number" id="stripe_credits" name="stripe_credits" min="1" step="1" value="<?= (int) $st['credits'] ?>" required>
        </div>

        <div class="field">
            <label for="stripe_currency">Currency (3-letter code)</label>
            <input type="text" id="stripe_currency" name="stripe_currency" maxlength="3" value="<?= e($st['currency']) ?>" required>
            <small class="hint">For example aud, usd or nzd.</small>
        </div>

        <label class="option">
            <input type="checkbox" name="stripe_test_mode" id="stripe_test_mode" value="1"<?= $st['test_mode'] ? ' checked' : '' ?>>
            <span>Use dummy test checkout (no real money is charged)</span>
        </label>

        <button type="submit" class="primary">Save Stripe settings</button>
    </form>

    <p class="hint">
        <?php if ($st['secret_key'] !== ''): ?>
            A Stripe secret key is saved (ending <code>…<?= e(substr($st['secret_key'], -4)) ?></code>).
        <?php endif; ?>
        After saving, the Buy page uses these values immediately.
    </p>

    <p><a href="admin.php">Back to admin</a></p>
</section>
<?php render_foot(); ?>
