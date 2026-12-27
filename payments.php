<?php
declare(strict_types=1);

/**
 * Admin Payments page — Stripe and manual Buy Now settings + claims.
 */

require __DIR__ . '/inc/bootstrap.php';
require __DIR__ . '/inc/stripe.php';
require __DIR__ . '/inc/buynow.php';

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
        $webhookSecret = trim(post_string('stripe_webhook_secret', 300));
        $price = trim(post_string('stripe_price', 20));
        $currency = strtolower(trim(post_string('stripe_currency', 8)));
        $credits = trim(post_string('stripe_credits', 8));
        $testMode = !empty($_POST['stripe_test_mode']);

        if ($secret !== '' && !preg_match('~^(sk|rk)_(live|test)_[A-Za-z0-9_]+$~', $secret)) {
            $error = 'That does not look like a Stripe secret key (it should start sk_live_ or sk_test_).';
        } elseif ($pub !== '' && !preg_match('~^pk_(live|test)_[A-Za-z0-9_]+$~', $pub)) {
            $error = 'That does not look like a Stripe publishable key (it should start pk_live_ or pk_test_).';
        } elseif ($webhookSecret !== '' && !preg_match('~^whsec_[A-Za-z0-9_]+$~', $webhookSecret)) {
            $error = 'That does not look like a Stripe webhook signing secret (it should start whsec_).';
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
                    'webhook_secret' => $webhookSecret !== '' ? $webhookSecret : $cur['webhook_secret'],
                    'test_mode' => $testMode,
                    'price_cents' => $cents,
                    'currency' => $currency,
                    'credits' => (int) $credits,
                ];
                if (app_settings_save($all)) {
                    ht_activity_log('admin.settings_saved', ['area' => 'stripe', 'test_mode' => $testMode, 'price_cents' => $cents, 'currency' => $currency, 'credits' => (int) $credits, 'key_present' => ($secret !== '' || $cur['secret_key'] !== ''), 'key_updated' => $secret !== '', 'webhook_present' => ($webhookSecret !== '' || $cur['webhook_secret'] !== ''), 'webhook_updated' => $webhookSecret !== '']);
                    header('Location: payments.php?saved=1');
                    exit;
                }
                $error = 'Could not save data/settings.json — check that the data folder is writable.';
            }
        }
    }
}

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && post_string('action', 20) === 'save_buynow') {
    if (!csrf_verify(post_string('csrf', 128))) {
        $error = 'Your session expired. Refresh the page and try again.';
    } else {
        $buynowEnabled = !empty($_POST['buynow_enabled']);
        $buynowUrl = trim(post_string('buynow_url', 500));
        if ($buynowUrl !== '' && (!preg_match('~^https://\S+$~i', $buynowUrl) || !filter_var($buynowUrl, FILTER_VALIDATE_URL))) {
            $error = 'Enter a Buy Now URL starting with https:// (a hosted checkout or payment link).';
        } elseif ($buynowEnabled && $buynowUrl === '') {
            $error = 'Add a Buy Now URL before enabling the Buy Now button.';
        } else {
            $all = app_settings_load();
            $all['buy_now'] = ['enabled' => $buynowEnabled, 'url' => $buynowUrl];
            if (app_settings_save($all)) {
                ht_activity_log('admin.settings_saved', ['area' => 'buy_now', 'enabled' => $buynowEnabled, 'url' => $buynowUrl]);
                header('Location: payments.php?saved=1');
                exit;
            }
            $error = 'Could not save data/settings.json — check that the data folder is writable.';
        }
    }
}

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST'
    && in_array(post_string('action', 20), ['buynow_approve', 'buynow_dismiss'], true)) {
    if (!csrf_verify(post_string('csrf', 128))) {
        $error = 'Your session expired. Refresh the page and try again.';
    } else {
        $act = post_string('action', 20);
        $claimId = post_string('id', 80);
        $ok = $act === 'buynow_approve' ? buynow_claim_approve($claimId) : buynow_claim_dismiss($claimId);
        if ($ok) {
            header('Location: payments.php?buynow=' . ($act === 'buynow_approve' ? 'approved' : 'dismissed'));
            exit;
        }
        $error = 'That pending payment could not be found or was already handled.';
    }
}

$st = stripe_settings();
$live = stripe_configured() && !stripe_test_mode();
$saved = isset($_GET['saved']);
$buynow = buynow_settings();
$buynowNotice = (string) ($_GET['buynow'] ?? '');
$priceValue = rtrim(rtrim(number_format($st['price_cents'] / 100, 2, '.', ''), '0'), '.');
if ($priceValue === '') {
    $priceValue = '0';
}
$pending = array_values(array_filter(manual_payments_load(), static function ($c): bool {
    return is_array($c) && ($c['status'] ?? '') === 'pending';
}));
usort($pending, static function (array $a, array $b): int {
    return ((int) ($b['ts'] ?? 0)) <=> ((int) ($a['ts'] ?? 0));
});

render_head('Payment settings');
?>
<section class="help">
    <h1>Payments — Stripe &amp; Buy Now settings</h1>

    <?php if ($saved): ?><p class="notice">Payment settings saved.</p><?php endif; ?>
    <?php if ($buynowNotice === 'approved'): ?><p class="notice">Payment approved — the scans were added to the visitor.</p><?php endif; ?>
    <?php if ($buynowNotice === 'dismissed'): ?><p class="notice">Pending payment dismissed.</p><?php endif; ?>
    <?php if ($error !== ''): ?><p class="error-inline" role="alert"><?= e($error) ?></p><?php endif; ?>

    <?php $stripeOpen = (string) ($_POST['action'] ?? '') === 'save_stripe' && $error !== ''; ?>
    <label class="option">
        <input type="checkbox" id="show-stripe-settings" aria-controls="stripe-settings"<?= $stripeOpen ? ' checked' : '' ?>>
        <span>Show Stripe settings</span>
    </label>
    <div id="stripe-settings"<?= $stripeOpen ? '' : ' hidden' ?>>
    <h2>Stripe Checkout</h2>
    <p>
        <?php if ($live): ?>
            <strong>Status: LIVE.</strong> Stripe Checkout is taking real payments —
            <?= (int) $st['credits'] ?> scans for <?= e(stripe_price_label()) ?>.
            <?php if ($st['webhook_secret'] === ''): ?>
                <br><strong>Webhook not configured.</strong> Stripe requires webhooks to guarantee fulfilment — add the signing secret below.
            <?php endif; ?>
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
            <small class="hint">From the Stripe Dashboard → Developers → API keys. Prefer a restricted secret key limited to
                Checkout Sessions (read + write). Leave blank to keep the current key. Stored server-side in the protected
                <code>data/settings.json</code>.</small>
        </div>

        <div class="field">
            <label for="stripe_publishable_key">Stripe publishable key <span class="hint">(optional)</span></label>
            <input type="text" id="stripe_publishable_key" name="stripe_publishable_key" autocomplete="off"
                   value="<?= e($st['publishable_key']) ?>" placeholder="pk_live_… or pk_test_…">
            <small class="hint">Stored for reference. Checkout is hosted by Stripe, so this flow does not need it to take a payment.</small>
        </div>

        <div class="field">
            <label for="stripe_webhook_secret">Webhook signing secret <span class="hint">(needed for automatic fulfilment)</span></label>
            <input type="password" id="stripe_webhook_secret" name="stripe_webhook_secret" value="" autocomplete="new-password"
                   placeholder="<?= $st['webhook_secret'] !== '' ? '•••••••• saved — leave blank to keep' : 'whsec_…' ?>">
            <small class="hint">In the Stripe Dashboard → Developers → Webhooks, add an endpoint for
                <code><?= e(stripe_webhook_url()) ?></code> and listen for <code>checkout.session.completed</code> and
                <code>checkout.session.async_payment_succeeded</code>. Paste its signing secret here. Leave blank to keep the current one.</small>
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
    </div>

    <h2>Buy Now button (manual confirmation)</h2>
    <p class="hint">No API keys are needed. Paste any hosted checkout or payment link here — for example a
        PayPal Buy Now link or a Stripe Payment Link. Clicking Buy Now on the Buy page records a pending
        claim and sends the buyer straight to that link. When you see the money arrived, approve the claim
        below and the scans are added.</p>

    <form method="post" action="payments.php" class="scan-form">
        <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
        <input type="hidden" name="action" value="save_buynow">

        <label class="option">
            <input type="checkbox" id="buynow_enabled" name="buynow_enabled" value="1"<?= $buynow['enabled'] ? ' checked' : '' ?>>
            <span>Show the Buy Now button on the Buy page</span>
        </label>

        <div class="field">
            <label for="buynow_url">Buy Now URL</label>
            <input type="url" id="buynow_url" name="buynow_url" value="<?= e($buynow['url']) ?>" placeholder="https://example.com/payment-link">
            <small class="hint">Any https:// hosted checkout or payment link (PayPal Buy Now, Stripe Payment Link, etc.).
                Buyers see only the Buy Now button — never enter payment passwords here.</small>
        </div>

        <button type="submit" class="primary">Save Buy Now settings</button>
    </form>

    <h2>Pending Buy Now payments</h2>
    <?php if (!$pending): ?>
        <p class="hint">No pending Buy Now claims.</p>
    <?php else: ?>
        <table class="scan-table">
            <thead><tr><th>Claimed</th><th>Reference</th><th>Amount</th><th>Scans</th><th></th></tr></thead>
            <tbody>
            <?php foreach ($pending as $claim): ?>
                <tr>
                    <td><?= e(date('j M Y, H:i', (int) ($claim['ts'] ?? 0))) ?></td>
                    <td><code><?= e((string) ($claim['ref'] ?? '')) ?></code></td>
                    <td><?= e('$' . number_format(((int) ($claim['amount_cents'] ?? 0)) / 100, 2) . ' ' . strtoupper((string) ($claim['currency'] ?? ''))) ?></td>
                    <td><?= (int) ($claim['credits'] ?? 0) ?></td>
                    <td>
                        <form method="post" action="payments.php" class="inline-form">
                            <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
                            <input type="hidden" name="action" value="buynow_approve">
                            <input type="hidden" name="id" value="<?= e((string) ($claim['id'] ?? '')) ?>">
                            <button type="submit" class="primary">Approve — add scans</button>
                        </form>
                        <form method="post" action="payments.php" class="inline-form">
                            <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
                            <input type="hidden" name="action" value="buynow_dismiss">
                            <input type="hidden" name="id" value="<?= e((string) ($claim['id'] ?? '')) ?>">
                            <button type="submit" class="secondary">Dismiss</button>
                        </form>
                    </td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
        <p class="hint">Claims are recorded when a buyer clicks the Buy Now button. Approve only after
            you have checked the payment arrived in your payment account.</p>
    <?php endif; ?>

    <p><a href="admin.php">Back to admin</a></p>
    <script nonce="<?= e(csp_nonce()) ?>">
        (function () {
            var toggle = document.getElementById('show-stripe-settings');
            var box = document.getElementById('stripe-settings');
            if (toggle && box) {
                toggle.addEventListener('change', function () { box.hidden = !toggle.checked; });
            }
        })();
    </script>
</section>
<?php render_foot(); ?>
