<?php
declare(strict_types=1);

// The public password gate has been removed.
// The admin login now lives on the hidden admin.php page.
header('Location: index.php', true, 302);
exit;
