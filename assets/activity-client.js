/* Client-side activity beacons (report downloads) — posts to activity-client.php. */
(function () {
    function send(event, detail) {
        try {
            var payload = JSON.stringify({
                csrf: window.HACKTEXT_CSRF || '',
                event: event,
                detail: detail || {}
            });
            if (navigator.sendBeacon && typeof Blob === 'function') {
                var blob = new Blob([payload], { type: 'application/json' });
                if (navigator.sendBeacon('activity-client.php', blob)) {
                    return;
                }
            }
            fetch('activity-client.php', {
                method: 'POST',
                credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json' },
                body: payload,
                keepalive: true
            }).catch(function () {});
        } catch (e) { /* logging must never break the page */ }
    }
    window.HTActivityLog = send;
})();
