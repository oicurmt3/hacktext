/* Mirror the ht_device cookie in localStorage so clearing cookies alone doesn't
   reset the free-scan claim. The token is an opaque random id, not a login. */
(function () {
    try {
        var re = /^[a-f0-9]{32}$/;
        var name = 'ht_device';
        function readCookie(n) {
            var parts = document.cookie ? document.cookie.split('; ') : [];
            for (var i = 0; i < parts.length; i++) {
                var at = parts[i].indexOf('=');
                if (at > 0 && parts[i].slice(0, at) === n) {
                    return decodeURIComponent(parts[i].slice(at + 1));
                }
            }
            return '';
        }
        function writeCookie(n, v) {
            document.cookie = n + '=' + encodeURIComponent(v) + '; path=/; max-age=31536000; SameSite=Lax' +
                (location.protocol === 'https:' ? '; Secure' : '');
        }
        var stored = '';
        try { stored = localStorage.getItem('hacktext_device_id') || ''; } catch (e) { stored = ''; }
        var cookie = readCookie(name);
        if (re.test(stored)) {
            if (cookie !== stored) writeCookie(name, stored);
        } else if (re.test(cookie)) {
            try { localStorage.setItem('hacktext_device_id', cookie); } catch (e) { /* ignore */ }
        }
    } catch (e) { /* tracking must never break the page */ }
})();
