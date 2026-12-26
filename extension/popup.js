'use strict';

async function activeTab() {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    return tabs[0] || null;
}

function setStatus(text) {
    document.getElementById('status').textContent = text;
}

async function copyText(text) {
    try {
        await navigator.clipboard.writeText(text);
        return true;
    } catch (e) {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        let ok = false;
        try { ok = document.execCommand('copy'); } catch (e2) { ok = false; }
        document.body.removeChild(ta);
        return ok;
    }
}

async function init() {
    const tab = await activeTab();
    const url = tab && tab.url ? tab.url : '';
    const ok = /^https?:\/\//i.test(url);
    document.getElementById('site').textContent = ok ? new URL(url).host : 'Not an http(s) page';
    document.getElementById('copy').disabled = !ok;
    if (!ok) setStatus('Open the site you are testing, then click the extension again.');
}

document.getElementById('copy').addEventListener('click', async () => {
    try {
        const tab = await activeTab();
        if (!tab || !/^https?:\/\//i.test(tab.url || '')) return;
        const cookies = await chrome.cookies.getAll({ url: tab.url });
        if (cookies.length === 0) {
            setStatus('No cookies for this site.');
            return;
        }
        // Longest path first — the order a browser would send them in.
        cookies.sort((a, b) => (b.path || '').length - (a.path || '').length);
        const header = cookies.map((c) => c.name + '=' + c.value).join('; ');
        const copied = await copyText(header);
        const httpOnly = cookies.filter((c) => c.httpOnly).length;
        setStatus(copied
            ? 'Copied ' + cookies.length + ' cookies (' + httpOnly + ' HttpOnly). Paste into HackText → Manual assist → Analyse capture.'
            : 'Could not reach the clipboard.');
    } catch (e) {
        setStatus('Could not read cookies: ' + (e && e.message ? e.message : e));
    }
});

init();
