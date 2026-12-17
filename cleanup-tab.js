// E&C Usage – Cleanup tab. FIND ONLY: asks the server (auditCleanupScan) for data that looks
// left over, and shows where each item is (path, a folder-tree picture, a Firebase console link)
// so Justin can delete it himself. This page never writes to or deletes from the database.
// Uses $, esc, fmt and auth from index.html, and EC_CLEANUP from functions/cleanup.js.
(function () {
    'use strict';
    const CL = window.EC_CLEANUP;
    const SCAN_URL = 'https://us-central1-eandccourier-36fcc.cloudfunctions.net/auditCleanupScan';
    let last = null;

    function size(b) {
        if (b == null) return '';
        return b < 1024 ? b + ' bytes' : b < 1048576 ? (b / 1024).toFixed(1) + ' KB' : (b / 1048576).toFixed(1) + ' MB';
    }

    function copy(text, btn) {
        const done = () => { const t = btn.textContent; btn.textContent = 'Copied'; setTimeout(() => { btn.textContent = t; }, 1500); };
        if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done).catch(() => window.prompt('Copy this:', text));
        else window.prompt('Copy this:', text);
    }

    function item(f, i) {
        const meta = [];
        if (f.children != null) meta.push(f.children === 0 ? 'a single value' : fmt(f.children) + (f.children === 1 ? ' entry inside' : ' entries inside'));
        if (f.bytes != null) meta.push(size(f.bytes));
        const isRule = f.group === 'rule';
        return '<div class="cl-item">' +
            '<p class="cl-path">/' + esc(f.path) + '</p>' +
            '<p class="cl-reason">' + esc(f.reason) + '</p>' +
            (meta.length ? '<p class="cl-meta">' + esc(meta.join(' · ')) + '</p>' : '') +
            '<pre aria-label="Where it is in the database">' + esc(CL.tree(f.path, f.siblings)) + '</pre>' +
            '<pre class="cl-look" id="cl-look-' + i + '" hidden>' + esc(f.preview == null ? '(nothing to show)' : f.preview) + '</pre>' +
            '<div class="cl-btns">' +
                (isRule ? '' : '<button class="btn-ghost small" type="button" data-cl-look="' + i + '">Look</button>') +
                '<button class="btn-ghost small" type="button" data-cl-copy="' + i + '">Copy path</button>' +
                (isRule
                    ? '<a class="btn-ghost small" href="https://console.firebase.google.com/project/' + CL.PROJECT + '/database/' + CL.DB_NAME + '/rules" target="_blank" rel="noopener">Open rules</a>'
                    : '<a class="btn-ghost small" href="' + esc(CL.consoleUrl(f.path)) + '" target="_blank" rel="noopener">Open in console</a>' +
                      '<button class="btn-ghost small" type="button" data-cl-url="' + i + '">Copy database URL</button>') +
            '</div></div>';
    }

    function render(data) {
        last = data;
        const list = $('cl-list');
        const f = data.findings || [];
        const c = data.checked || {};
        $('cl-status').classList.remove('error');
        $('cl-status').textContent = 'Scanned ' + new Date(data.at).toLocaleString('en-CA', { dateStyle: 'medium', timeStyle: 'short' }) +
            ': ' + (f.length ? f.length + (f.length === 1 ? ' thing' : ' things') + ' to look at.' : 'nothing found.') +
            ' Checked against ' + (c.accounts || 0) + ' sign-in accounts and ' + (c.names || 0) + ' names.' +
            (c.rules === false ? ' The rules could not be read, so old rules were not checked.' : '');
        if (!f.length) { list.innerHTML = ''; return; }
        let html = '';
        for (const g of Object.keys(CL.GROUPS)) {
            const rows = f.map((x, i) => [x, i]).filter(([x]) => x.group === g);
            if (!rows.length) continue;
            html += '<section class="card cl-group"><h2>' + esc(CL.GROUPS[g]) + '<span class="count">' + rows.length + '</span></h2>' +
                rows.map(([x, i]) => item(x, i)).join('') + '</section>';
        }
        html += '<section class="card"><h2>How to delete one</h2><p class="sub">' +
            '1. Tap <strong>Open in console</strong> (sign in to Firebase if it asks). It opens Realtime Database at that spot.<br>' +
            '2. If it opens at the top instead, follow the tree picture: tap each name in order until you reach the one marked ◀.<br>' +
            '3. Tap that name, then its delete button (it may show as <strong>✕</strong>, a trash can, or <strong>⋮</strong> then Delete) and confirm.<br>' +
            '4. Scan again to check it is gone. The Security tab logs the delete under Database changes.<br>' +
            'For an old rule: tap <strong>Open rules</strong>, delete that section, and tap <strong>Publish</strong>.</p></section>';
        list.innerHTML = html;
    }

    async function scan() {
        const btn = $('cl-scan');
        const user = auth.currentUser;
        if (!user) return;
        btn.disabled = true;
        $('cl-status').classList.remove('error');
        $('cl-status').textContent = 'Scanning… (about 10 to 30 seconds)';
        try {
            const idToken = await user.getIdToken();
            // text/plain needs no CORS preflight
            const r = await fetch(SCAN_URL, { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: JSON.stringify({ idToken }) });
            const data = await r.json().catch(() => ({}));
            if (!r.ok) throw new Error(data.error || ('HTTP ' + r.status + (r.status === 404 ? ': the scan function is not deployed yet (see the README)' : '')));
            render(data);
        } catch (e) {
            $('cl-status').classList.add('error');
            $('cl-status').textContent = 'Scan failed. ' + (e.message || e);
        } finally {
            btn.disabled = false;
        }
    }

    $('cl-scan').addEventListener('click', scan);
    $('cl-list').addEventListener('click', e => {
        const b = e.target.closest('button');
        if (!b || !last) return;
        if (b.dataset.clLook != null) {
            const pre = $('cl-look-' + b.dataset.clLook);
            pre.hidden = !pre.hidden;
            b.textContent = pre.hidden ? 'Look' : 'Hide';
        } else if (b.dataset.clCopy != null) {
            copy('/' + last.findings[+b.dataset.clCopy].path, b);
        } else if (b.dataset.clUrl != null) {
            copy(CL.dbUrl(last.findings[+b.dataset.clUrl].path), b);
        }
    });
})();
