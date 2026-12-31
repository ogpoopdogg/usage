// E&C usage page – Security section.
// Reads security_log, which the audit functions (functions/index.js) write: sign-in activity,
// accounts, database changes and alerts. The database rules let only the admin read it. This page
// writes acks/{alertId} (an alert marked as seen), notify (which alerts send a phone notification,
// and which kinds are hidden from the alert list: types.hide_<type>, see functions/alert-types.js),
// push_test (the test button) and, in the Android app, push_tokens (index.html, setupPush).
// Uses $, esc, fmt, tile, homeTile, rankList, searchWords, hasWords, columnChart, db, TS, ecPush and ADMIN_EMAIL from index.html,
// and EC_ALERT_TYPES from functions/alert-types.js.

(function () {
    const LOG = 'security_log';
    const ROW_LIMIT = 5000;        // most entries read per list, newest first
    const FIRST_SHOW = 20;         // rows shown in each activity list before "Show more"
    const SHOW_STEP = 20;          // rows each "Show more" adds
    const AUTO_REFRESH = 2 * 60 * 1000;

    const TYPES = {
        signin:          { label: 'Signed in',          tone: 'ok' },
        signin_failed:   { label: 'Failed sign-in',     tone: 'bad' },
        signin_refused:  { label: 'Refused',            tone: 'bad' },
        signup:          { label: 'Sign-up',            tone: 'info' },
        user_created:    { label: 'Account created',    tone: 'info' },
        user_deleted:    { label: 'Account deleted',    tone: 'warn' },
        account_changed: { label: 'Account changed',    tone: 'warn' },
        email_sent:      { label: 'Email sent',         tone: 'muted' },
        sms_sent:        { label: 'SMS code sent',      tone: 'muted' },
        // PlutoScan (sent by plutoscan-audit/ through auditIngest)
        purchase:         { label: 'Purchase',               tone: 'ok' },
        purchase_removed: { label: 'Paid access removed',    tone: 'warn' },
        course_denied:    { label: 'Turned away from course', tone: 'bad' },
        checkout:         { label: 'Checkout',               tone: 'info' },
        visit:            { label: 'Visit',                  tone: 'muted' },
        stripe_paid:      { label: 'Stripe payment',         tone: 'ok' },
        payment_failed:   { label: 'Payment failed',         tone: 'bad' },
        checkout_expired: { label: 'Checkout abandoned',     tone: 'warn' },
        refund:           { label: 'Refund',                 tone: 'warn' },
        dispute:          { label: 'Chargeback',             tone: 'bad' },
        dispute_closed:   { label: 'Chargeback closed',      tone: 'info' },
        fraud_warning:    { label: 'Fraud warning',          tone: 'bad' }
    };

    let hours = 24;
    const AT = window.EC_ALERT_TYPES;
    const EMPTY = () => ({ events: [], changes: [], alerts: [], acks: {}, census: {}, devices: {}, stats: {}, pluto: {}, notify: null, phones: {}, cut: {} });
    let data = EMPTY();
    const FIRST = () => ({ alerts: FIRST_SHOW, events: FIRST_SHOW, changes: FIRST_SHOW });
    let shown = FIRST();
    let started = false;
    let askHide = null;            // the alert whose "are you sure?" box is open (serious kinds)
    let justHid = null;            // the kind just hidden, for the Undo line
    let timer = null;
    const charts = {};

    // ===== HELPERS =====
    // The smallest push id made at time t: push ids start with 8 characters of time, so a range
    // of the log can be read by key with no index.
    const PUSH_CHARS = '-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz';
    function pushIdAt(t) {
        let out = '';
        for (let i = 0; i < 8; i++) { out = PUSH_CHARS.charAt(t % 64) + out; t = Math.floor(t / 64); }
        return out;
    }
    function when(at) {
        if (!at) return '';
        // "Today 6:44 PM", "Yesterday 6:44 PM", "Dec 5, 6:44 PM" (and the year when it isn't this year)
        const d = new Date(at), now = new Date();
        const yesterday = new Date(now); yesterday.setDate(now.getDate() - 1);
        const time = d.toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit' });
        if (d.toDateString() === now.toDateString()) return 'Today ' + time;
        if (d.toDateString() === yesterday.toDateString()) return 'Yesterday ' + time;
        return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: d.getFullYear() === now.getFullYear() ? undefined : 'numeric' }) + ', ' + time;
    }
    // Entries forwarded from another app (PlutoScan) are stamped with when they arrived here;
    // their own time is kept in sentAt. Show it when they arrived late, e.g. resent after an outage.
    function whenOf(x) {
        const late = Number.isFinite(x.sentAt) && Math.abs(x.at - x.sentAt) > 120000;
        return when(x.at) + (late ? ' (happened ' + when(x.sentAt) + ')' : '');
    }
    function ago(at) {
        const s = Math.round((Date.now() - at) / 1000);
        if (s < 90) return 'just now';
        if (s < 5400) return Math.round(s / 60) + ' min ago';
        if (s < 129600) return Math.round(s / 3600) + ' h ago';
        return Math.round(s / 86400) + ' days ago';
    }
    function deviceName(ua) {
        const s = String(ua || '');
        if (!s) return '';
        const browser = /Edg\//.test(s) ? 'Edge' : /OPR\//.test(s) ? 'Opera' : /SamsungBrowser/.test(s) ? 'Samsung Internet'
            : /CriOS|Chrome\//.test(s) ? 'Chrome' : /FxiOS|Firefox\//.test(s) ? 'Firefox' : /Safari\//.test(s) ? 'Safari'
            : /okhttp|Dalvik/.test(s) ? 'Android app' : /node|curl|python|Go-http|axios|Postman|wget/i.test(s) ? 'Script' : 'Browser';
        const os = /Android/.test(s) ? 'Android' : /iPhone|iPad|iPod/.test(s) ? 'iPhone/iPad' : /Windows/.test(s) ? 'Windows'
            : /Mac OS X|Macintosh/.test(s) ? 'Mac' : /CrOS/.test(s) ? 'Chromebook' : /Linux/.test(s) ? 'Linux' : '';
        return os ? browser + ' on ' + os : browser;
    }
    function list(obj) {
        return Object.keys(obj || {}).map(k => Object.assign({ id: k }, obj[k])).sort((a, b) => (b.at || 0) - (a.at || 0));
    }
    function typeLabel(t) { return TYPES[t] ? TYPES[t].label : t; }
    function pill(text, tone) { return '<span class="pill ' + esc(tone || 'muted') + '">' + esc(text) + '</span>'; }
    function who(by) {
        if (!by) return '';
        if (by.type === 'admin') return 'Server or console';
        if (by.type === 'unauthenticated') return 'Not signed in';
        // PlutoScan payment setup watch (plutoscan-audit/functions/setup.js)
        if (by.type === 'stripe') return by.request ? 'Stripe API request ' + by.request : 'Stripe itself (no API request)';
        if (by.type === 'google') return (by.email || 'Unknown Google account') + (by.ip ? ' from ' + by.ip : '');
        if (by.type === 'check') return 'Hourly Stripe check';
        return by.email || (by.uid ? 'uid ' + by.uid : 'Unknown');
    }
    const WRITERS = { app_user: 'a signed-in account', admin: 'server code or the Firebase console',
        unauthenticated: 'someone not signed in', unknown: 'Firebase did not say who',
        stripe: 'Stripe event. Stripe does not send the Dashboard user or IP address; look the request up in Stripe under Developers, then Logs',
        google: 'Google Cloud audit log', check: 'the hourly Stripe check noticed it' };
    function short(v) {
        if (v == null) return '—';
        const s = typeof v === 'string' ? v : JSON.stringify(v);
        return s.length > 80 ? s.slice(0, 80) + '…' : s;
    }
    function count(arr, keyFn) {
        const m = {};
        arr.forEach(x => { const k = keyFn(x); if (k) m[k] = (m[k] || 0) + 1; });
        return Object.keys(m).map(k => [k, m[k]]).sort((a, b) => b[1] - a[1]);
    }
    function status(msg, isError) {
        const el = $('sec-status');
        el.textContent = msg || '';
        el.classList.toggle('error', !!isError);
    }

    // ===== LOAD =====
    async function readRange(name, since) {
        const snap = await db.ref(LOG + '/' + name).orderByKey().startAt(pushIdAt(since)).limitToLast(ROW_LIMIT).once('value');
        data.cut[name] = snap.numChildren() >= ROW_LIMIT;
        return list(snap.val());
    }

    // auto: a timed refresh, which keeps how many rows are shown and skips while a change is open
    async function load(auto) {
        if (auto === true && document.querySelector('#sec-changes .change-detail:not([hidden])')) return;
        const since = Date.now() - hours * 3600 * 1000;
        if (auto !== true) status('Loading the last ' + rangeLabel() + '…');
        try {
            const [events, changes, alerts, acks, census, devices, stats, pluto, notify, phones] = await Promise.all([
                readRange('events', since),
                readRange('changes', since),
                readRange('alerts', Date.now() - Math.max(hours, 24 * 30) * 3600 * 1000),
                db.ref(LOG + '/acks').once('value'),
                db.ref(LOG + '/census').once('value'),
                db.ref(LOG + '/devices').once('value'),
                db.ref(LOG + '/stats').orderByKey().limitToLast(31).once('value'),
                db.ref(LOG + '/ext/plutoscan/census').once('value'),
                db.ref(LOG + '/notify').once('value'),
                db.ref(LOG + '/push_tokens').once('value')
            ]);
            data = Object.assign(data, { events, changes, alerts, acks: acks.val() || {}, census: census.val() || {},
                devices: devices.val() || {}, stats: stats.val() || {}, pluto: pluto.val() || {},
                notify: notify.val(), phones: phones.val() || {} });
            if (auto !== true) shown = FIRST();
            loadedOnce = true;
            fillFilters();
            render();
            status('Updated ' + new Date().toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit' }) +
                (data.cut.events || data.cut.changes ? '. Only the newest ' + fmt(ROW_LIMIT) + ' entries of each list are shown; pick a shorter range to see the rest.' : ''));
        } catch (err) {
            console.error(err);
            status(err && err.code === 'PERMISSION_DENIED'
                ? 'The database refused the read. The security_log read rule must allow ' + ADMIN_EMAIL + ' (see the README).'
                : 'Could not load the security log: ' + (err && err.message ? err.message : err), true);
        }
    }
    function rangeLabel() { return hours === 24 ? '24 hours' : (hours / 24) + ' days'; }

    // ===== RENDER =====
    function render() {
        renderHealth();
        renderSummary();
        renderTiles();
        renderAlerts();
        renderCharts();
        renderTop();
        renderEvents();
        renderChanges();
        renderAccounts();
    }

    function renderHealth() {
        const last = Math.max(data.events[0] ? data.events[0].at : 0, data.changes[0] ? data.changes[0].at : 0);
        const days = Object.keys(data.stats).sort();
        const today = days.length ? data.stats[days[days.length - 1]] : null;
        if (!days.length && !last) {
            $('sec-health').innerHTML = '<div class="warnbox"><strong>Nothing has been logged yet.</strong> ' +
                'The security functions write this log once they are deployed (see the README in this repo). Until then, this section stays empty.</div>';
            return;
        }
        const runs = today ? Object.keys(today).reduce((s, k) => s + (Number(today[k]) || 0), 0) : 0;
        $('sec-health').innerHTML = '<p class="status" style="margin:-4px 0 12px">Last entry ' + (last ? esc(ago(last)) : 'not in this range') +
            ' · watchers ran ' + fmt(runs) + ' times on ' + esc(days[days.length - 1] || 'the last day') + ' (UTC)</p>';
    }

    function renderTiles() {
        const e = data.events;
        const n = t => e.filter(x => x.type === t).length;
        const open = visibleAlerts().filter(a => !data.acks[a.id]);
        const openHigh = open.filter(a => a.level === 'high').length;
        const deletes = data.changes.filter(c => c.action === 'deleted').length;
        $('sec-tab-count').textContent = open.length > 999 ? '999+' : String(open.length);
        $('sec-tab-count').hidden = !open.length;
        $('sec-tiles').innerHTML =
            tile(open.length, openHigh ? 'Alerts not seen (' + openHigh + ' high)' : 'Alerts not seen', openHigh ? 'bad' : open.length ? 'warn' : '')
                .replace('<div class="tile', '<div data-open="alerts" role="button" tabindex="0" class="tile tap') +
            tile(n('signin'), 'Sign-ins') +
            tile(n('signin_failed'), 'Failed sign-ins', n('signin_failed') ? 'warn' : '') +
            tile(n('signin_refused'), 'Refused accounts', n('signin_refused') ? 'warn' : '') +
            tile(n('user_created') + n('signup'), 'New accounts') +
            tile(data.changes.length, 'Database changes' + (deletes ? ' (' + fmt(deletes) + ' deletes)' : '')) +
            (Object.keys(data.pluto).length || n('purchase') || n('course_denied')
                ? tile(n('purchase'), 'PlutoScan purchases') +
                  tile(Object.values(data.pluto).filter(a => a && a.paid).length, 'PlutoScan paid (of ' + fmt(Object.keys(data.pluto).length) + ')')
                : '');
        renderHome();
    }

    // The home tiles of the Security tab, with the main number of each section
    function renderHome() {
        const open = visibleAlerts().filter(a => !data.acks[a.id]);
        const high = open.filter(a => a.level === 'high').length;
        const signins = data.events.filter(e => e.type === 'signin').length;
        const bad = data.events.filter(e => e.type === 'signin_failed' || e.type === 'signin_refused').length;
        const deletes = data.changes.filter(c => c.action === 'deleted').length;
        const accounts = Object.values(data.census);
        const staff = accounts.filter(a => /@ec\.com$/.test((a && a.email) || '')).length;
        const inRange = ' in ' + rangeLabel();
        $('sec-home').innerHTML =
            homeTile('alerts', 'Alerts', open.length,
                open.length ? fmt(open.length) + ' not seen' + (high ? ', <span class="e">' + fmt(high) + ' high</span>' : '') : 'All seen', high ? 'bad' : open.length ? 'warn' : '') +
            homeTile('signins', 'Sign-ins', signins,
                bad ? '<span class="e">' + fmt(bad) + ' failed or refused</span>' + inRange : 'None failed' + inRange) +
            homeTile('changes', 'Database changes', data.changes.length,
                (deletes ? '<span class="e">' + fmt(deletes) + ' deleted</span>' : 'Nothing deleted') + inRange) +
            homeTile('accounts', 'Accounts', accounts.length, accounts.length ? fmt(staff) + ' staff' : 'Fills in within 30 minutes') +
            homeTile('overview', 'Overview', '', 'All the totals and the sign-in chart', '', true);
    }

    // Alerts of kinds that aren't hidden. Hidden kinds are still saved; they just don't show.
    function visibleAlerts() { return data.alerts.filter(a => !AT.isHidden(a, data.notify)); }

    function alertText(a) {
        return [a.level, a.title, a.detail, AT.TYPES[AT.typeOf(a)].label, whenOf(a), a.src, data.acks[a.id] ? 'seen' : 'new'].concat(a.downloads && a.downloads.people ? a.downloads.people.map(p => p.who) : []);
    }
    function renderAlerts() {
        const showSeen = $('sec-show-seen').checked;
        const words = searchWords($('sec-al-q').value);
        const visible = visibleAlerts();
        // While searching, seen alerts are searched too, so an old one can still be found
        const rows = visible.filter(a => (words.length || showSeen || !data.acks[a.id]) && hasWords(words, alertText(a)));
        $('sec-ack-all').disabled = !visible.some(a => !data.acks[a.id]);
        $('sec-hidden-note').innerHTML = hiddenNote();
        if (!rows.length && words.length) {
            $('sec-alerts').innerHTML = '<div class="empty">No alert from the last 30 days matches your search.' +
                (AT.hiddenTypes(data.notify).length ? ' Alerts of hidden kinds are not searched.' : '') + '</div>';
            return;
        }
        if (!rows.length) {
            $('sec-alerts').innerHTML = '<div class="empty">' + (visible.length ? 'Every alert has been marked as seen.' : data.alerts.length ? 'No alerts to show. The ones from the last 30 days are all of hidden kinds.' : 'No alerts in the last 30 days.') + '</div>';
            return;
        }
        // One folder per topic. Closed until tapped, except while searching (then every folder with a match is open),
        // and right after the Alerts tile was tapped (then every folder with an unseen alert is open).
        if (openUnseenNext && loadedOnce) {
            openUnseenNext = false;
            openTopics.clear(); topicShown = {};
            visible.filter(a => !data.acks[a.id]).forEach(a => openTopics.add(topicOf(a)));
        }
        topicRows = {};
        rows.forEach(a => { const t = topicOf(a); (topicRows[t] = topicRows[t] || []).push(a); });
        $('sec-alerts').innerHTML = ALERT_TOPICS.map(([id, label]) => {
            const mine = topicRows[id];
            if (!mine) return '';
            const open = !!words.length || openTopics.has(id);
            const unseen = mine.filter(a => !data.acks[a.id]);
            const high = unseen.filter(a => a.level === 'high').length;
            const limit = topicShown[id] || TOPIC_FIRST;
            return '<div class="folder' + (open ? ' open' : '') + '">' +
                '<button type="button" class="folder-h" data-topic="' + id + '" aria-expanded="' + open + '"><span class="t">' + esc(label) + '</span>' +
                    (high ? '<span class="hi">' + fmt(high) + ' high</span>' : '') + '<span class="c">' + fmt(mine.length) + '</span><span class="arr" aria-hidden="true">' + (open ? '▾' : '▸') + '</span></button>' +
                (open ? '<div class="folder-b">' + mine.slice(0, limit).map(alertCard).join('') +
                    (mine.length > limit ? '<div class="more"><button class="btn-ghost" type="button" data-topic-more="' + id + '">Show more ▾ <span class="more-n">(' + fmt(mine.length - limit) + ' more)</span></button></div>' : '') +
                    (unseen.length > 1 ? '<div class="folder-foot"><button class="btn-ghost small" type="button" data-topic-ack="' + id + '">Mark these ' + fmt(unseen.length) + ' as seen</button></div>' : '') +
                '</div>' : '') +
            '</div>';
        }).join('');
    }

    // One alert, with its Seen button and the switch that hides its kind
    function alertCard(a) {
        const tone = { high: 'bad', medium: 'warn', low: 'info' };
        const t = AT.typeOf(a), label = AT.TYPES[t].label;
        return '<div class="alert' + (data.acks[a.id] ? ' seen' : '') + '">' +
            '<div class="alert-top">' +
                '<div class="alert-body">' + pill(a.level || 'low', tone[a.level] || 'info') + '<strong>' + esc(a.title) + '</strong><span>' + esc(a.detail) + '</span>' +
                '<small>' + esc(whenOf(a)) + ' · ' + esc(label) + (AT.wantsPush(a, data.notify) ? '' : ' · no notification') + '</small></div>' +
                (data.acks[a.id] ? '<span class="seen-mark">Seen</span>'
                    : '<button class="btn-ghost small" type="button" data-ack="' + esc(a.id) + '">Seen</button>') +
            '</div>' + downloadsBlock(a) + kindRow(a, t, label) +
        '</div>';
    }

    // On a download alert: who downloaded what in that hour, from Google's database read log
    // (functions/watch.js downloadsByPerson). Alerts from before 2026-12-31 don't have it.
    function downloadsBlock(a) {
        if (AT.typeOf(a) !== 'download_spike') return '';
        const d = a.downloads;
        const mb = n => n < 1e5 ? Math.max(1, Math.round(n / 1e3)) + ' KB' : (n / 1e6).toFixed(n < 1e7 ? 1 : 0) + ' MB';
        const head = '<div class="dl-who"><div class="dl-h">Who downloaded it' + (d && d.from ? ' (' + esc(new Date(d.from).toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit' }) + ' to ' + new Date(d.to).toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit' })) + ')' : '') + '</div>';
        if (!d) return head + '<div class="dl-note">This alert came before the app could tell who downloaded what.</div></div>';
        if (d.status === 'none') return head + '<div class="dl-note">Google\'s read log had nothing for this hour. The "Data Read" audit log for the Realtime Database is probably not turned on (see the README, "Who downloaded what").</div></div>';
        if (d.status === 'no_access') return head + '<div class="dl-note">The watcher isn\'t allowed to read Google\'s read log yet. It needs the "Private Logs Viewer" role (see the README, "Who downloaded what").</div></div>';
        if (d.status !== 'ok') return head + '<div class="dl-note">Could not read Google\'s read log: ' + esc(d.error || 'unknown error') + '</div></div>';
        const kind = { user: '', server: 'our own server jobs (backup, watchers)', google: 'Google account (console or a script)', anon: 'not signed in' };
        const people = (d.people || []).map(p =>
            '<li><strong>' + esc(p.who) + '</strong> ' + esc(mb(p.bytes || 0)) + ' in ' + fmt(p.reads || 0) + ' read' + (p.reads === 1 ? '' : 's') +
            (kind[p.kind] ? ' · ' + esc(kind[p.kind]) : '') + (p.ips && p.ips.length ? ' · IP ' + esc(p.ips.join(', ')) : '') +
            '<ul>' + (p.paths || []).map(q => '<li><code>' + esc(q.path) + '</code> ' + esc(mb(q.bytes || 0)) + ' (' + fmt(q.reads || 0) + ')</li>').join('') +
            (p.morePaths ? '<li>and ' + fmt(p.morePaths) + ' more places</li>' : '') + '</ul></li>').join('');
        return head + '<ol class="dl-list">' + people + '</ol>' +
            '<div class="dl-note">Google\'s log counted ' + esc(mb(d.bytes || 0)) + ' in ' + fmt(d.reads || 0) + ' reads' +
            (d.morePeople ? ', plus ' + fmt(d.morePeople) + ' more people not listed' : '') +
            (d.cut ? '. Only the first 15,000 reads of the hour were counted' : '') +
            '. Updates sent to screens that were already open aren\'t in that log, so it can be less than the alert\'s total.</div></div>';
    }

    // The topic folders of the alert list. A kind not listed goes in "Watchers and other"; every PlutoScan kind goes in PlutoScan.
    const ALERT_TOPICS = [
        ['signins', 'Sign-ins and accounts', ['failed_signins', 'refused', 'new_staff', 'account_deleted', 'account_changed', 'new_device', 'reset_blocked',
            'signin_guessing', 'new_account', 'night_signin', 'new_network', 'report_flood']],
        ['data', 'Data changes and deletes', ['access_change', 'settings_change', 'no_signin_change', 'nonstaff_change', 'large_delete', 'many_deletes',
            'injection', 'locked_area_write', 'download_spike']],
        ['timeclock', 'Time clock', ['tc_punch_changed', 'tc_shift_deleted']],
        ['backups', 'Backups', ['backup_failed', 'backup_vault_failed']],
        ['cloud', 'Cloud, GitHub and rules', ['rules_changed', 'cloud_access', 'cloud_functions', 'budget', 'github_access', 'github_push', 'github_site', 'ingest_key']],
        ['pluto', 'PlutoScan', []],
        ['watchers', 'Watchers and other', []]
    ];
    const TOPIC_FIRST = 20;        // alerts shown in an open folder before "Show more"
    let topicRows = {};            // the alerts in each folder, as last drawn
    const openTopics = new Set();
    let openUnseenNext = false;    // open every folder with an unseen alert at the next draw (set by ecSecurity.openUnseen)
    let loadedOnce = false;
    let topicShown = {};
    function topicOf(a) {
        const t = AT.typeOf(a);
        if (AT.TYPES[t] && AT.TYPES[t].group === 'pluto') return 'pluto';
        const f = ALERT_TOPICS.find(x => x[2].includes(t));
        return f ? f[0] : 'watchers';
    }

    // A row of buttons that narrows a list. items: [{ v, label, n, bad }]; a button with nothing in it is left out unless picked.
    function chipRow(name, items, current) {
        return items.filter(i => i.n || i.v === current || i.v === 'all').map(i =>
            '<button type="button" class="chip' + (i.bad && i.n ? ' bad' : '') + '" data-chip="' + name + '" data-v="' + esc(i.v) + '" aria-pressed="' + (i.v === current) + '">' +
            esc(i.label) + ' <b>' + fmt(i.n) + '</b></button>').join('');
    }
    let evKind = 'all', chArea = 'all', accKind = 'all';


    // The switch at the bottom of each alert: turning it off hides every alert of that kind.
    function kindRow(a, t, label) {
        if (!AT.canHide(t)) return '<div class="kind-row"><span class="kind-txt">Always shown: this is the alarm for alert settings being changed.</span></div>';
        if (askHide === a.id) {
            return '<div class="kind-ask" role="alert"><p><strong>Hide every “' + esc(label) + '” alert?</strong> This is a serious kind of alert. ' +
                'They won’t show here or on your phone. The watcher keeps running and saving them, and you can show them again any time from <em>Alerts</em> at the top.</p>' +
                '<div class="kind-ask-btns"><button class="btn-ghost small danger" type="button" data-hide-yes="' + esc(t) + '">Yes, hide them</button>' +
                '<button class="btn-ghost small" type="button" data-hide-no>Keep showing</button></div></div>';
        }
        return '<label class="kind-row"><span class="kind-txt">Show “' + esc(label) + '” alerts</span>' +
            '<input type="checkbox" class="switch sm" role="switch" checked data-hide-type="' + esc(t) + '" data-alert="' + esc(a.id) + '"></label>';
    }

    // The line above the list: Undo right after hiding, otherwise how many kinds are hidden.
    function hiddenNote() {
        const kinds = AT.hiddenTypes(data.notify);
        if (!kinds.length) return '';
        const n = data.alerts.filter(a => AT.isHidden(a, data.notify)).length;
        const count = n ? ' (' + fmt(n) + (n === 1 ? ' alert' : ' alerts') + ' in the last 30 days)' : '';
        if (justHid && kinds.includes(justHid)) {
            return '<div class="hidden-note">Hid “' + esc(AT.TYPES[justHid].label) + '” alerts' + count + '. ' +
                '<button class="btn-ghost small" type="button" data-unhide="' + esc(justHid) + '">Undo</button></div>';
        }
        return '<div class="hidden-note">' + kinds.length + (kinds.length === 1 ? ' kind of alert is' : ' kinds of alert are') + ' hidden' + count + '. ' +
            '<button class="btn-ghost small" type="button" data-see-hidden>See hidden</button></div>';
    }

    function setHidden(t, hide) {
        const s = settings();
        if (hide) s.types[AT.HIDE + t] = true; else delete s.types[AT.HIDE + t];
        justHid = hide ? t : null;
        askHide = null;
        saveSettings(s, true);
    }

    function ack(ids) {
        const updates = {};
        ids.forEach(id => { updates[id] = true; data.acks[id] = true; });
        renderAlerts();
        renderTiles();
        db.ref(LOG + '/acks').update(updates).catch(err => {
            console.error(err);
            ids.forEach(id => { delete data.acks[id]; });
            renderAlerts();
            renderTiles();
            status('Could not mark alerts as seen: ' + (err && err.message ? err.message : err), true);
        });
    }

    function renderCharts() {
        // Sign-ins: buckets of an hour for 24 hours, a day otherwise. Two series: worked, and failed or refused.
        const step = hours <= 24 ? 3600 * 1000 : 24 * 3600 * 1000;
        const end = Date.now();
        const start = end - hours * 3600 * 1000;
        const slots = Math.ceil((end - start) / step);
        const labels = [];
        for (let i = 0; i < slots; i++) {
            const d = new Date(start + (i + 1) * step);
            labels.push(step < 86400000 ? d.toLocaleTimeString('en-CA', { hour: 'numeric' }) : d.toLocaleDateString('en-CA', { month: 'short', day: 'numeric' }));
        }
        const okN = new Array(slots).fill(0), badN = new Array(slots).fill(0);
        data.events.forEach(e => {
            const into = e.type === 'signin' ? okN : e.type === 'signin_failed' || e.type === 'signin_refused' ? badN : null;
            if (into) into[Math.min(slots - 1, Math.max(0, Math.floor((e.at - start) / step)))]++;
        });
        columnChart('sec-signins-chart', labels, [
            { label: 'Signed in', data: okN, color: '#3DDC97' },
            { label: 'Failed or refused', data: badN, color: '#FF6B5B' }
        ], charts);

        renderAreas();
    }
    // Changes by area, most changed first
    function renderAreas() {
        const areas = count(data.changes, c => c.area);
        $('sec-areas').innerHTML = rankList(areas.map(([area, n]) => {
            const of = data.changes.filter(c => c.area === area);
            const by = act => of.filter(c => c.action === act).length;
            const parts = [['created', by('created')], ['updated', by('updated')], ['deleted', by('deleted')]].filter(p => p[1]);
            return { name: area, value: n, dig: { section: 'changes', area }, sub: parts.map(p => (p[0] === 'deleted' ? '<span class="e">' : '<span>') + fmt(p[1]) + ' ' + p[0] + '</span>').join(' · ') };
        }), 'No database changes in this range.', 12, searchWords($('sec-areas-q').value));
    }

    // The top-10 lists. A search looks through every row, not only the top 10.
    const failedSignIns = () => data.events.filter(e => e.type === 'signin_failed' || e.type === 'signin_refused');
    const ranks = (rows, bad) => rows.map(r => ({ name: r[0], value: r[1], bad }));
    // dig: tapping a row opens the matching log (see "TAP TO DIG IN" below)
    const digTo = (section, extra) => r => Object.assign(r, { dig: Object.assign({ section, q: r.name }, extra) });
    function renderTopEmail() { $('sec-top-email').innerHTML = rankList(ranks(count(failedSignIns(), e => e.email || '(no email)'), true).map(r => r.name === '(no email)' ? r : digTo('signins', { kind: 'problems' })(r)), 'None in this range.', 10, searchWords($('sec-email-q').value)); }
    function renderTopIp() { $('sec-top-ip').innerHTML = rankList(ranks(count(failedSignIns(), e => e.ip), true).map(digTo('signins', { kind: 'problems' })), 'None in this range.', 10, searchWords($('sec-ip-q').value)); }
    function renderTopWriters() {
        // Also findable by the uid behind a name
        const uids = {};
        data.changes.forEach(c => { if (c.by && c.by.uid) uids[who(c.by)] = c.by.uid; });
        $('sec-top-writers').innerHTML = rankList(ranks(count(data.changes, c => who(c.by)), false).map(r => digTo('changes')(Object.assign(r, { find: uids[r.name] }))),
            'None in this range.', 10, searchWords($('sec-writers-q').value));
    }
    function renderTop() { renderTopEmail(); renderTopIp(); renderTopWriters(); }

    // ----- sign-in activity -----
    function fillFilters() {
        const apps = Array.from(new Set(data.events.map(e => e.app).filter(Boolean))).sort();
        fillSelect('sec-ev-app', apps.map(a => [a, a]), 'All apps');
    }
    function fillSelect(id, options, allLabel) {
        const sel = $(id);
        const keep = sel.value;
        sel.innerHTML = '<option value="all">' + esc(allLabel) + '</option>' +
            options.map(o => '<option value="' + esc(o[0]) + '">' + esc(o[1]) + '</option>').join('');
        sel.value = options.some(o => o[0] === keep) ? keep : 'all';
    }

    // The buttons above Sign-in activity: [value, label, test, red count]
    const PLUTO_EVENTS = ['purchase', 'purchase_removed', 'course_denied', 'checkout', 'stripe_paid', 'payment_failed', 'checkout_expired', 'refund', 'dispute', 'dispute_closed', 'fraud_warning'];
    const EV_KINDS = [
        // Visits are many and rarely interesting, so only their own button shows them.
        ['all', 'All', e => e.type !== 'visit'],
        ['problems', 'Problems', e => !e.ok, true],
        ['signin', 'Signed in', e => e.type === 'signin'],
        ['accounts', 'Accounts made, changed or deleted', e => ['signup', 'user_created', 'user_deleted', 'account_changed'].includes(e.type)],
        ['messages', 'Emails and SMS', e => e.type === 'email_sent' || e.type === 'sms_sent'],
        ['pluto', 'PlutoScan and Stripe', e => PLUTO_EVENTS.includes(e.type)],
        ['visit', 'PlutoScan visits', e => e.type === 'visit']
    ];
    function renderEvents() {
        const app = $('sec-ev-app').value;
        const words = searchWords($('sec-ev-q').value);
        const base = data.events.filter(e =>
            (app === 'all' || e.app === app) &&
            hasWords(words, [e.email, e.claimedEmail, e.ip, e.uid, e.phone, e.code, e.reason, e.ua, deviceName(e.ua), e.app, typeLabel(e.type),
                e.action, e.method, e.provider, e.emailType, e.smsType, e.step, e.amount, e.page, e.referrer, e.changes, whenOf(e)]));
        const kind = EV_KINDS.find(k => k[0] === evKind) || EV_KINDS[0];
        $('sec-ev-chips').innerHTML = chipRow('ev', EV_KINDS.map(k => ({ v: k[0], label: k[1], n: base.filter(k[2]).length, bad: k[3] })), kind[0]);
        const rows = base.filter(kind[2]);
        if (!rows.length) { $('sec-events').innerHTML = '<div class="empty">No sign-in activity matches.</div>'; return; }
        const detail = e => {
            const bits = [];
            if (e.code) bits.push(e.code);
            if (e.reason) bits.push(e.reason);
            if (e.action) bits.push('while: ' + e.action);
            if (e.method) bits.push('with: ' + e.method);
            if (e.provider) bits.push(e.provider);
            if (e.emailType) bits.push(e.emailType);
            if (e.smsType) bits.push(e.smsType);
            if (e.changes) bits.push(e.changes.map(c => c.label + ': ' + short(c.b) + ' → ' + short(c.a)).join('; '));
            if (e.type === 'signin_refused') bits.push(e.verified ? 'token checked' : 'not verified' + (e.tokenError ? ' (' + e.tokenError + ')' : ''));
            if (e.step) bits.push('step: ' + e.step);
            if (e.amount) bits.push(e.amount);
            if (e.stripeEvent && e.livemode === false) bits.push('Stripe test mode');
            if (e.type === 'visit' || e.type === 'course_denied') bits.push(e.page || '');
            if (e.referrer) bits.push('from: ' + e.referrer);
            if (e.type === 'course_denied' || (e.type === 'checkout' && e.step === 'started')) bits.push(e.verified ? 'token checked' : 'not signed in or not verified');
            if (e.claimedEmail) bits.push('page said ' + e.claimedEmail);
            if (e.type === 'signup' && e.ok === false) bits.push('blocked');
            return bits.join(' · ');
        };
        const tone = e => ((e.type === 'signup' || e.type === 'checkout' || e.type === 'purchase') && e.ok === false ? 'bad' : TYPES[e.type] ? TYPES[e.type].tone : 'muted');
        $('sec-events').innerHTML = '<ul class="items">' +
            rows.slice(0, shown.events).map(e => {
                const meta = [e.app, e.ip, deviceName(e.ua)].filter(Boolean).join(' · ');
                const d = detail(e);
                return '<li class="item">' +
                    '<div class="item-top">' + pill(e.type === 'signup' && e.ok === false ? 'Sign-up blocked' : typeLabel(e.type), tone(e)) +
                        '<span class="time">' + esc(whenOf(e)) + '</span></div>' +
                    '<div class="item-main">' + esc(e.email || e.phone || (e.uid ? 'uid ' + e.uid : 'No account')) + (e.staff ? ' <span class="tag">staff</span>' : '') + '</div>' +
                    (meta ? '<div class="item-meta">' + esc(meta) + '</div>' : '') +
                    (d ? '<div class="item-detail">' + esc(d) + '</div>' : '') + '</li>';
            }).join('') + '</ul>' + more('events', rows.length);
    }

    // "Show more" under a long list (only the shown rows are drawn, which keeps big lists fast), and "Show less" once opened up
    function more(name, total) {
        const left = total - shown[name];
        if (left <= 0 && shown[name] <= FIRST_SHOW) return '';
        return '<div class="more">' +
            (left > 0 ? '<button class="btn-ghost" type="button" data-more="' + name + '">Show more ▾ <span class="more-n">(' + fmt(left) + ' more)</span></button>' : '') +
            (shown[name] > FIRST_SHOW ? '<button class="btn-ghost" type="button" data-less="' + name + '">Show less ▴</button>' : '') + '</div>';
    }

    // ----- database changes -----
    function renderChanges() {
        const action = $('sec-ch-action').value, by = $('sec-ch-by').value;
        const words = searchWords($('sec-ch-q').value);
        const base = data.changes.filter(c =>
            (action === 'all' || c.action === action) &&
            (by === 'all' || (c.by && c.by.type === by)) &&
            hasWords(words, [c.path, c.area, c.action, who(c.by), c.by && c.by.uid, whenOf(c),
                (c.fields || []).map(f => [f.f, f.b, f.a])]));
        // One button per area, busiest first
        const areaN = {};
        base.forEach(c => { areaN[c.area] = (areaN[c.area] || 0) + 1; });
        $('sec-ch-chips').innerHTML = chipRow('ch', [{ v: 'all', label: 'All areas', n: base.length }]
            .concat(Object.keys(areaN).sort((x, y) => areaN[y] - areaN[x] || x.localeCompare(y)).map(a => ({ v: a, label: a, n: areaN[a] }))), chArea);
        const rows = base.filter(c => chArea === 'all' || c.area === chArea);
        if (!rows.length) { $('sec-changes').innerHTML = '<div class="empty">No database changes match.</div>'; return; }
        const tone = { created: 'ok', updated: 'info', deleted: 'bad' };
        $('sec-changes').innerHTML = '<ul class="items">' +
            rows.slice(0, shown.changes).map(c => {
                const fields = c.fields || [];
                const summary = c.action === 'deleted' ? fmt(c.n || 0) + ' values removed'
                    : fields.slice(0, 3).map(f => f.f + ': ' + short(f.b) + ' → ' + short(f.a)).join('; ') + (fields.length > 3 ? '; +' + (fields.length - 3) + ' more' : '');
                return '<li class="item">' +
                    '<div class="item-top"><span>' + pill(c.action, tone[c.action]) + ' <strong>' + esc(c.area) + '</strong></span><span class="time">' + esc(whenOf(c)) + '</span></div>' +
                    '<div class="item-main">' + esc(who(c.by)) + (c.by && c.by.type === 'unauthenticated' ? ' ' + pill('not signed in', 'bad') : '') + '</div>' +
                    '<div class="item-meta mono">' + esc(c.path) + '</div>' +
                    (summary ? '<div class="item-detail">' + esc(summary) + '</div>' : '') +
                    '<div class="item-foot"><button class="btn-ghost small" type="button" data-change="' + esc(c.id) + '" aria-expanded="false">Details</button></div>' +
                    '<div class="change-detail" id="chd-' + esc(c.id) + '" hidden></div></li>';
            }).join('') + '</ul>' + more('changes', rows.length);
    }

    function showChange(id, btn) {
        const box = document.getElementById('chd-' + id);
        if (!box) return;
        if (!box.hidden) { box.hidden = true; btn.setAttribute('aria-expanded', 'false'); btn.textContent = 'Details'; return; }
        const c = data.changes.find(x => x.id === id);
        const fields = c.fields || [];
        const json = v => (v == null ? '(nothing)' : v._cut ? v.json + '… (cut short)' : JSON.stringify(v, null, 2));
        const val = v => (v == null ? '—' : typeof v === 'string' ? v : JSON.stringify(v));
        box.innerHTML =
            '<p>By ' + esc(who(c.by)) + (c.by && c.by.uid ? ' (uid ' + esc(c.by.uid) + ')' : '') + ': ' + esc(c.by ? WRITERS[c.by.type] || c.by.type : '') + '</p>' +
            (c.by && c.by.agent ? '<p class="sub">Tool: ' + esc(c.by.agent) + '</p>' : '') +
            (c.livemode === false ? '<p class="sub">Stripe test mode</p>' : '') +
            (fields.length ? '<h3>Changed fields</h3><dl class="fields">' +
                fields.map(f => '<div><dt>' + esc(f.f) + '</dt><dd>' + (f.b == null ? '' : '<span class="was">' + esc(val(f.b)) + '</span> → ') + esc(val(f.a)) + '</dd></div>').join('') +
                '</dl>' + (fields.length >= 40 ? '<p class="sub">Only the first 40 changed fields are listed.</p>' : '') : '') +
            '<h3>Before</h3><pre>' + esc(json(c.before)) + '</pre><h3>After</h3><pre>' + esc(json(c.after)) + '</pre>';
        box.hidden = false;
        btn.setAttribute('aria-expanded', 'true');
        btn.textContent = 'Hide details';
    }

    // ----- accounts -----
    function accountMatches(a, words) {
        return hasWords(words, [a.email, a.phone, a.uid, a.providers, a.disabled ? 'disabled' : '', /@ec\.com$/.test(a.email || '') ? 'staff' : '',
            Object.values(data.devices[a.uid] || {}).map(d => d.name || deviceName(d.ua))]);
    }
    function renderAccounts() {
        const words = searchWords($('sec-acc-q').value);
        const kind = accKind;
        // The buttons: how many accounts of each kind match the search
        const staffOf = a => /@ec\.com$/.test(a.email || '');
        const ecMatch = Object.keys(data.census).map(uid => Object.assign({ uid }, data.census[uid])).filter(a => accountMatches(a, words));
        const plMatch = Object.keys(data.pluto).map(uid => Object.assign({ uid }, data.pluto[uid])).filter(a => hasWords(words, [a.email, a.uid, a.providers, a.paid ? 'paid' : 'not paid']));
        $('sec-acc-chips').innerHTML = chipRow('acc', [
            { v: 'all', label: 'All E&C', n: ecMatch.length },
            { v: 'staff', label: 'Staff', n: ecMatch.filter(staffOf).length },
            { v: 'customers', label: 'Everyone else', n: ecMatch.filter(a => !staffOf(a)).length },
            { v: 'disabled', label: 'Disabled', n: ecMatch.filter(a => a.disabled).length, bad: true },
            { v: 'pluto', label: 'PlutoScan', n: plMatch.length },
            { v: 'pluto_paid', label: 'PlutoScan paid', n: plMatch.filter(a => a.paid).length },
            { v: 'pluto_unpaid', label: 'PlutoScan not paid', n: plMatch.filter(a => !a.paid).length }
        ], kind);
        if (kind === 'pluto' || kind === 'pluto_paid' || kind === 'pluto_unpaid') { renderPlutoAccounts(kind, words); return; }
        const uids = Object.keys(data.census);
        if (!uids.length) {
            $('sec-accounts').innerHTML = '<div class="empty">The account list fills in within 30 minutes of the functions being deployed.</div>';
            return;
        }
        const rows = uids.map(uid => Object.assign({ uid }, data.census[uid]))
            .filter(a => {
                const staff = /@ec\.com$/.test(a.email || '');
                return (kind === 'all' || (kind === 'staff' && staff) || (kind === 'customers' && !staff) || (kind === 'disabled' && a.disabled)) &&
                    accountMatches(a, words);
            })
            .sort((a, b) => (Date.parse(b.lastSignIn) || 0) - (Date.parse(a.lastSignIn) || 0));
        const date = s => (s && Date.parse(s) ? when(Date.parse(s)) : '');
        $('sec-accounts').innerHTML = '<p class="status" style="margin:0 0 8px">' + fmt(rows.length) + (words.length ? ' of ' + fmt(uids.length) : '') + ' accounts. Latest sign-in first.</p><ul class="items">' +
            rows.map(a => {
                const devices = Object.values(data.devices[a.uid] || {});
                const notes = [];
                if (a.disabled) notes.push(pill('disabled', 'warn'));
                if (a.claims) notes.push(pill('custom claims: ' + a.claims, 'bad'));
                if (a.email && !a.verified && /@/.test(a.email)) notes.push(pill('email not verified', 'muted'));
                return '<li class="item">' +
                    '<div class="item-top"><span class="item-main" style="margin:0">' + esc(a.email || a.phone || a.uid) +
                        (/@ec\.com$/.test(a.email || '') ? ' <span class="tag">staff</span>' : '') + '</span>' +
                        '<span class="time">' + esc(date(a.lastSignIn) || 'never signed in') + '</span></div>' +
                    '<div class="item-meta">' + esc([a.providers, a.created ? 'created ' + date(a.created) : ''].filter(Boolean).join(' · ')) + '</div>' +
                    (devices.length ? '<div class="item-detail">' + esc(devices.map(d => d.name || deviceName(d.ua)).join(', ')) + '</div>' : '') +
                    (notes.length ? '<div class="item-detail">' + notes.join(' ') + '</div>' : '') +
                    '<div class="item-meta mono">' + esc(a.uid) + '</div></li>';
            }).join('') + '</ul>';
    }

    // PlutoScan accounts (its own Firebase project), from auditPlutoCensus every 30 minutes
    function renderPlutoAccounts(kind, words) {
        const uids = Object.keys(data.pluto);
        if (!uids.length) {
            $('sec-accounts').innerHTML = '<div class="empty">The PlutoScan account list fills in within 30 minutes of its functions being deployed (see plutoscan-audit/README.md).</div>';
            return;
        }
        const rows = uids.map(uid => Object.assign({ uid }, data.pluto[uid]))
            .filter(a => (kind === 'pluto' || (kind === 'pluto_paid') === !!a.paid) &&
                hasWords(words, [a.email, a.uid, a.providers, a.paid ? 'paid' : 'not paid']))
            .sort((a, b) => (Date.parse(b.created) || 0) - (Date.parse(a.created) || 0));
        const date = s => (s && Date.parse(s) ? when(Date.parse(s)) : '');
        const paid = uids.filter(u => data.pluto[u] && data.pluto[u].paid).length;
        $('sec-accounts').innerHTML = '<p class="status" style="margin:0 0 8px">' + (words.length ? fmt(rows.length) + ' match. ' : '') + fmt(uids.length) + ' PlutoScan accounts, ' + fmt(paid) + ' paid. Newest first.</p><ul class="items">' +
            rows.map(a => {
                const notes = [];
                if (a.disabled) notes.push(pill('disabled', 'warn'));
                if (a.claims) notes.push(pill('custom claims: ' + a.claims, 'bad'));
                if (a.email && !a.verified) notes.push(pill('email not verified', 'muted'));
                return '<li class="item">' +
                    '<div class="item-top"><span class="item-main" style="margin:0">' + esc(a.email || a.uid) + '</span>' +
                        (a.paid ? pill('paid', 'ok') : pill('not paid', 'muted')) + '</div>' +
                    '<div class="item-meta">' + esc([a.providers, a.created ? 'created ' + date(a.created) : '', a.lastSignIn ? 'last sign-in ' + date(a.lastSignIn) : ''].filter(Boolean).join(' · ')) + '</div>' +
                    (notes.length ? '<div class="item-detail">' + notes.join(' ') + '</div>' : '') +
                    '<div class="item-meta mono">' + esc(a.uid) + '</div></li>';
            }).join('') + '</ul>';
    }

    // ===== ALERTS SETTINGS (which alerts send a phone notification) =====
    // Saved in security_log/notify as { on, types: { type: bool } }; auditAlertPush reads it for every new alert.
    function settings() {
        const n = data.notify || {};
        const types = {};
        Object.keys(AT.TYPES).forEach(t => { types[t] = AT.notifyTick(t, n); });
        AT.hiddenTypes(n).forEach(t => { types[AT.HIDE + t] = true; });  // kinds hidden from the alert list
        return { on: n.on !== false, types };
    }
    function renderSummary() {
        const s = settings();
        const kinds = Object.keys(AT.TYPES);
        const on = kinds.filter(t => s.types[t] && !AT.isHidden(t, s)).length;
        const hid = AT.hiddenTypes(s).length;
        $('sec-alert-summary').textContent = (s.on ? on + ' of ' + kinds.length + ' on' : 'notifications off') + (hid ? ' · ' + hid + ' hidden' : '');
    }
    function phoneText() {
        const phones = Object.values(data.phones || {});
        const list = phones.length ? phones.length + (phones.length === 1 ? ' phone gets' : ' phones get') + ' notifications (' +
            phones.map(p => p.device || 'Android phone').join(', ') + ').' : '';
        if (ecPush.native) {
            const here = { on: 'This phone is set up for notifications.', off: 'Setting up notifications on this phone…',
                blocked: 'Notifications are turned off for this app. Turn them on in the phone’s Settings > Apps > E&C Usage > Notifications.',
                error: 'This phone could not sign up for notifications. Close the app and open it again.' }[ecPush.state] || '';
            return { text: here + (list && ecPush.state === 'on' ? ' ' + list : ''), bad: ecPush.state === 'blocked' || ecPush.state === 'error' };
        }
        return { text: (list || 'No phone gets notifications yet.') + ' Notifications go to the E&C Usage Android app: install it and sign in to add a phone.', bad: !phones.length };
    }
    function renderSettings() {
        const s = settings();
        $('alert-sheet').classList.toggle('off', !s.on);
        $('notify-on').checked = s.on;
        $('notify-on-text').textContent = s.on ? 'On for the alerts ticked below' : 'Off: no alert sends a notification';
        const ph = phoneText();
        $('notify-phones').textContent = ph.text;
        $('notify-phones').classList.toggle('bad', ph.bad);
        $('notify-test').disabled = !Object.keys(data.phones || {}).length;
        const tone = { high: 'bad', medium: 'warn', low: 'info' };
        const hidden = AT.hiddenTypes(s);
        $('hidden-kinds').innerHTML = hidden.length
            ? hidden.map(t => {
                const T = AT.TYPES[t];
                return '<div class="check-row"><span class="txt">' + esc(T.label) + '<small>' + esc(AT.GROUPS[T.group]) + '</small></span>' + pill(T.level, tone[T.level]) +
                    '<button class="btn-ghost small" type="button" data-unhide="' + esc(t) + '">Show again</button></div>';
            }).join('')
            : '<p class="phones">Nothing is hidden. To hide a kind of alert, turn off the “Show … alerts” switch inside one of those alerts in the list.</p>';
        $('notify-types').innerHTML = Object.keys(AT.GROUPS).map(g =>
            '<fieldset><legend>' + esc(AT.GROUPS[g]) + '</legend>' +
            Object.keys(AT.TYPES).filter(t => AT.TYPES[t].group === g).map(t => {
                const T = AT.TYPES[t], hid = hidden.includes(t);
                return '<label class="check-row' + (hid ? ' is-hidden' : '') + '"><input type="checkbox" data-type="' + esc(t) + '"' + (s.types[t] && !hid ? ' checked' : '') + (s.on && !hid ? '' : ' disabled') + '>' +
                    '<span class="txt">' + esc(T.label) + (hid ? '<small>Hidden, so no notification. Show it again under Hidden alerts above.</small>' : T.help ? '<small>' + esc(T.help) + '</small>' : '') + '</span>' +
                    pill(T.level, tone[T.level]) + '</label>';
            }).join('') + '</fieldset>').join('');
        filterSheet();
        renderSummary();
    }
    // The "Find a kind of alert" box at the top of the Alerts sheet: hides the rows that don't match
    function filterSheet() {
        const words = searchWords($('notify-q').value);
        let any = false;
        const check = (row, group) => {
            // A row matches on its own words or its group's name ("PlutoScan" shows every PlutoScan kind)
            row.hidden = !hasWords(words, [row.textContent, group]);
            if (!row.hidden) any = true;
        };
        document.querySelectorAll('#hidden-kinds .check-row').forEach(row => check(row, ''));
        document.querySelectorAll('#notify-types fieldset').forEach(fs => {
            const rows = fs.querySelectorAll('.check-row');
            rows.forEach(row => check(row, fs.querySelector('legend').textContent));
            fs.hidden = !Array.from(rows).some(r => !r.hidden);
        });
        $('notify-q-none').hidden = !words.length || any;
    }
    // fromList: saved from the switch inside an alert, so errors show above the Security tab, not in the sheet.
    function saveSettings(next, fromList) {
        const was = data.notify;
        data.notify = next;
        renderSettings();
        renderAlerts();
        renderTiles();
        $('notify-saved').classList.remove('error');
        $('notify-saved').textContent = 'Saving…';
        db.ref(LOG + '/notify').set(next).then(() => {
            $('notify-saved').textContent = 'Saved. New alerts follow these settings right away.';
        }).catch(err => {
            console.error(err);
            data.notify = was;
            justHid = null;
            renderSettings();
            renderAlerts();
            renderTiles();
            const text = err && err.code === 'PERMISSION_DENIED'
                ? 'The database refused the change. The security_log rules need the notify part (see security_log.rules.json).'
                : 'Could not save: ' + (err && err.message ? err.message : err);
            $('notify-saved').classList.add('error');
            $('notify-saved').textContent = text;
            if (fromList) status(text, true);
        });
    }
    async function openSettings() {
        $('notify-saved').textContent = '';
        $('notify-test-msg').textContent = '';
        renderSettings();
        $('alert-sheet').showModal();
        try {
            // Fresh copies: a phone may have been added since the last load
            const [notify, phones] = await Promise.all([db.ref(LOG + '/notify').once('value'), db.ref(LOG + '/push_tokens').once('value')]);
            data.notify = notify.val();
            data.phones = phones.val() || {};
            renderSettings();
        } catch (e) { /* the copies from the last load stay */ }
    }
    function sendTest() {
        const btn = $('notify-test'), msg = $('notify-test-msg');
        const asked = Date.now() - 60 * 1000; // allows for the phone's clock being a little off
        btn.disabled = true;
        msg.textContent = 'Sending…';
        const ref = db.ref(LOG + '/push_result');
        let done = false;
        const finish = text => { if (done) return; done = true; ref.off('value', onResult); clearTimeout(t); msg.textContent = text; btn.disabled = false; };
        const onResult = snap => {
            const r = snap.val();
            if (r && r.at > asked) finish(r.sent ? 'Sent to ' + r.sent + (r.sent === 1 ? ' phone.' : ' phones.') : 'No phone took it. Open the app on the phone and sign in again.');
        };
        const t = setTimeout(() => finish('No answer from the server. Check that the functions are deployed (README).'), 25000);
        db.ref(LOG + '/push_test').set(TS).then(() => ref.on('value', onResult)).catch(err => finish('Could not send: ' + (err && err.message ? err.message : err)));
    }
    function wireSettings() {
        $('sec-alert-settings').addEventListener('click', openSettings);
        $('alert-sheet-close').addEventListener('click', () => $('alert-sheet').close());
        $('notify-on').addEventListener('change', e => saveSettings(Object.assign(settings(), { on: e.target.checked })));
        $('notify-types').addEventListener('change', e => {
            const box = e.target.closest('[data-type]'); if (!box) return;
            const s = settings();
            s.types[box.dataset.type] = box.checked;
            saveSettings(s);
        });
        document.querySelector('#alert-sheet .quick').addEventListener('click', e => {
            const b = e.target.closest('[data-preset]'); if (!b) return;
            const p = b.dataset.preset;
            const types = {};
            Object.keys(AT.TYPES).forEach(t => {
                types[t] = p === 'all' ? true : p === 'none' ? false : p === 'high' ? AT.TYPES[t].level === 'high' : AT.TYPES[t].on;
            });
            AT.hiddenTypes(data.notify).forEach(t => { types[AT.HIDE + t] = true; });  // presets don't change what's hidden
            saveSettings({ on: true, types });
        });
        $('notify-test').addEventListener('click', sendTest);
        $('notify-q').addEventListener('input', filterSheet);
        $('hidden-kinds').addEventListener('click', e => { const b = e.target.closest('[data-unhide]'); if (b) setHidden(b.dataset.unhide, false); });
    }

    // ===== CONTROLS =====
    function wire() {
        $('sec-range').addEventListener('click', e => {
            const b = e.target.closest('button'); if (!b) return;
            hours = Number(b.dataset.hours);
            document.querySelectorAll('#sec-range button').forEach(x => x.setAttribute('aria-pressed', String(x === b)));
            load();
        });
        $('sec-refresh').addEventListener('click', () => load());
        $('sec-show-seen').addEventListener('change', () => { shown.alerts = FIRST_SHOW; renderAlerts(); });
        $('sec-ack-all').addEventListener('click', () => ack(visibleAlerts().filter(a => !data.acks[a.id]).map(a => a.id)));
        $('sec-alerts').addEventListener('click', e => {
            const b = e.target.closest('[data-ack], [data-hide-yes], [data-hide-no], [data-topic], [data-topic-more], [data-topic-ack]'); if (!b) return;
            if (b.dataset.topic) {
                const t = b.dataset.topic;
                if (openTopics.has(t)) openTopics.delete(t); else { openTopics.add(t); topicShown[t] = TOPIC_FIRST; }
                renderAlerts();
            } else if (b.dataset.topicMore) { topicShown[b.dataset.topicMore] = (topicShown[b.dataset.topicMore] || TOPIC_FIRST) + SHOW_STEP; renderAlerts(); }
            else if (b.dataset.topicAck) ack((topicRows[b.dataset.topicAck] || []).filter(a => !data.acks[a.id]).map(a => a.id));
            else if (b.dataset.ack) ack([b.dataset.ack]);
            else if (b.dataset.hideYes) setHidden(b.dataset.hideYes, true);
            else { askHide = null; renderAlerts(); }
        });
        $('sec-alerts').addEventListener('change', e => {
            const box = e.target.closest('[data-hide-type]'); if (!box || box.checked) return;
            const t = box.dataset.hideType;
            if (AT.askBeforeHiding(t)) { askHide = box.dataset.alert; renderAlerts(); }
            else setHidden(t, true);
        });
        $('sec-hidden-note').addEventListener('click', e => {
            const b = e.target.closest('[data-unhide], [data-see-hidden]'); if (!b) return;
            if (b.dataset.unhide) setHidden(b.dataset.unhide, false);
            else openSettings().then(() => { const h = $('hidden-kinds-head'); if (h) h.scrollIntoView({ block: 'start' }); });
        });
        $('sec-ev-app').addEventListener('change', () => { shown.events = FIRST_SHOW; renderEvents(); });
        $('sec-ev-q').addEventListener('input', () => { shown.events = FIRST_SHOW; renderEvents(); });
        ['sec-ch-action', 'sec-ch-by'].forEach(id => $(id).addEventListener('change', () => { shown.changes = FIRST_SHOW; renderChanges(); }));
        $('sec-ch-q').addEventListener('input', () => { shown.changes = FIRST_SHOW; renderChanges(); });
        // TAP TO DIG IN: a row of a top list opens the full log, narrowed to that email, IP, person or area
        $('view-security').addEventListener('click', e => {
            const row = e.target.closest('[data-dig]'); if (!row || e.target.closest('[data-rank-toggle]')) return;
            const d = JSON.parse(row.dataset.dig);
            if (d.section === 'signins') {
                evKind = d.kind || 'all'; $('sec-ev-app').value = 'all'; $('sec-ev-q').value = d.q || '';
                shown.events = FIRST_SHOW; renderEvents();
            } else {
                chArea = d.area || 'all'; $('sec-ch-action').value = 'all'; $('sec-ch-by').value = 'all'; $('sec-ch-q').value = d.q || '';
                shown.changes = FIRST_SHOW; renderChanges();
            }
            showView('security', d.section, true);
        });
        $('view-security').addEventListener('keydown', e => { if ((e.key === 'Enter' || e.key === ' ') && e.target.matches('[data-dig]')) { e.preventDefault(); e.target.click(); } });
        // The button rows above Sign-in activity, Database changes and Accounts
        $('view-security').addEventListener('click', e => {
            const b = e.target.closest('[data-chip]'); if (!b) return;
            const v = b.dataset.v;
            if (b.dataset.chip === 'ev') { evKind = v; shown.events = FIRST_SHOW; renderEvents(); }
            else if (b.dataset.chip === 'ch') { chArea = v; shown.changes = FIRST_SHOW; renderChanges(); }
            else { accKind = v; renderAccounts(); }
        });
        $('sec-acc-q').addEventListener('input', renderAccounts);
        $('sec-al-q').addEventListener('input', () => { shown.alerts = FIRST_SHOW; renderAlerts(); });
        $('sec-areas-q').addEventListener('input', renderAreas);
        $('sec-writers-q').addEventListener('input', renderTopWriters);
        $('sec-email-q').addEventListener('input', renderTopEmail);
        $('sec-ip-q').addEventListener('input', renderTopIp);
        $('sec-changes').addEventListener('click', e => { const b = e.target.closest('[data-change]'); if (b) showChange(b.dataset.change, b); });
        wireSettings();
        $('view-security').addEventListener('click', e => {
            const b = e.target.closest('[data-more], [data-less]'); if (!b) return;
            const name = b.dataset.more || b.dataset.less;
            const card = b.closest('.card');
            shown[name] = b.dataset.more ? shown[name] + SHOW_STEP : FIRST_SHOW;
            ({ alerts: renderAlerts, events: renderEvents, changes: renderChanges })[name]();
            // After "Show less", bring the list's heading back into view instead of leaving the page far below it
            if (b.dataset.less && card && card.getBoundingClientRect().top < 0) card.scrollIntoView({ block: 'start' });
        });
    }

    // Called by index.html when the Security tab is shown or hidden, and on sign-out.
    window.ecSecurity = {
        show() {
            if (!started) { started = true; wire(); }
            load();
            clearInterval(timer);
            timer = setInterval(() => { if (!document.hidden) load(true); }, AUTO_REFRESH);
        },
        hide() { clearInterval(timer); timer = null; },
        refreshSettings() { if ($('alert-sheet').open) renderSettings(); },
        refreshIfShown() { if (started && !$('view-security').hidden) load(true); },
        // The Alerts tile, the "Alerts not seen" number or a notification was tapped: open every folder with an unseen alert
        openUnseen() { openUnseenNext = true; if (started) renderAlerts(); },
        reset() {
            clearInterval(timer); timer = null;
            data = EMPTY();
            askHide = null; justHid = null;
            if ($('alert-sheet').open) $('alert-sheet').close();
        }
    };
})();
