'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const L = require('./lib');

const AT = Date.UTC(2026, 9, 20, 15, 0, 0);

test('reports from the apps are checked before they are logged', () => {
  assert.equal(L.parseReport(''), null);
  assert.equal(L.parseReport('not json'), null);
  assert.equal(L.parseReport('[1]'), null);
  assert.equal(L.parseReport(JSON.stringify({ kind: 'deleted', app: 'garage' })), null);
  assert.equal(L.parseReport('x'.repeat(L.REPORT_MAX + 1)), null);

  const r = L.parseReport(JSON.stringify({ kind: 'failed', app: 'Dispatch', email: ' Bob@EC.com ', code: 'auth/wrong-password', at: 5, idToken: 7 }));
  assert.equal(r.app, 'dispatch');
  assert.equal(r.email, 'bob@ec.com');
  assert.equal(r.code, 'auth/wrong-password');
  assert.equal(r.clientAt, 5);
  assert.equal(r.idToken, null);

  assert.equal(L.parseReport(JSON.stringify({ kind: 'refused', app: '<script>' })).app, 'unknown');
  assert.equal(L.parseReport(JSON.stringify({ kind: 'failed', reason: 'y'.repeat(500) })).reason.length, 200);
});

test('a failed report becomes a signin_failed entry with where it came from', () => {
  const r = L.parseReport(JSON.stringify({ kind: 'failed', app: 'garage', email: 'a@b.com', code: 'auth/invalid-credential' }));
  const e = L.reportEntry(r, { at: AT, ip: '1.2.3.4', ua: 'UA', origin: 'https://ogpoopdogg.github.io' });
  assert.equal(e.type, 'signin_failed');
  assert.equal(e.ok, false);
  assert.equal(e.ip, '1.2.3.4');
  assert.equal(e.verified, false);
  assert.equal(e.tokenError, undefined);
});

test('a refused report trusts the verified token over the email the app sent', () => {
  const r = L.parseReport(JSON.stringify({ kind: 'refused', app: 'routeplanner', email: 'someone@ec.com', reason: 'Not on the staff list', idToken: 'tok' }));
  const e = L.reportEntry(r, { at: AT, token: { uid: 'u1', email: 'Real@Gmail.com' } });
  assert.equal(e.type, 'signin_refused');
  assert.equal(e.verified, true);
  assert.equal(e.uid, 'u1');
  assert.equal(e.email, 'real@gmail.com');
  assert.equal(e.claimedEmail, 'someone@ec.com');

  const bad = L.reportEntry(r, { at: AT, token: null, tokenError: 'auth/argument-error' });
  assert.equal(bad.verified, false);
  assert.equal(bad.tokenError, 'auth/argument-error');
  assert.equal(bad.uid, undefined);
});

test('sign-in events keep the IP, browser and sign-in method', () => {
  const e = L.authEventEntry('signin', {
    data: { uid: 'u1', email: 'Justin@ec.com', providerData: [{ providerId: 'password' }] },
    additionalUserInfo: {}, ipAddress: '9.9.9.9', userAgent: 'Mozilla/5.0 (Linux; Android 14) Chrome/130.0 Mobile Safari/537.36'
  }, AT);
  assert.deepEqual([e.type, e.email, e.uid, e.provider, e.ip, e.staff], ['signin', 'justin@ec.com', 'u1', 'password', '9.9.9.9', true]);
  const sms = L.authEventEntry('sms_sent', { additionalUserInfo: { phoneNumber: '+15555550100' }, smsType: 'SIGN_IN_OR_SIGN_UP' }, AT);
  assert.equal(sms.phone, '+15555550100');
  assert.equal(sms.smsType, 'SIGN_IN_OR_SIGN_UP');
  assert.equal(sms.staff, false);
});

test('devices are named for people and keyed without the version', () => {
  assert.equal(L.deviceName('Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/130.0 Mobile Safari/537.36'), 'Chrome on Android');
  assert.equal(L.deviceName('Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Version/17.0 Mobile/15E148 Safari/604.1'), 'Safari on iPhone/iPad');
  assert.equal(L.deviceName('Mozilla/5.0 (Windows NT 10.0) Chrome/130.0 Safari/537.36 Edg/130.0'), 'Edge on Windows');
  assert.equal(L.deviceName('curl/8.4.0'), 'Script');
  assert.equal(L.deviceName(''), 'Unknown device');
  assert.equal(L.deviceKey('Mozilla/5.0 (Windows NT 10.0) Chrome/129.0 Safari/537.36'), L.deviceKey('Mozilla/5.0 (Windows NT 10.0) Chrome/130.0 Safari/537.36'));
});

test('database keys and time helpers', () => {
  assert.equal(L.safeKey('a.b@c.com'), 'a,b@c,com');
  assert.equal(L.safeKey('2001:db8::1/64'), '2001:db8::1,64');
  assert.equal(L.safeKey(null), 'none');
  assert.equal(L.dayKey(AT), '2026-10-20');
  assert.equal(L.bucket(15 * 60 * 1000 * 3 + 5, 15 * 60 * 1000), '3');
  assert.equal(L.requestIp({ headers: { 'x-forwarded-for': '7.7.7.7, 10.0.0.1' } }), '7.7.7.7');
  assert.equal(L.requestIp({ headers: {}, ip: '8.8.8.8' }), '8.8.8.8');
});

test('pushIdAt sorts with real push ids', () => {
  // Push ids are 8 time characters then 12 random ones, so every id made at AT sorts between these
  const id = L.pushIdAt(AT);
  assert.equal(id.length, 8);
  assert.ok(L.pushIdAt(AT - 1) < id);
  assert.ok(id < L.pushIdAt(AT + 1));
  assert.ok(id + 'zzzzzzzzzzzz' < L.pushIdAt(AT + 1));
  assert.equal(L.pushIdAt(0), '--------');
});

test('changes list the fields that changed', () => {
  assert.deepEqual(L.diffFields({ a: 1, b: { c: 'x' } }, { a: 1, b: { c: 'y' }, d: true }), [{ f: 'b/c', b: 'x', a: 'y' }, { f: 'd', b: null, a: true }]);
  assert.deepEqual(L.diffFields('old', 'new'), [{ f: '(value)', b: 'old', a: 'new' }]);
  assert.deepEqual(L.diffFields({ a: 'x' }, 'flat'), [{ f: '(value)', b: '(object)', a: 'flat' }]);
  assert.deepEqual(L.diffFields(null, { a: 1 }), [{ f: 'a', b: null, a: 1 }]);
  const many = Object.fromEntries(Array.from({ length: 100 }, (_, i) => ['k' + i, i]));
  assert.equal(L.diffFields(null, many).length, 40);
  assert.equal(L.countLeaves({ a: 1, b: { c: 2, d: [3, 4] } }), 4);
  assert.equal(L.countLeaves(null), 0);
});

test('a change entry records who, what and before/after', () => {
  const watch = L.WATCHES.find((w) => w.name === 'addressLookup');
  const e = L.changeEntry({ watch, path: 'address_lookup/abc', before: { street: '1 Main' }, after: { street: '2 Main' }, authType: 'app_user', authId: 'u1', email: 'bob@ec.com', at: AT });
  assert.equal(e.area, 'Address lookup');
  assert.equal(e.action, 'updated');
  assert.deepEqual(e.by, { type: 'app_user', uid: 'u1', email: 'bob@ec.com' });
  assert.deepEqual(e.fields, [{ f: 'street', b: '1 Main', a: '2 Main' }]);
  assert.equal(e.n, 1);
  assert.deepEqual(e.before, { street: '1 Main' });

  const del = L.changeEntry({ watch, path: 'address_lookup/abc', before: { a: 1, b: 2, c: 3 }, after: null, authType: 'admin', at: AT });
  assert.equal(del.action, 'deleted');
  assert.equal(del.n, 3);
  assert.deepEqual(del.by, { type: 'admin', uid: null });

  const big = L.changeEntry({ watch, path: 'p', before: null, after: { s: 'x'.repeat(5000) }, authType: 'admin', at: AT });
  assert.equal(big.after._cut, true);
  assert.equal(big.after.json.length, 4000);
});

test('alerts for changes', () => {
  const lookup = L.WATCHES.find((w) => w.name === 'addressLookup');
  const staffW = L.WATCHES.find((w) => w.name === 'staff');
  const sessions = L.WATCHES.find((w) => w.name === 'sessions');
  const entry = (over) => Object.assign({ area: 'A', path: 'p', action: 'updated', by: { type: 'app_user', uid: 'u1', email: 'x@gmail.com' }, fields: [{ f: 'a' }], n: 1 }, over);

  assert.deepEqual(L.changeAlerts(entry(), lookup, { staff: true }), []);
  assert.deepEqual(L.changeAlerts(entry(), lookup, { staff: false }).map((a) => [a.level, a.title]), [['high', 'Non-staff account changed staff data']]);
  // Unknown staff status (lookup failed) raises nothing; admins are never flagged
  assert.deepEqual(L.changeAlerts(entry(), lookup, { staff: null }), []);
  assert.deepEqual(L.changeAlerts(entry(), lookup, { staff: false, adminEmail: true }), []);
  assert.equal(L.changeAlerts(entry({ by: { type: 'unauthenticated', uid: null } }), lookup, {})[0].title, 'Change with no sign-in');
  assert.deepEqual(L.changeAlerts(entry(), staffW, { staff: true }).map((a) => a.level), ['high']);
  assert.deepEqual(L.changeAlerts(entry(), sessions, { staff: true }), []);
  assert.deepEqual(L.changeAlerts(entry({ action: 'deleted', n: 25 }), lookup, { staff: true }).map((a) => a.title), ['Large delete']);
  assert.deepEqual(L.changeAlerts(entry({ by: { type: 'admin', uid: null } }), lookup, { staff: null }), []);
  // Locked areas: any write at all is high, whoever made it
  const locked = L.WATCHES.find((w) => w.name === 'userOrders');
  assert.deepEqual(L.changeAlerts(entry({ by: { type: 'admin', uid: null } }), locked, { staff: null }).map((a) => [a.type, a.level]), [['locked_area_write', 'high']]);
  // Route Planner / Route Helper deletes are quiet, but a delete with no sign-in still alerts
  const planner = L.WATCHES.find((w) => w.name === 'routePlanner');
  assert.deepEqual(L.changeAlerts(entry({ action: 'deleted', n: 500 }), planner, { staff: true }), []);
  assert.deepEqual(L.changeAlerts(entry({ action: 'deleted', n: 500, by: { type: 'unauthenticated', uid: null } }), planner, {}).map((a) => a.type), ['no_signin_change']);
  assert.deepEqual(L.changeAlerts(entry({ action: 'deleted', n: 500 }), planner, { staff: false }).map((a) => a.type), ['nonstaff_change']);
  // The morning test write is quiet
  assert.deepEqual(L.changeAlerts(entry({ by: { type: 'admin', uid: null } }), L.WATCHES.find((w) => w.name === 'canaryWatch'), { staff: null }), []);
});

test('every watch has a unique name and a path the trigger accepts', () => {
  const names = new Set();
  for (const w of L.WATCHES) {
    assert.ok(!names.has(w.name), w.name);
    names.add(w.name);
    assert.match(w.path, /^[a-z_]+(\/([a-z_]+|\{[a-zA-Z]+\}))*$/, w.path);
    assert.ok(w.area);
    if (w.skip) assert.ok(w.path.includes('{section}'), w.name);
    assert.ok(!w.path.startsWith('security_log'), 'the log must never watch itself');
  }
});

test('the census spots changes made outside the apps', () => {
  const was = L.censusOf({ uid: 'u', email: 'Bob@ec.com', providerData: [{ providerId: 'password' }], metadata: { creationTime: 'c', lastSignInTime: 'l1' } });
  assert.equal(was.email, 'bob@ec.com');
  assert.equal(was.claims, null);
  const now = L.censusOf({ uid: 'u', email: 'bob@ec.com', disabled: true, customClaims: { admin: true }, providerData: [{ providerId: 'password' }, { providerId: 'google.com' }], metadata: { creationTime: 'c', lastSignInTime: 'l2' } });
  const diff = L.censusDiff(was, now);
  assert.deepEqual(diff.map((d) => d.f), ['disabled', 'providers', 'claims']);
  assert.equal(L.censusAlertLevel(diff, 'bob@ec.com'), 'high');
  // Signing in (lastSignIn) is not a change worth logging
  assert.deepEqual(L.censusDiff(was, Object.assign({}, was, { lastSignIn: 'l3' })), []);
  assert.equal(L.censusAlertLevel([{ f: 'disabled' }], 'bob@ec.com'), 'medium');
  assert.equal(L.censusAlertLevel([{ f: 'disabled' }], 'someone@gmail.com'), null);
  // A census record written before a field existed is not reported as a change
  assert.deepEqual(L.censusDiff({ email: 'a' }, { email: 'a', phone: null, claims: null }), []);
});

test('entries forwarded by another project are checked and labelled here', () => {
  const send = (o) => JSON.stringify(o);
  assert.equal(L.ingestEntry(send({ kind: 'events', entry: { type: 'signin' } }), 'garage', AT), null);
  assert.equal(L.ingestEntry('nope', 'plutoscan', AT), null);
  assert.equal(L.ingestEntry(send({ kind: 'events', entry: { type: '<b>' } }), 'plutoscan', AT), null);
  assert.equal(L.ingestEntry(send({ kind: 'wipe', entry: {} }), 'plutoscan', AT), null);
  assert.equal(L.ingestEntry('x'.repeat(20000), 'plutoscan', AT), null);

  const ev = L.ingestEntry(send({ kind: 'events', entry: { at: 5, type: 'signin', app: 'timeclock', staff: true, email: 'a@b.com', emailType: 'PASSWORD_RESET', 'bad.key': 1 } }), 'plutoscan', AT);
  assert.equal(ev.kind, 'events');
  assert.equal(ev.entry.app, 'plutoscan');
  assert.equal(ev.entry.staff, false);
  assert.equal(ev.entry.at, AT);
  assert.equal(ev.entry.sentAt, 5);
  assert.equal(ev.entry.emailType, 'PASSWORD_RESET');
  assert.equal(ev.entry['bad,key'], 1);

  const al = L.ingestEntry(send({ kind: 'alerts', entry: { level: 'urgent', title: 'New purchase', detail: 'x', src: 'users' } }), 'plutoscan', AT);
  assert.equal(al.entry.level, 'medium');
  assert.equal(al.entry.title, 'PlutoScan: New purchase');
  assert.equal(al.entry.src, 'plutoscan/users');

  const ch = L.ingestEntry(send({ kind: 'changes', entry: { area: 'Accounts', path: 'users/u1', fields: [{ f: 'paid', b: null, a: true }] } }), 'plutoscan', AT);
  assert.equal(ch.entry.area, 'PlutoScan: Accounts');
  assert.deepEqual(ch.entry.fields, [{ f: 'paid', a: true }]);

  const ce = L.ingestEntry(send({ kind: 'census', set: { u1: { email: 'a@b.com', paid: true }, 'bad/uid': { email: 'x' }, u2: null } }), 'plutoscan', AT);
  assert.deepEqual(ce.set, { u1: { email: 'a@b.com', paid: true }, u2: null });
});

test('a signed-in report finds the account\'s own sign-in row nearest the sign-in time', () => {
  assert.equal(L.parseReport(JSON.stringify({ kind: 'signedin', app: 'Dispatch', idToken: 'tok' })).app, 'dispatch');
  const events = {
    a: { type: 'signin', uid: 'u1', at: AT - 60000 },
    b: { type: 'signin', uid: 'u1', at: AT - 5000 },
    c: { type: 'signin', uid: 'u1', at: AT - 1000, app: 'garage' },
    d: { type: 'signin', uid: 'u2', at: AT },
    e: { type: 'signin_failed', uid: 'u1', at: AT },
    f: { type: 'signin', uid: 'u1', at: AT - L.SIGNIN_MATCH - 1 }
  };
  assert.equal(L.signInRowFor(events, 'u1', AT), 'b');
  assert.equal(L.signInRowFor(events, 'u1', AT - L.SIGNIN_MATCH - 60000), 'f');
  assert.equal(L.signInRowFor(events, 'u3', AT), null);
  assert.equal(L.signInRowFor(null, 'u1', AT), null);
});

test('every alert has a kind from alert-types.js, and the settings decide which ones notify', () => {
  const T = require('./alert-types');
  const fs = require('fs');
  // Every type: '...' the server code gives an alert is in the list the settings show
  const used = new Set();
  for (const f of ['index.js', 'lib.js']) {
    for (const m of fs.readFileSync(__dirname + '/' + f, 'utf8').matchAll(/type: '([a-z_]+)', level/g)) used.add(m[1]);
  }
  for (const f of ['index.js', 'lib.js']) {
    for (const m of fs.readFileSync(__dirname + '/../plutoscan-audit/functions/' + f, 'utf8').matchAll(/type: '([a-z_]+)', level/g)) used.add('pluto_' + m[1]);
  }
  used.add('access_change'); used.add('settings_change');
  assert.ok(used.size >= 20);
  for (const t of used) assert.ok(T.TYPES[t], t + ' is missing from alert-types.js');

  const watch = L.WATCHES.find((w) => w.name === 'staff');
  const entry = L.changeEntry({ watch, path: 'staff/u1', before: null, after: true, authType: 'unauthenticated', at: AT });
  assert.deepEqual(L.changeAlerts(entry, watch, { staff: null }).map((a) => a.type), ['no_signin_change', 'access_change']);
  const tc = L.WATCHES.find((w) => w.name === 'tcSettings');
  const e2 = L.changeEntry({ watch: tc, path: 'timeclock/settings', before: { a: 1 }, after: { a: 2 }, authType: 'admin', at: AT });
  assert.deepEqual(L.changeAlerts(e2, tc, { staff: null }).map((a) => a.type), ['settings_change']);

  assert.equal(T.typeOf({ type: 'large_delete' }), 'large_delete');
  assert.equal(T.typeOf({ title: 'old alert' }), 'other');
  assert.equal(T.typeOf({ src: 'plutoscan/users' }), 'pluto_other');
  // Never saved: the defaults (low kinds off)
  assert.equal(T.wantsPush({ type: 'large_delete' }, null), true);
  assert.equal(T.wantsPush({ type: 'new_device' }, null), false);
  // Saved ticks win; the main switch turns everything off
  assert.equal(T.wantsPush({ type: 'new_device' }, { on: true, types: { new_device: true } }), true);
  assert.equal(T.wantsPush({ type: 'large_delete' }, { on: true, types: { large_delete: false } }), false);
  assert.equal(T.wantsPush({ type: 'large_delete' }, { on: false, types: { large_delete: true } }), false);
});

test('PlutoScan alerts get a pluto_ kind', () => {
  const send = (o) => JSON.stringify(o);
  const a = L.ingestEntry(send({ kind: 'alerts', entry: { type: 'purchase', level: 'low', title: 'New purchase', detail: 'x' } }), 'plutoscan', AT);
  assert.equal(a.entry.type, 'pluto_purchase');
  const b = L.ingestEntry(send({ kind: 'alerts', entry: { type: 'large_delete', level: 'high', title: 't' } }), 'plutoscan', AT);
  assert.equal(b.entry.type, 'pluto_other');
  const c = L.ingestEntry(send({ kind: 'alerts', entry: { level: 'high', title: 'from before kinds' } }), 'plutoscan', AT);
  assert.equal(c.entry.type, 'pluto_other');
});

test('the change log keeps everyday areas 14 days, the time clock and Request Pickup forever, the rest 90 days', () => {
  const now = Date.UTC(2026, 10, 4, 12);
  const d = 24 * 60 * 60 * 1000;
  const entries = {
    a: { watch: 'routePlanner', at: now - 15 * d },   // past 14 days: dropped
    b: { watch: 'routePlanner', at: now - 13 * d },   // still kept
    c: { watch: 'sessions', at: now - 20 * d },       // dropped
    d: { watch: 'staff', at: now - 60 * d },          // normal area, under 90 days: kept
    e: { watch: 'staff', at: now - 91 * d },          // normal area, over 90 days: dropped
    f: { watch: 'pushTokens', at: now - 14 * d - 1 }, // dropped
    g: { watch: 'tcShifts', at: now - 400 * d },      // time clock: never dropped
    h: { watch: 'tcEmployees', at: now - 400 * d },
    i: { watch: 'rules', at: now - 91 * d },          // entries from other watches follow the 90 days
    k: { watch: 'requests', at: now - 400 * d },      // Request Pickup: never dropped
    l: { watch: 'users', at: now - 400 * d },
    j: null
  };
  assert.deepEqual(L.changeDrops(entries, now, 90).sort(), ['a', 'c', 'e', 'f', 'i']);
  assert.deepEqual(L.WATCHES.filter((w) => w.keepDays).map((w) => w.name).sort(), ['canaryWatch', 'loginRefusals', 'nicknames', 'pushTokens', 'routePlanner', 'sessions']);
  const pickup = ['requests', 'companies', 'joinCodes', 'users'];
  for (const w of L.WATCHES) assert.equal(!!w.keepForever, w.name.startsWith('tc') || pickup.includes(w.name), w.name);
});

test('hiding a kind of alert: left out of the list and notifications, saved under types, can be shown again', () => {
  const T = require('./alert-types');
  const notify = { on: true, types: { large_delete: true, hide_large_delete: true, hide_alerts_muted: true, hide_new_device: false } };
  assert.equal(T.isHidden({ type: 'large_delete' }, notify), true);
  assert.equal(T.isHidden('large_delete', notify), true);
  assert.equal(T.wantsPush({ type: 'large_delete' }, notify), false);
  assert.equal(T.notifyTick('large_delete', notify), true);            // the phone tick is kept for when it's shown again
  assert.equal(T.isHidden({ type: 'alerts_muted' }, notify), false);   // the settings alarm can never be hidden
  assert.equal(T.canHide('alerts_muted'), false);
  assert.equal(T.canHide({ type: 'injection' }), true);
  assert.equal(T.isHidden('new_device', notify), false);
  assert.equal(T.isHidden({ type: 'nope' }, notify), false);           // unknown kinds count as "other"
  assert.equal(T.isHidden({ type: 'nope' }, { types: { hide_other: true } }), true);
  assert.equal(T.isHidden('large_delete', null), false);
  assert.deepEqual(T.hiddenTypes(notify), ['large_delete']);
  // Every hide key fits the rule for types: [a-z_]{1,40}
  for (const t of Object.keys(T.TYPES)) assert.match(T.HIDE + t, /^[a-z_]{1,40}$/);

  // The "Security alerts turned off" alarm names hidden kinds, once, and not when shown again
  assert.deepEqual(T.turnedOff({ on: true, types: {} }, { on: true, types: { hide_injection: true } }), ['Code hidden in saved data (hidden from the alert list)']);
  assert.deepEqual(T.turnedOff({ on: true, types: { hide_injection: true } }, { on: true, types: { hide_injection: true } }), []);
  assert.deepEqual(T.turnedOff({ on: true, types: { hide_injection: true } }, { on: true, types: {} }), []);
  assert.deepEqual(T.turnedOff({ on: true }, { on: false, types: { large_delete: false } }), ['all phone notifications', 'Large delete']);
});
