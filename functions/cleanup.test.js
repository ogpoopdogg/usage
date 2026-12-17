'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const CL = require('./cleanup');

const base = () => ({
  shallow: {
    '': ['staff', 'developer', 'timeclock', 'requests', 'drivers', 'mystery', 'cookbook', 'security_log'],
    developer: ['route_planner', 'api_usage', 'old_stuff'],
    'developer/route_planner': ['contact_lists', 'route_history', 'saved_routes', 'weird'],
    'developer/route_planner/contact_lists': ['sheldon', 'shel', 'kayla'],
    'developer/route_planner/saved_routes': ['sheldon'],
    'developer/route_planner/settings/drivers': ['sheldon', 'jack'],
    staff: ['uidA', 'uidGone'],
    push_tokens: ['uidGone2'],
    dispatch_settings: null
  },
  uids: ['uidA', 'uidB'],
  emails: ['sheldon@ec.com', 'kayla@ec.com'],
  employeeKeys: ['jack@ec,com'],
  ruleKeys: ['staff', 'drivers', 'driver_secrets', 'timeclock']
});

const paths = (f) => f.map((x) => x.path);

test('flags a Route Planner name nobody has, and says what it is close to', () => {
  const f = CL.findings(base());
  const shel = f.find((x) => x.path === 'developer/route_planner/contact_lists/shel');
  assert.equal(shel.group, 'person');
  assert.match(shel.reason, /closest name: sheldon/);
  assert.deepEqual(shel.siblings.sort(), ['kayla', 'shel', 'sheldon']);
  assert.ok(!paths(f).includes('developer/route_planner/contact_lists/sheldon'));
  assert.ok(!paths(f).includes('developer/route_planner/settings/drivers/jack'), 'time clock employees count as known names');
});

test('flags data for deleted accounts, unknown areas, old areas and old rules', () => {
  const f = CL.findings(base());
  const by = Object.fromEntries(f.map((x) => [x.path, x.group]));
  assert.equal(by['staff/uidGone'], 'account');
  assert.equal(by['push_tokens/uidGone2'], 'account');
  assert.equal(by.mystery, 'unknown');
  assert.equal(by['developer/old_stuff'], 'unknown');
  assert.equal(by['developer/route_planner/weird'], 'unknown');
  assert.equal(by.drivers, 'legacy');
  assert.equal(by.cookbook, 'outside');
  assert.equal(by.driver_secrets, 'rule');
  assert.equal(by['staff/uidA'], undefined);
  assert.equal(by.staff, undefined);
});

test('never lists time clock, Request Pickup, route history or the security log', () => {
  const b = base();
  // Even if a protected area were set up to look like a leftover, it must not be listed
  b.shallow[''].push('user_orders', 'customer_push', 'config');
  const f = CL.findings(b);
  for (const p of paths(f)) assert.equal(CL.isProtected(p), false, p);
  for (const p of ['timeclock', 'timeclock/shifts/x', 'requests/abc', 'companies/c1', 'join_codes/X', 'users/u',
    'messages/m', 'ref_index/5', 'counters/request_no', 'customer_push/u', 'customer_read/u', 'deletion_requests/u',
    'shop_calendar/2026-12-17', 'config', 'user_orders/u', 'developer/route_planner/route_history',
    'developer/route_planner/route_history/shel', 'security_log', 'security_log/changes/x']) {
    assert.ok(CL.isProtected(p), p);
  }
  assert.equal(CL.isProtected('developer/route_planner/contact_lists/shel'), false);
  assert.equal(CL.isProtected('timeclockx'), false);
});

test('a protected name under a scanned spot is never listed, even when unknown there', () => {
  const b = base();
  b.shallow['developer/route_planner'].push('route_history');
  b.shallow['developer/route_planner/contact_lists'] = null;
  const f = CL.findings(b);
  assert.ok(!paths(f).some((p) => p.includes('route_history')));
});

test('tree, console link and database address', () => {
  const t = CL.tree('developer/route_planner/contact_lists/shel', ['kayla', 'shel', 'sheldon']);
  assert.equal(t, [
    '(database root)',
    '└─ developer',
    '   └─ route_planner',
    '      └─ contact_lists',
    '         ├─ kayla',
    '         ├─ shel   ◀ this one',
    '         └─ sheldon'
  ].join('\n'));
  assert.match(CL.tree('a/x', ['a1', 'a2', 'a3', 'x'], 2), /… and 1 more/);
  assert.equal(CL.consoleUrl('developer/route_planner/contact_lists/shel'),
    'https://console.firebase.google.com/project/eandccourier-36fcc/database/eandccourier-36fcc-default-rtdb/data/~2Fdeveloper~2Froute_planner~2Fcontact_lists~2Fshel');
  assert.equal(CL.dbUrl('staff/abc'), 'https://eandccourier-36fcc-default-rtdb.firebaseio.com/staff/abc');
});

test('every database area the apps name in their code is known (keeps the scanner honest)', () => {
  // The page's own scripts and the server use these; the other apps live in other repos, so their
  // areas are listed by hand in cleanup.js. This at least checks this repo.
  const src = ['index.html', 'security.js'].map((f) => fs.readFileSync(path.join(__dirname, '..', f), 'utf8')).join('\n') +
    fs.readFileSync(path.join(__dirname, 'index.js'), 'utf8');
  const used = new Set((src.match(/ref\(['`]([a-z_]+)[/'`]/g) || []).map((m) => m.replace(/^ref\(['`]/, '').replace(/[/'`]$/, '')));
  for (const k of used) assert.ok(CL.KNOWN[''][k], 'top-level area "' + k + '" is used by this repo but missing from KNOWN');
});
