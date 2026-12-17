/* E&C database cleanup – FIND ONLY. Lists data in the Realtime Database that looks left over or
   unused, so Justin can look at it and delete it himself in the Firebase console. Nothing here
   (or in auditCleanupScan in index.js) ever writes to or deletes from the database.

   Shared by the server (index.js) and the page (index.html loads this file as a plain script, for
   the tree picture and the links), like alert-types.js.

   How it decides what is "unused" (it can't know for sure: Firebase doesn't record which data
   gets read). It follows rules written from reading the code of the 11 E&C apps:
   1. KNOWN lists every area the apps read or write, at the levels the scan looks at (the top of
      the database, developer/, developer/route_planner/ and dispatch_settings/). Anything else
      there is flagged "no app uses this". When an app starts using a new area, add it here.
   2. Areas saved under a driver's sign-in name (Route Planner's contact_lists/<name> and so on)
      are compared with the sign-in accounts and the time clock employees. A name that matches
      nobody is flagged (e.g. contact_lists/shel when the account is sheldon@ec.com).
   3. Areas saved under an account's id (uid) are compared with the sign-in accounts. A uid with
      no account (the account was deleted) is flagged.
   4. Old areas from retired apps should be empty. Data in them is flagged, and so is a rule for
      them that is still in the database rules.

   NEVER LISTED (Justin's standing rule): anything to do with employee time clock data, Request
   Pickup data, Route Planner's route history and the security log, which holds their change
   history. PROTECTED below is checked on every finding, whatever the other rules say. */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.EC_CLEANUP = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const PROJECT = 'eandccourier-36fcc';
  const DB_NAME = PROJECT + '-default-rtdb';

  // Never listed, never looked inside. A path is protected if it is one of these or inside one.
  const PROTECTED = [
    'timeclock',                                  // all employee time clock data
    'requests', 'companies', 'join_codes', 'users', 'messages', 'ref_index', 'counters',
    'customer_push', 'customer_read', 'deletion_requests', 'shop_calendar', 'config',
    'user_orders',                                // Request Pickup (customers, orders, numbers, hours)
    'developer/route_planner/route_history',      // every saved route, kept on purpose
    'security_log'                                // the security log and its change history
  ];

  // What each known area is for, at the levels the scan looks at.
  const KNOWN = {
    '': {
      staff: 'Staff list (every app)', roles: 'Roles (Calculator, Route Planner)', address_lookup: 'Saved addresses (Dispatch, Route Planner, Route Helper)',
      developer: 'Route apps and Usage', push_tokens: 'Dispatch phones', push_tests: 'Dispatch test notifications',
      garage: 'Garage', garage_personal: 'Garage (personal vehicles)', dispatch_contacts: 'Dispatch contacts',
      dispatch_settings: 'Dispatch settings', developer_notes: 'Developer notes app', audit_canary: 'Usage morning test',
      timeclock: 'Time Clock', requests: 'Request Pickup', companies: 'Request Pickup', join_codes: 'Request Pickup',
      users: 'Request Pickup', messages: 'Request Pickup', ref_index: 'Request Pickup', counters: 'Request Pickup',
      customer_push: 'Request Pickup', customer_read: 'Request Pickup', deletion_requests: 'Request Pickup',
      shop_calendar: 'Request Pickup and Dispatch', config: 'Request Pickup and sign-up', user_orders: 'Request Pickup (old)',
      security_log: 'Usage security log'
    },
    developer: {
      dispatch_dashboard: 'Route Watcher', api_usage: 'Usage (API counts)', api_usage_names: 'Usage (API names)',
      api_calls: 'Route Watcher and Route Helper (API calls)', route_planner: 'Route Planner and Route Helper', login_refusals: 'Route Watcher'
    },
    'developer/route_planner': {
      checked_stops: 'Route Helper', contact_lists: 'Route Planner', customer_changes: 'Route Planner', dev_notes: 'Route Helper',
      dev_notes_authors: 'Route Helper', draft_routes: 'Route Planner', jobs: 'Route Planner', notification_reads: 'Route Helper',
      pending_address: 'Route Planner', return_points: 'Route Helper', route_history: 'Route Planner and Route Watcher',
      saved_routes: 'Route Planner, Route Helper and Route Watcher', settings: 'Route Planner and Route Watcher',
      ui_prefs: 'Route Helper', voice_aliases: 'Route Planner and Route Helper', voice_log: 'Route Helper'
    },
    dispatch_settings: {
      addr_prefs: 'Dispatch', devices: 'Dispatch', main_phone: 'Dispatch', msg_inbox: 'Dispatch', msg_read: 'Dispatch',
      piece_types: 'Dispatch and Request Pickup', piece_voice: 'Dispatch', quick_replies: 'Dispatch', reminders: 'Dispatch',
      sms_out: 'Dispatch', text_edits: 'Dispatch', voice_aliases: 'Dispatch'
    }
  };

  // Old areas from retired apps (command center, driver app). They should be empty.
  const LEGACY = ['command_secrets', 'driver_secrets', 'driver_geofences', 'driver_zones', 'drivers', 'jobs',
    'recurring_schedules', 'driver_locations', 'command_tokens'];
  // In the rules, but no app in the 11 repos uses them (another app might).
  const OUTSIDE = ['cookbook', 'clearance', 'address_lookup_delivery', 'delivery_lookup'];

  // Saved under a driver's sign-in name (the part of the email before @, with . as ,).
  const BY_NAME = [
    'developer/route_planner/contact_lists', 'developer/route_planner/saved_routes', 'developer/route_planner/draft_routes',
    'developer/route_planner/checked_stops', 'developer/route_planner/return_points', 'developer/route_planner/ui_prefs',
    'developer/route_planner/voice_log', 'developer/route_planner/settings/drivers', 'roles'
  ];
  // Saved under an account id.
  const BY_UID = [
    'staff', 'push_tokens', 'push_tests', 'garage_personal', 'developer/api_usage_names',
    'developer/dispatch_dashboard/active_sessions', 'developer/dispatch_dashboard/user_prefs', 'dispatch_settings/msg_read'
  ];

  function isProtected(path) {
    const p = String(path || '').replace(/^\/+|\/+$/g, '');
    return PROTECTED.some((x) => p === x || p.startsWith(x + '/'));
  }

  /** Every path whose child names (a "shallow" read) the scan needs. */
  function shallowPaths() {
    return [...new Set(['', ...Object.keys(KNOWN), ...BY_NAME, ...BY_UID])];
  }

  /** Sign-in name for an email: the part before @, lower case, with characters Firebase keys can't hold as ','. */
  function nameOf(email) {
    return String(email || '').split('@')[0].toLowerCase().replace(/[.#$[\]/]/g, ',');
  }

  /** Sign-in names known to the business: from the sign-in accounts' emails and the time clock
   * employee keys (email with . as ,). */
  function knownNames(emails, employeeKeys) {
    const out = new Set();
    for (const e of emails || []) if (e) out.add(nameOf(e));
    for (const k of employeeKeys || []) if (k) out.add(nameOf(String(k).replace(/,/g, '.')));
    out.delete('');
    return out;
  }

  function join(parent, key) { return parent ? parent + '/' + key : key; }

  /**
   * Works out the findings. Reads nothing itself.
   * input: {
   *   shallow: { '<path>': ['child', ...] | null },   // child names of each path in shallowPaths()
   *   uids: [ ... ], emails: [ ... ],                   // every sign-in account
   *   employeeKeys: [ ... ],                            // timeclock/employees child names
   *   ruleKeys: [ ... ]                                 // top-level names in the database rules
   * }
   * Returns [{ group, path, reason, siblings }] where siblings is the parent's child names.
   */
  function findings(input) {
    const sh = input.shallow || {};
    const kids = (p) => (Array.isArray(sh[p]) ? sh[p] : []);
    const uids = new Set(input.uids || []);
    const names = knownNames(input.emails, input.employeeKeys);
    const out = [];
    const seen = new Set();
    const add = (group, path, reason) => {
      if (isProtected(path) || seen.has(path)) return;
      seen.add(path);
      const parent = path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '';
      out.push({ group, path, reason, siblings: kids(parent) });
    };

    // 1 and 4: areas no app uses, old areas with data, areas used by no app here
    for (const [parent, known] of Object.entries(KNOWN)) {
      for (const k of kids(parent)) {
        const path = join(parent, k);
        if (known[k]) continue;
        if (parent === '' && LEGACY.includes(k)) add('legacy', path, 'Old area from a retired app (command center or driver app). It should be empty, but it has data. No app uses it now.');
        else if (parent === '' && OUTSIDE.includes(k)) add('outside', path, 'None of your 11 apps uses this. It may belong to another app of yours; check before deleting.');
        else add('unknown', path, 'None of your apps uses "' + k + '" here. It may have been made by hand, by an old version of an app, or by someone else.');
      }
    }

    // 2: saved under a sign-in name nobody has
    for (const parent of BY_NAME) {
      for (const k of kids(parent)) {
        if (names.has(String(k).toLowerCase())) continue;
        const where = parent.split('/').pop();
        add('person', join(parent, k), '"' + k + '" in ' + where + ' matches no sign-in account and no time clock employee' +
          closeTo(k, names) + '. The app keeps it because it never deletes old names.');
      }
    }

    // 3: saved under an account that no longer exists
    for (const parent of BY_UID) {
      for (const k of kids(parent)) {
        if (uids.has(k)) continue;
        add('account', join(parent, k), 'Saved for account id ' + k + ', but there is no sign-in account with that id now (it was probably deleted).' +
          (parent === 'staff' ? ' A staff entry for a deleted account gives nobody access, but it is clutter.' : '') +
          (parent === 'push_tokens' ? ' This is a phone address for notifications; an old phone could still get them.' : ''));
      }
    }

    // 4: rules still in place for old areas that hold nothing
    const top = new Set(kids(''));
    for (const k of input.ruleKeys || []) {
      if (!LEGACY.includes(k) || top.has(k)) continue;
      add('rule', k, 'Empty, but the database rules still have a section for "' + k + '". Deleting that section from the rules closes it for good. (Nothing to delete in Data.)');
    }

    const order = ['person', 'account', 'unknown', 'legacy', 'outside', 'rule'];
    out.sort((a, b) => order.indexOf(a.group) - order.indexOf(b.group) || a.path.localeCompare(b.path));
    return out;
  }

  /** ", close to sheldon" when another known name starts with this one (or the other way round). */
  function closeTo(name, names) {
    const n = String(name).toLowerCase();
    if (n.length < 3) return '';
    const hit = [...names].find((x) => x !== n && (x.startsWith(n) || n.startsWith(x)));
    return hit ? ' (closest name: ' + hit + ')' : '';
  }

  const GROUPS = {
    person: 'Leftovers for a name nobody has',
    account: 'Left from a deleted account',
    unknown: 'No app uses this',
    legacy: 'Old area that should be empty',
    outside: 'Not used by your 11 apps',
    rule: 'Old rule still in the rules'
  };

  /** Link that opens this spot in the Firebase console (Realtime Database > Data). */
  function consoleUrl(path) {
    const segs = String(path).split('/').filter(Boolean).map(encodeURIComponent);
    return 'https://console.firebase.google.com/project/' + PROJECT + '/database/' + DB_NAME + '/data' +
      (segs.length ? '/~2F' + segs.join('~2F') : '');
  }

  /** The database address of this spot. Opened in a browser where you're signed in to Firebase,
   * it goes to the same spot in the console. */
  function dbUrl(path) {
    const segs = String(path).split('/').filter(Boolean).map(encodeURIComponent);
    return 'https://' + DB_NAME + '.firebaseio.com/' + segs.join('/');
  }

  /**
   * A text picture of where the item sits, like a folder tree. The last level shows its
   * neighbours (up to `maxSiblings`), so it is easy to spot in the console.
   */
  function tree(path, siblings, maxSiblings) {
    const segs = String(path).split('/').filter(Boolean);
    const max = maxSiblings || 8;
    const lines = ['(database root)'];
    segs.forEach((s, i) => {
      const pad = '   '.repeat(i);
      if (i < segs.length - 1) { lines.push(pad + '└─ ' + s); return; }
      const others = (siblings || []).filter((x) => x !== s).sort();
      const shown = others.slice(0, max);
      const all = [...shown, s].sort();
      all.forEach((x, j) => {
        const last = j === all.length - 1 && others.length <= max;
        lines.push(pad + (last ? '└─ ' : '├─ ') + x + (x === s ? '   ◀ this one' : ''));
      });
      if (others.length > max) lines.push(pad + '└─ … and ' + (others.length - max) + ' more');
    });
    return lines.join('\n');
  }

  return { PROJECT, DB_NAME, PROTECTED, KNOWN, LEGACY, OUTSIDE, BY_NAME, BY_UID, GROUPS,
    isProtected, shallowPaths, nameOf, knownNames, findings, consoleUrl, dbUrl, tree };
});
