/* E&C security log – the kinds of alert, and which ones send a phone notification.

   Shared by the server code (functions/index.js, through lib.js) and the page (index.html loads
   this file as a plain script), so the Alerts settings list and the notification check always
   agree. Every alert written to security_log/alerts carries one of these keys as `type`.

   Notification settings live in security_log/notify: { on: bool, types: { <type>: bool } }.
   A type with no setting yet uses its `on` default below (high and medium kinds on, low off).

   Hidden kinds (added 2026-11-29): the switch inside an alert in the Security tab can hide that
   whole kind of alert. It is saved in the same place as types.hide_<type>: true, so no rule change
   is needed (the rules already allow any [a-z_] key with a true/false value under types). A hidden
   kind is left out of the alert list and the unseen count and sends no phone notification, but the
   watchers still run and every alert is still written to security_log/alerts, so showing the kind
   again brings back its past 30 days too. NEVER_HIDE kinds can't be hidden. */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.EC_ALERT_TYPES = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // group: where the settings list shows it. level: what it usually is (some vary per alert).
  const TYPES = {
    // ----- E&C apps
    failed_signins:   { group: 'ec', level: 'medium', on: true,  label: 'Repeated failed sign-ins', help: '5 or more for one email, or from one IP, in 15 minutes.' },
    refused:          { group: 'ec', level: 'medium', on: true,  label: 'Account turned away by an app', help: 'A signed-in account that an app refused.' },
    new_staff:        { group: 'ec', level: 'medium', on: true,  label: 'New @ec.com account' },
    account_deleted:  { group: 'ec', level: 'high',   on: true,  label: 'Account deleted' },
    account_changed:  { group: 'ec', level: 'high',   on: true,  label: 'Account changed outside the apps', help: 'Email, custom claims, disabled, sign-in methods, password reset.' },
    new_device:       { group: 'ec', level: 'low',    on: false, label: 'Staff account on a new device' },
    access_change:    { group: 'ec', level: 'high',   on: true,  label: 'Staff list, roles or employees changed', help: 'Staff list, roles, RouteWatcher allowed users, time clock employees.' },
    settings_change:  { group: 'ec', level: 'medium', on: true,  label: 'App settings changed', help: 'RouteWatcher, time clock or Dispatch settings.' },
    no_signin_change: { group: 'ec', level: 'high',   on: true,  label: 'Database change with nobody signed in' },
    nonstaff_change:  { group: 'ec', level: 'high',   on: true,  label: 'Non-staff account changed staff data' },
    large_delete:     { group: 'ec', level: 'high',   on: true,  label: 'Large delete', help: 'One delete that removes 20 or more values.' },
    many_deletes:     { group: 'ec', level: 'high',   on: true,  label: 'Many deletes in a few minutes', help: '10 deletes by one account within 5 minutes.' },
    report_flood:     { group: 'ec', level: 'medium', on: true,  label: 'Too many reports from one place', help: 'One IP sending more than 60 sign-in reports in 10 minutes.' },
    backup_failed:    { group: 'ec', level: 'high',   on: true,  label: 'Daily database backup failed', help: 'The nightly copy of the database could not be saved.' },
    injection:        { group: 'ec', level: 'high',   on: true,  label: 'Code hidden in saved data', help: 'Text saved in the database that looks like an attempt to run code in the apps (script tags, onerror=, javascript: links).' },
    rules_changed:    { group: 'ec', level: 'high',   on: true,  label: 'Database rules changed', help: 'Checked every 10 minutes. High if a rule was opened up.' },
    reset_blocked:    { group: 'ec', level: 'high',   on: true,  label: 'Password reset email to @ec.com blocked', help: 'Someone asked Firebase to email a password reset or sign-in link to a staff address. ec.com belongs to someone else, so these are never sent.' },
    signin_guessing:  { group: 'ec', level: 'high',   on: true,  label: 'Password guessing seen by Firebase', help: 'Failed password sign-ins in Firebase\u2019s own log (including ones that skip the apps): 5 for one email or 10 from one IP in 15 minutes.' },
    locked_area_write:{ group: 'ec', level: 'high',   on: true,  label: 'Write to a locked area', help: 'A change in a part of the database the rules lock (old or unused areas).' },
    alerts_muted:     { group: 'ec', level: 'high',   on: true,  label: 'Alert settings changed', help: 'Phone notifications turned off, a kind of alert unticked, or a kind hidden from the alert list. Always sent and always shown, whatever the settings say.' },
    backup_vault_failed: { group: 'ec', level: 'high', on: true, label: 'Off-site backup copy failed', help: 'The nightly backup was saved, but its copy in the separate backup project was not.' },
    new_account:      { group: 'ec', level: 'medium', on: true,  label: 'New non-staff account', help: 'Any new account that is not @ec.com.' },
    night_signin:     { group: 'ec', level: 'medium', on: true,  label: 'Staff sign-in at night', help: 'Between midnight and 5 AM Brandon time.' },
    new_network:      { group: 'ec', level: 'low',    on: false, label: 'Staff sign-in from a new network', help: 'An internet provider or area the account has not used before. Phones change networks often, so this is off by default.' },
    tc_punch_changed: { group: 'ec', level: 'high',   on: true,  label: 'Punch time changed by a non-admin' },
    tc_shift_deleted: { group: 'ec', level: 'medium', on: true,  label: 'Time clock shift deleted' },
    download_spike:   { group: 'ec', level: 'medium', on: true,  label: 'Unusual database download', help: 'An hour with 3\u00d7 the usual download (at least 15 MB, about a whole copy of the database), or 100 MB in an hour.' },
    cloud_access:     { group: 'ec', level: 'high',   on: true,  label: 'Google Cloud access changed', help: 'Permissions, service account keys, API keys, buckets, rules.' },
    cloud_functions:  { group: 'ec', level: 'medium', on: true,  label: 'Cloud Functions changed', help: 'Functions deployed, changed or deleted (your own deploys show up too).' },
    budget:           { group: 'ec', level: 'medium', on: true,  label: 'Spending budget passed a step' },
    github_access:    { group: 'ec', level: 'high',   on: true,  label: 'GitHub access changed', help: 'Collaborators, deploy keys, repo made public or deleted, force pushes, branch rules.' },
    github_push:      { group: 'ec', level: 'low',    on: false, label: 'Push to a main branch' },
    github_site:      { group: 'ec', level: 'medium', on: true,  label: 'Website build failed' },
    watch_stopped:    { group: 'ec', level: 'high',   on: true,  label: 'A watcher stopped running', help: 'Checked every morning.' },
    heartbeat:        { group: 'ec', level: 'low',    on: true,  label: 'Daily "all OK" notification', help: 'A notification every morning at 8 when every watcher ran. If it stops coming, something is wrong.' },
    ingest_key:       { group: 'ec', level: 'high',   on: true,  label: 'Wrong key sent to the PlutoScan link', help: 'Someone guessing the key PlutoScan uses to send its log here.' },
    other:            { group: 'ec', level: 'medium', on: true,  label: 'Any other alert' },
    // ----- PlutoScan (sent by plutoscan-audit through auditIngest; the type gets a pluto_ prefix there)
    pluto_failed_signins:  { group: 'pluto', level: 'medium', on: true,  label: 'Repeated failed sign-ins' },
    pluto_course_denied:   { group: 'pluto', level: 'medium', on: true,  label: 'Repeated attempts to open the course', help: 'One IP turned away from the course 10 times in 15 minutes.' },
    pluto_purchase:        { group: 'pluto', level: 'low',    on: false, label: 'New purchase' },
    pluto_paid_removed:    { group: 'pluto', level: 'medium', on: true,  label: 'Paid access removed' },
    pluto_tampering:       { group: 'pluto', level: 'high',   on: true,  label: 'Account data tampered with', help: "Paid flag set by a user, someone else's account changed, a change with nobody signed in, unexpected data." },
    pluto_account_deleted: { group: 'pluto', level: 'high',   on: true,  label: 'Account or its data deleted' },
    pluto_account_changed: { group: 'pluto', level: 'medium', on: true,  label: 'Account changed outside the site' },
    pluto_report_flood:    { group: 'pluto', level: 'medium', on: true,  label: 'Too many reports from one place' },
    pluto_refund:          { group: 'pluto', level: 'medium', on: true,  label: 'Stripe refund' },
    pluto_chargeback:      { group: 'pluto', level: 'high',   on: true,  label: 'Stripe chargeback or fraud warning' },
    pluto_stripe_forged:   { group: 'pluto', level: 'high',   on: true,  label: 'Fake Stripe messages', help: 'Requests to the Stripe watcher without a valid Stripe signature.' },
    // PlutoScan payment setup (added 2026-11-14)
    pluto_checkout_broken: { group: 'pluto', level: 'high',   on: true,  label: 'Checkout broken (price missing or archived)', help: 'The hourly Stripe check found the price checkout sells missing, archived or not set.' },
    pluto_payments_blocked: { group: 'pluto', level: 'high', on: true,  label: 'Stripe can\'t take payments', help: 'Hourly: card payments or payouts turned off, information Stripe needs (overdue = high), or the stripeWebhook endpoint missing or off.' },
    pluto_stripe_key:      { group: 'pluto', level: 'high',   on: true,  label: 'Stripe key or account used by checkout changed', help: 'A different Stripe account, key kind or key version, a new price ID, or the hourly check could not run.' },
    pluto_stripe_webhooks: { group: 'pluto', level: 'high',   on: true,  label: 'Stripe webhook endpoint added, changed or removed', help: 'Found by the hourly check, so up to an hour late.' },
    pluto_stripe_bank:     { group: 'pluto', level: 'high',   on: true,  label: 'Stripe payout bank account changed' },
    pluto_stripe_account:  { group: 'pluto', level: 'medium', on: true,  label: 'Stripe account settings changed' },
    pluto_stripe_catalog:  { group: 'pluto', level: 'medium', on: true,  label: 'Stripe product or price changed', help: 'Made, changed, archived (high) or deleted (high).' },
    pluto_stripe_payout:   { group: 'pluto', level: 'medium', on: true,  label: 'Stripe payout failed or canceled' },
    pluto_secret_changed:  { group: 'pluto', level: 'high',   on: true,  label: 'Secret changed in Google Cloud', help: 'A new version of STRIPE_SECRET_KEY or STRIPE_WEBHOOK_SECRET (high), or any other PlutoScan secret (medium).' },
    pluto_payment_deploy:  { group: 'pluto', level: 'medium', on: true,  label: 'Payment functions deployed or deleted', help: 'createCheckoutSession, stripeWebhook or getModuleContent.' },
    pluto_cloud_change:    { group: 'pluto', level: 'high',   on: true,  label: 'Google Cloud access or log feed changed (PlutoScan)' },
    pluto_other:           { group: 'pluto', level: 'medium', on: true,  label: 'Any other PlutoScan alert' }
  };
  const GROUPS = { ec: 'E&C apps', pluto: 'PlutoScan' };
  const HIDE = 'hide_';
  // The alarm that says alert settings were changed: hiding it would let someone in the admin
  // account hide the alerts quietly, so it always shows.
  const NEVER_HIDE = { alerts_muted: true };

  /** The type key of an alert; old alerts and unknown kinds count as "other". */
  function typeOf(alert) {
    const t = alert && alert.type;
    if (TYPES[t]) return t;
    return /^plutoscan/.test(String((alert && alert.src) || '')) ? 'pluto_other' : 'other';
  }

  /** Whether this kind of alert can be hidden (takes a type key or an alert). */
  function canHide(alertOrType) {
    const t = typeof alertOrType === 'string' ? (TYPES[alertOrType] ? alertOrType : 'other') : typeOf(alertOrType);
    return !NEVER_HIDE[t];
  }

  /** Whether an alert (or a type key) is hidden under the saved settings. */
  function isHidden(alertOrType, notify) {
    const t = typeof alertOrType === 'string' ? (TYPES[alertOrType] ? alertOrType : 'other') : typeOf(alertOrType);
    const types = notify && notify.types;
    return !NEVER_HIDE[t] && !!types && types[HIDE + t] === true;
  }

  /** Kinds that ask "are you sure?" before hiding: every high kind, and anything about payments. */
  function askBeforeHiding(type) {
    const t = TYPES[type] ? type : 'other';
    return TYPES[t].level === 'high' || /^pluto_(stripe|payment|checkout|secret|refund|chargeback)/.test(t);
  }

  /** The kinds that are hidden now, in list order. */
  function hiddenTypes(notify) {
    return Object.keys(TYPES).filter((t) => isHidden(t, notify));
  }

  /** The phone notification tick for a kind, leaving the main switch and hiding aside. */
  function notifyTick(type, notify) {
    const t = TYPES[type] ? type : 'other';
    const set = notify && notify.types && notify.types[t];
    return typeof set === 'boolean' ? set : TYPES[t].on;
  }

  /** Whether an alert should send a phone notification under the saved settings (null = never saved). */
  function wantsPush(alert, notify) {
    const n = notify || {};
    if (n.on === false) return false;
    if (isHidden(alert, n)) return false;
    return notifyTick(typeOf(alert), n);
  }

  /** What a change to the settings turned off, as labels for the "Security alerts turned off" alarm. */
  function turnedOff(before, after) {
    const b = before || {}, a = after || {};
    const off = [];
    if (b.on !== false && a.on === false) off.push('all phone notifications');
    for (const [t, v] of Object.entries(a.types || {})) {
      if (t.startsWith(HIDE)) {
        // A kind hidden from the alert list (the switch inside an alert)
        const k = t.slice(HIDE.length);
        if (v === true && !(b.types && b.types[t] === true)) off.push((TYPES[k] ? TYPES[k].label : k) + ' (hidden from the alert list)');
        continue;
      }
      const was = b.types && typeof b.types[t] === 'boolean' ? b.types[t] : (TYPES[t] ? TYPES[t].on : true);
      if (was && v === false) off.push(TYPES[t] ? TYPES[t].label : t);
    }
    return off;
  }

  return { TYPES, GROUPS, HIDE, NEVER_HIDE, typeOf, canHide, askBeforeHiding, isHidden, hiddenTypes, notifyTick, wantsPush, turnedOff };
});
