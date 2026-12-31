# E&C Usage and Security

Admin page for E&C Courier, open only to justin@ec.com. It is laid out for a phone first (nothing scrolls sideways) and also comes as an Android app that sends security alerts as phone notifications (see [Android app](#android-app)). It has two tabs:

- **API usage**: the Google Maps requests each person triggered in Route Planner and Route Watcher (from `developer/api_usage`).
- **Security**: sign-ins, failed and refused sign-ins, accounts, every change to the watched parts of the database, and alerts. It reads `security_log`, which the server code in `functions/` writes.

Open the Security tab directly with `#security` at the end of the address.

PlutoScan (its own Firebase project, `plutoscan`) has its own audit functions in `plutoscan-audit/`. They send what they log to `auditIngest` here, so PlutoScan entries show in the same lists with app `plutoscan`. See `plutoscan-audit/README.md`.

## What the Security tab shows

| Part | What's in it | Where it comes from |
| --- | --- | --- |
| Alerts | Things worth a look, with a button to mark each as seen. The **Alerts** button at the top picks which kinds send a phone notification | All the functions below |
| Sign-in activity | Every sign-in (with IP address, browser, sign-in method), failed sign-ins, accounts an app turned away, new and deleted accounts, account changes, reset emails, SMS codes | `auditBeforeSignIn`, `auditSignInReport`, `auditUserCreated`, `auditUserDeleted`, `auditUserCensus`, `auditBeforeEmail`, `auditBeforeSms`, and the time clock's `timeclockBeforeUserCreated` (sign-ups) |
| Database changes | Who changed what, when, the fields that changed, and the full record before and after | One watcher per area (list below) |
| Accounts | Every Firebase sign-in account, its sign-in methods, last sign-in and the devices it has used | `auditUserCensus` (every 30 minutes) and `auditBeforeSignIn` |
| PlutoScan | Its sign-ups, sign-ins, failed sign-ins, purchases, people turned away from the course, checkout steps and visits (in the activity list, app `plutoscan`; visits only under their own filter), its account data changes, and its accounts with paid or not (Accounts, pick PlutoScan) | `plutoscan-audit/` through `auditIngest` |
| Top lists | Failed sign-ins by email and by IP, and who changes the database most | Worked out on the page |

### Alerts

| Alert | Level |
| --- | --- |
| 5 failed sign-ins for one email in 15 minutes | high for @ec.com, medium for others |
| 5 failed sign-ins from one IP in 15 minutes (and again at 20) | medium, then high |
| A signed-in account was turned away by an app (token checked by the server) | medium |
| Any change to the staff list, roles, RouteWatcher allowed users or time clock employees | high |
| Any change to RouteWatcher settings or time clock settings | medium |
| A database change with nobody signed in | high |
| A non-staff account changed staff-only data (address lookup, jobs, route planner, RouteWatcher) | high |
| One delete that removes 20 or more values | high |
| 10 deletes by one account (or by the server/console) within 5 minutes | high |
| A new @ec.com account; an account deleted | medium; high for @ec.com, low for others |
| An account changed outside the apps: email, custom claims (high); disabled, sign-in methods, password reset, verified (medium for staff) | high / medium |
| A staff account signs in from a new kind of device | low |
| One IP sending more than 60 reports in 10 minutes (the rest are dropped) | medium |
| 5 requests to `auditIngest` with a wrong key from one IP in 10 minutes | high |

Every alert has a kind (`type`), listed in `functions/alert-types.js`; the page and the server both read that file. In the Security tab, **Alerts** opens a list of every kind with a tick box, plus one switch for all phone notifications. Ticked kinds send a notification to the Android app (`auditAlertPush`); unticked ones still show in the tab. The ticks are saved in `security_log/notify`, so they apply to every phone. Until they are first saved, high and medium kinds notify and low ones (new device, PlutoScan purchase) don't. **Send a test notification** in the same list checks a phone end to end.

**Hiding a kind of alert.** Every alert in the list has a switch at the bottom, *Show "…" alerts*. Turning it off hides that whole kind: its alerts leave the list and the unseen count, and it sends no phone notification. High kinds and payment kinds ask "are you sure?" first. Nothing stops being watched or saved: the alerts are still written to `security_log/alerts`, so showing the kind again (the **Undo** line above the list, or **Alerts → Hidden alerts → Show again**) brings back its last 30 days too. Hidden kinds are saved with the ticks as `security_log/notify/types/hide_<type>: true`, which the existing rules already allow, so no rule change is needed. The *Security alerts turned off* alarm (`alerts_muted`) can't be hidden, and hiding a kind raises it once, so a stranger in the admin account can't hide alerts quietly.

PlutoScan alerts get their kind from `plutoscan-audit`. Until that codebase is deployed again (see `plutoscan-audit/README.md`), its alerts arrive without one and count as "Any other PlutoScan alert".

### Watched parts of the database

Address lookup, staff, roles, jobs, pickup requests, companies, join codes, customer profiles, dispatch phones (`push_tokens`), RouteWatcher allowed users, settings, driver nicknames and sign-in locks, route planner (except `ui_prefs` and `notification_reads`), time clock employees, settings, punches, punch fix requests, van reports, vans, oil plan and van picks, and Garage (except its own `history`). The list is `WATCHES` in `functions/lib.js`.

Left out on purpose, because they change many times a minute and would cost more than they tell you: live driver positions and `poll_state` under `developer/dispatch_dashboard`, `developer/api_usage`, the request counter, `timeclock/audit` and `garage/history` (the apps' own logs), and developer notes (they share `developer/` with the busy dispatch data).

### Limits

- **Failed sign-ins are reported by the apps.** Firebase runs no server code when a password is wrong, so each app sends a report (see `ecReportFailedSignIn` / `reportFailedSignIn` in each app). Someone calling Firebase directly with a script skips that. Turn on Identity Platform's own logging (step 4 below) so Google Cloud keeps a record either way.
- **Which app a sign-in came from** is told by the app. Firebase doesn't tell the sign-in function which app is signing in, so after a sign-in that worked each app sends a short "signed in" report with its sign-in token, and `auditSignInReport` fills in the App column on that sign-in's row. Sign-ins from before this, from an app that hasn't been updated, or made with a script show no app.
- **Who made a database change** comes from Firebase (`authType` and `authId` on the database event). The emulator does not fill these in, so they could not be tested here; check them after deploying (step 6). If changes show "Unknown" under Changed by, the non-staff and no-sign-in alerts can't fire.
- **Blocking functions don't see accounts made in the Firebase console or with admin tools.** `auditUserCreated` and the 30-minute census catch those.
- Entries are kept 90 days and alerts a year (`auditPrune`, daily at 3:30 a.m. Central), with two exceptions in Database changes (`functions/lib.js` WATCHES): four everyday areas (Route planner, RouteWatcher sign-in locks, Driver nicknames, Dispatch phones) are kept 14 days (`keepDays`), and every time clock and Request Pickup area (pickup requests, companies, join codes, customer profiles) is kept forever (`keepForever`), because all employee time clock and customer pickup records are to be kept. The everyday areas were about 80% of the log in Nov 2026. Alerts fire the same either way. Deletes in Route planner (`developer/route_planner`, used by both Route Planner and Route Helper) are logged but never raise Large delete or Many deletes (`quietDeletes`), because clearing and deleting lists there is everyday work; every other alert for that area still fires. The time clock and Request Pickup data themselves are never touched by any of this.

## Setting it up

Run these in Google Cloud Shell (https://shell.cloud.google.com), signed in as an owner of the `eandccourier-36fcc` project.

1. **Database rules.** Add the `security_log` block from `security_log.rules.json` to the database rules, next to the other top-level keys, and publish (if a `security_log` block is already there, replace that block only). Only justin@ec.com can read the log; nobody can write it except the server code, apart from marking alerts as seen, the alert notification ticks (`notify`), the phones that get them (`push_tokens`) and the test button (`push_test`).
2. **Check for an existing sign-in function.** In the Firebase console, open Authentication, then Settings, then Blocking functions. A project can have only one "Before sign in" function. If one is already set (and it isn't `auditBeforeSignIn`), stop and ask before deploying, because deploying replaces it. The time clock's `timeclockBeforeUserCreated` is a "Before account creation" function and is not affected.
3. **Deploy the functions.**
   ```
   git clone https://github.com/ogpoopdogg/usage.git
   cd usage/functions && npm ci && cd ..
   npx firebase-tools deploy --only functions:audit --project eandccourier-36fcc
   ```
   This is its own codebase (`audit` in `firebase.json`), so it leaves the time clock's and the dispatch app's functions alone. The first deploy may ask to turn on a few Google Cloud APIs (Cloud Scheduler, Eventarc); say yes.
4. **Turn on Identity Platform logging.** In the Google Cloud console, open Identity Platform, then Settings, and turn on logging for user activity (the wording in the console may differ slightly). It is off by default. Logs then appear in Logs Explorer under `identitytoolkit.googleapis.com`. See https://cloud.google.com/identity-platform/docs/activity-logging.
5. **Check the report address.** Open https://us-central1-eandccourier-36fcc.cloudfunctions.net/auditSignInReport in a browser. A blank page means it's live (it only answers the apps' reports); a "not found" error means the deploy didn't finish. The apps already send to this address. Then type a wrong password into any app and refresh the Security tab.
6. **Check who-changed-what.** Edit something in the address lookup, then look at Database changes. Changed by should show the email of the person who made the change.

## Android app

The `android/` folder wraps `index.html` as an Android app (built with [Capacitor](https://capacitorjs.com), the same way as the Dispatch app) so security alerts arrive as real phone notifications, even when the app is closed. The small status-bar icon is the Dispatch app's crown. The notification uses the phone's normal notification sound.

How a notification gets to the phone: the app saves the phone's Firebase Cloud Messaging token in `security_log/push_tokens` when you sign in. Every new alert runs `auditAlertPush`, which checks the ticks in `security_log/notify` and, if that kind is ticked, sends the alert to every saved phone. Signing out of the app removes that phone.

### One-time setup

1. **Register the app in Firebase.** Firebase console, project `eandccourier-36fcc`, gear icon, Project settings, General, Your apps, **Add app**, Android. Package name **`com.eandc.usage`** (it must match exactly), nickname `E&C Usage`, leave SHA-1 empty. Download **google-services.json**.
2. **Give the file to the build**, one of two ways: upload it to this repo at `android/app/google-services.json` (on GitHub: open `android/app`, Add file, Upload files; it holds the same kind of public project ID and API key as `index.html`), or keep it out of the repo by adding a repository secret named `GOOGLE_SERVICES_JSON` (Settings, Secrets and variables, Actions) with the whole file as its value.
3. **Database rules and functions**: steps 1 and 3 of *Setting it up* above. `auditAlertPush` and `auditTestPush` are part of the `audit` codebase, so the usual deploy command adds them.
4. **(Recommended) Signing key**, so a new build installs over the old one instead of needing an uninstall first. Easiest way: add one repository secret, `ANDROID_KEYSTORE_PASSWORD`, a long password you make up (at least 16 characters; keep a copy somewhere safe). Then run the workflow by hand on `main` (Actions → Build Android app → Run workflow). That first run makes a key, locks it with your password and commits it as `android/release.jks.enc`; every later build unlocks it with the same secret. The locked file is safe in a public repo only because the password is long. The other way still works: four secrets `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`. Without any, GitHub builds a debug APK. Going from a debug build to the first signed one needs one last uninstall.

### Getting it onto the phone

Every push to GitHub builds the app (Actions tab, *Build Android app*). For an easy download on the phone: Actions, *Build Android app*, *Run workflow*, tick **Also publish the APK as a GitHub Release**, *Run workflow*; then open the repo's Releases page on the phone and tap the `.apk`. Android asks to allow installs from the browser; allow it.

On first launch: sign in, tap **Allow** when Android asks about notifications, then Security, **Alerts**, **Send a test notification**. If alerts come late while the phone is idle: phone Settings, Apps, E&C Usage, Battery, **Unrestricted**.

### Changing things later

- Edit `index.html` / `security.js` as before; the website updates as usual, and the next GitHub build puts the change into the APK.
- Launcher icon and splash screen: `python3 scripts/make-android-assets.py` (from `icon-512.png`).
- Building on a computer (Node 22 and Android Studio): `npm install && npm run sync && npm run open:android`.

## Daily backup

`auditBackup` saves a copy of the whole database and its rules every evening at 7:00 PM (Brandon time) into the bucket `eandccourier-36fcc-default-rtdb-backups`, under `daily/`, as `<time>_data.json.gz` and `<time>_rules.json.gz`. It was added because Firebase's own automated backups (Realtime Database, Backups tab) got stuck on 2026-10-28. It runs alongside them and can be removed once they work again. The bucket deletes files after 30 days, like Firebase's backups. A failed backup raises a high alert ("Daily database backup failed"), which notifies the phone app. It streams the database into the file instead of holding it all in memory (at 256 MiB the old version ran out on 2026-11-03), so its memory use stays flat as the database grows; it also has 1 GiB as spare headroom. If it is ever killed for memory it can't raise its own alert, so the 8 AM watcher check reports it instead ("auditBackup ... stopped running"), and the function's log says "Memory limit ... exceeded".

One-time setup, in Cloud Shell:

1. **Let the function write to the bucket.** The bucket only lets Firebase's backup service write to it, so give the functions' service account permission to add files (it can't delete or overwrite them):
   ```
   PN=$(gcloud projects describe eandccourier-36fcc --format='value(projectNumber)')
   gcloud storage buckets add-iam-policy-binding gs://eandccourier-36fcc-default-rtdb-backups --member="serviceAccount:${PN}-compute@developer.gserviceaccount.com" --role=roles/storage.objectCreator
   ```
2. **Deploy only this function** (deploying the whole codebase at once has hit rate limits before):
   ```
   npx firebase-tools deploy --only functions:audit:auditBackup --project eandccourier-36fcc
   ```
3. **Run it once now and check the files:**
   ```
   gcloud scheduler jobs run firebase-schedule-auditBackup-us-central1 --location=us-central1
   sleep 60; gsutil ls -l gs://eandccourier-36fcc-default-rtdb-backups/daily/
   ```
   If the job name is different, `gcloud scheduler jobs list --location=us-central1` shows it.

To restore, download a `_data.json.gz` file, unzip it, and import it in the Firebase console (Realtime Database, Data, the three-dot menu, Import JSON). Importing replaces the data at that spot, so export the current data first.

## Extra watches

Added on 2026-10-31. The pure parts are in `functions/watch.js` (tested in `watch.test.js`); `functions/index.js` runs them. Every one writes to the same alert list, so each shows in the Security tab and can be ticked on or off for phone notifications under Alerts settings.

| Watch | What raises it | Alert kind |
|---|---|---|
| Code hidden in saved data | Any watched change whose new or changed text contains a script tag, an event handler (`onerror=`), a `javascript:` link, encoded `<` `>`, a template expression, browser code, a `__proto__` key, or more than 20,000 characters in one field | `injection` (high) |
| Dispatch | Changes to `dispatch_contacts` (driver list) and `dispatch_settings` (reminders), like the other watched areas | `settings_change`, `nonstaff_change` |
| Database rules | `auditRulesCheck` downloads the rules every 10 minutes and compares them with the last copy in `security_log/rules_watch` (the copy before that is kept as `previous`) | `rules_changed` (high if a `.read`/`.write` became `true` or was removed) |
| New account | Any new account that is not @ec.com | `new_account` |
| Night sign-in | A staff sign-in between midnight and 5 AM Brandon time (fixed UTC-5, Manitoba's time from 2026-11-01) | `night_signin` |
| New network | A staff sign-in from an IP range the account hasn't used (`security_log/networks`); off by default because phones change networks | `new_network` |
| Time clock | A saved punch in or punch out changed by anyone other than an admin, or a shift deleted | `tc_punch_changed`, `tc_shift_deleted` |
| Database downloads | `auditUsageCheck` reads the last full hour of `firebasedatabase.googleapis.com/network/sent_bytes_count` from Cloud Monitoring every hour, leaving out the nightly backup's own download (`security_log/backup_bytes`); 3× the usual hour (median of 8 days) and at least 15 MB, or 100 MB in any hour (the whole database was about 11 MB on 2026-11-04) | `download_spike` (lists who downloaded what, see "Who downloaded what") |
| Google Cloud | `auditCloudLog` gets Admin Activity audit log entries from a log sink: permissions, service accounts and keys, API keys, buckets, Cloud Functions, scheduled jobs, and since 2026-11-04 the log sinks and Pub/Sub topics this feed runs on, Firebase sign-in settings, Cloud Run services and the database instance itself. Each is listed under Changes; one alert per kind per account per 10 minutes (a deploy makes dozens) | `cloud_access`, `cloud_functions` |
| Spending | `auditBudget` gets the budget's notifications; one alert per step passed per month | `budget` |
| GitHub | `auditGitHub` gets webhooks: collaborators, deploy keys, repo made public, deleted, renamed or transferred, force pushes, branch rules, failed Pages builds, pushes to the main branch (off by default) | `github_access`, `github_site`, `github_push` |
| Heartbeat | `auditHeartbeat`, 8 AM Brandon time: checks the scheduled watchers ran (`security_log/last`), and since 2026-11-04 also the database watchers, the Google Cloud feed (both through the 7:30 AM test) and the GitHub webhooks (within 7 days). All fine sends a "Security: all OK" notification; a stopped one raises a high alert. If the morning notification stops coming, the watching itself has stopped | `heartbeat`, `watch_stopped` |

### One-time setup, in Cloud Shell

The steps are in `scripts/setup-extra-watches.sh` (Cloud Shell, run from this repo's folder). In short:

1. Give the functions' service account `roles/monitoring.viewer` (for the download check).
2. Make the Pub/Sub topics `security-cloud-log` and `security-budget`.
3. Make the log sink `security-cloud-log` that sends the Admin Activity entries to that topic, and let the sink's writer publish to it.
4. Make a budget on the E&C billing account that sends to `security-budget`.
5. Make the secret `GITHUB_WEBHOOK_SECRET` (a random value; it is also pasted into each GitHub webhook).
6. Deploy the audit codebase in batches (all functions changed: `tally` now also records when each ran).
7. Add the webhook to each GitHub repository: Settings → Webhooks → Add webhook. Payload URL `https://us-central1-eandccourier-36fcc.cloudfunctions.net/auditGitHub`, content type `application/json`, the secret from step 5, and "Let me select individual events": Branch protection rules, Collaborator add, remove, or changed, Deploy keys, Page builds, Pushes, Repositories, Repository rulesets, Visibility changes.

### Limits

- The injection check looks only at the watched areas (the table under "Watched parts of the database" plus Dispatch), and only at text that is new or changed. It is a set of patterns, not a guarantee: it catches the usual attempts, and the apps escaping what they show is still what actually stops them.
- The rules check runs every 10 minutes, so a change and a change back within 10 minutes is missed. Who changed them shows only in the Google Cloud alerts if the log sink is set up.
- Cloud Monitoring numbers arrive a few minutes late, so the download check looks at the hour ending 10 minutes ago. It needs 24 hours of history before it raises a medium alert.

## Who downloaded what

Each download alert (`download_spike`) lists who downloaded the data and which parts of the database it came from, biggest first, with how many reads and from which IP. The alert text (and so the phone notification) names the two biggest.

- **Where it comes from.** Google's Data Access audit log for the Realtime Database (Data Read), which has one entry per read and per newly opened listener, with the path and an estimate of the bytes sent (`protoPayload.metadata.path`, `estimatedPayloadSizeBytes`). Who asked is the app user's sign-in token (`authenticationInfo.thirdPartyPrincipal`), or a Google account for our own functions, the backup and the Firebase console. See https://firebase.google.com/docs/database/cloud-audit-logs and https://firebase.google.com/docs/reference/database/cal/rest/Shared.Types/RealtimeDatabaseAuditMetadata.
- **How.** `auditUsageCheck` reads that log for the same hour it checks (up to 15,000 entries, through the Cloud Logging API), adds it up by person and by path (`downloadsByPerson` in `functions/watch.js`), saves it in `security_log/usage_who/<hour>` (kept 8 days, like `security_log/usage`), and puts it on the alert when the hour is a spike. A person with only an account id is looked up in Firebase sign-in to show their email.
- **Setup.** `bash scripts/setup-download-who.sh` in Cloud Shell: gives the functions' service account `roles/logging.privateLogViewer`, turns on the Data Read audit log for `firebasedatabase.googleapis.com` only (IAM & Admin → Audit Logs in the console shows it), deploys `auditUsageCheck`, and shows the last few log entries so you can see the path and user are there. Turning on the log changes the project's access settings, so the Google Cloud watch raises one "changed who has access" alert for it.
- **Limits.** Alerts from before this change have no list (the log wasn't on). Updates pushed later to a screen that is already open are not separate log entries, so the log's total can be lower than the alert's total. Google documents that Firebase sign-in tokens are recorded in audit logs, but not their exact shape for this database, so the code looks for the token's `user_id`/`email` a few levels inside `thirdPartyPrincipal`; check step 4 of the setup script shows an app user. The log costs Cloud Logging ingestion: the first 50 GiB a month per project is free, then $0.50 a GiB, with 30 days' storage included (https://cloud.google.com/products/observability/pricing). Check the volume in Logging → Log storage a day after turning it on; turning the Data Read box off again stops it.

## Security fixes, 2026-11-04

From the blind-spot review on 2026-11-04 (the fixes Justin picked). Run `scripts/setup-security-fixes.sh` in Cloud Shell once the pull request is merged; it does the Google Cloud parts, deploys, and asks before changing the database rules or deleting anything.

| Fix | What changed | Alert kind |
|---|---|---|
| No reset emails to @ec.com | `auditBeforeEmail` refuses any Firebase email (password reset, sign-in link) to an @ec.com address: ec.com belongs to someone outside E&C, so the email would reach them. Staff passwords are reset with `bash scripts/set-staff-password.sh name@ec.com` instead | `reset_blocked` (high) |
| Password guessing straight at Firebase | `auditSignInLog` reads Identity Platform's own request log (log sink `security-signin-log`), so tries that skip the apps are seen too. 5 failed tries for one email, or 10 from one IP, in 15 minutes. The first 5 entries are kept in `security_log/signin_log_samples` to check the fields it reads | `signin_guessing` (high) |
| Morning test | `auditCanary`, 7:30 AM Brandon time, writes `audit_canary/ping` (the `canaryWatch` watcher must see it) and changes a label on the topic `security-canary` (the Google Cloud feed must pass it on, `last/cloudFeed`). If either doesn't arrive, the 8 AM heartbeat raises `watch_stopped` | `watch_stopped` |
| Alert settings | `auditNotifyChange` logs every change to `security_log/notify` under Changes. Turning phone notifications off, unticking a kind, or hiding a kind, sends one last phone notification whatever the new settings say | `alerts_muted` (high) |
| Locked areas | Areas no app uses any more can't be written by anyone (database rules, `scripts/rules-update-2026-11-04.py`): `user_orders`, `address_lookup_delivery`, `delivery_lookup`, and the old command-center areas. A watcher on each raises a high alert if anything is written there anyway | `locked_area_write` (high) |
| Developer notes | Notes moved to `developer_notes/<id>` (staff add, only Justin edits or deletes, sizes capped) and are watched. `developer/<anything>` is no longer writable except Route Planner and RouteWatcher's refused sign-in log, which is add-only | `nonstaff_change`, `injection` |
| Off-site backup | After each nightly backup, `auditBackup` copies it to `gs://eandccourier-36fcc-backup-vault` in a separate project. The functions can only add files there. Nothing can be deleted for 30 days, deleted files can be brought back for 90 days, daily copies go after 90 days, and the copy from the 1st of each month (`monthly/`) is kept for good. The main bucket's undelete went from 7 to 30 days | `backup_vault_failed` (high) |

The database rules change also removes celeste@ec.com as an admin (she has no account) and limits `users/<uid>` to what Request Pickup saves (`company_id`, `theme`, `profile` with `name` and `phone`). The time clock change (timeclock repository) makes the admin panel the only way to make a new @ec.com sign-in.

## Cleanup tab (find only)

**Cleanup → Scan now** lists data in the database that looks left over or unused, such as Route Planner's contact list for a name nobody signs in with (`developer/route_planner/contact_lists/shel`). It **never changes or deletes anything**: each item shows its full path, a folder-tree picture of where it sits (with its neighbours), an **Open in console** link and a **Look** button with what is inside, so you can delete it yourself in the Firebase console. The Security tab then logs that delete like any other.

How it decides, and its limits (the rules are in `functions/cleanup.js`):

| Group | What it means |
| --- | --- |
| Leftovers for a name nobody has | Saved under a driver's sign-in name (Route Planner contact lists, latest and unfinished routes, Route Helper's per-driver data, Route Planner's driver settings, roles) that matches no sign-in account and no time clock employee |
| Left from a deleted account | Saved under an account id that has no sign-in account now (staff, dispatch phones, Garage personal, API usage names, Route Watcher sessions and preferences, Dispatch read marks) |
| No app uses this | A name at the top of the database, in `developer/`, `developer/route_planner/` or `dispatch_settings/` that none of the 11 apps' code uses |
| Old area that should be empty | Data in an area from a retired app (drivers, jobs, driver_secrets and so on) |
| Not used by your 11 apps | In the rules but used by none of the 11 apps (it may belong to another app) |
| Old rule still in the rules | A retired area that is empty but still has a section in the database rules |

- Firebase doesn't record which data is read, so a finding is a guess from the apps' code. Look before you delete. A name for someone on leave who has no account, for example, would show up.
- When an app starts using a new area, add it to `KNOWN` in `functions/cleanup.js`, or it will be listed as unused.
- **Never listed or looked inside:** all time clock data, all Request Pickup data (requests, companies, join codes, customer accounts, messages, numbers, calendar, config, old orders), Route Planner's route history and the whole security log. `PROTECTED` in `functions/cleanup.js`, with a test.
- Only justin@ec.com can run a scan (`auditCleanupScan` checks the sign-in token). A scan reads child names only, plus up to 80 small looks inside findings.

Deploy it once, in Cloud Shell:

```
cd usage && git pull && cd functions && npm ci && cd ..
npx firebase-tools deploy --only functions:audit:auditCleanupScan --project eandccourier-36fcc
```

## Running cost

Phone notifications run one short function per alert (`auditAlertPush`), and sending through Firebase Cloud Messaging is free. Each watched change runs one function, so busy areas (time clock punches, jobs) cost the most. The line under the range buttons shows how many times the watchers ran on the latest day, and `security_log/stats` keeps a count per watcher per day. Compare with the Cloud Functions line in the Firebase usage and billing page. Every function is set to 256 MiB of memory to keep each run cheap.

## Tests

```
cd functions && npm test
```

The tests cover the pure parts in `functions/lib.js`, `functions/watch.js` and `functions/alert-types.js`: report checking, sign-in and change entries, field differences, alerts and their kinds, which alerts notify, and the account census.

The functions were also run end to end in the Firebase emulators (auth, database, functions) with the page signed in as the admin: sign-ups, sign-ins, wrong passwords, a refused account, staff edits to the address lookup, a server-side mass delete, alerts, marking alerts seen, and the page on desktop and phone widths. The emulator sends every blocking event to one function, so `auditBeforeEmail` and `auditBeforeSms` were left out of that run.
