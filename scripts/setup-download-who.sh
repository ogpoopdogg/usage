#!/usr/bin/env bash
# One-time setup for "who downloaded what" on download alerts (README, "Who downloaded what").
# Run in Cloud Shell from the repo's top folder after the pull request is merged:
#   bash scripts/setup-download-who.sh
# Safe to run again. Step 2 changes the project's access settings, so expect one
# "changed who has access" alert from the Google Cloud watch right after; that one is you.
set -u
P=eandccourier-36fcc
PN=$(gcloud projects describe $P --format='value(projectNumber)')
SA="${PN}-compute@developer.gserviceaccount.com"
step() { echo; echo "=== $*"; }

step "1. Let the audit functions read Google's database read log (read only)"
gcloud projects add-iam-policy-binding $P --member="serviceAccount:$SA" --role=roles/logging.privateLogViewer --condition=None --format='value(etag)' >/dev/null && echo "Private Logs Viewer: ok"

step "2. Turn on the Data Read audit log for the Realtime Database (reads only, not writes)"
TMP=$(mktemp)
gcloud projects get-iam-policy $P --format=json > "$TMP" || { echo "Could not read the access settings"; exit 1; }
python3 - "$TMP" <<'PY'
import json, sys
f = sys.argv[1]
pol = json.load(open(f))
svc = 'firebasedatabase.googleapis.com'
cfgs = pol.setdefault('auditConfigs', [])
cfg = next((c for c in cfgs if c.get('service') == svc), None)
if cfg is None:
    cfg = {'service': svc, 'auditLogConfigs': []}
    cfgs.append(cfg)
logs = cfg.setdefault('auditLogConfigs', [])
if any(l.get('logType') == 'DATA_READ' for l in logs):
    print('already on')
    sys.exit(3)
logs.append({'logType': 'DATA_READ'})
json.dump(pol, open(f, 'w'))
PY
case $? in
  0) gcloud projects set-iam-policy $P "$TMP" --format='value(etag)' >/dev/null && echo "Data Read log: turned on" ;;
  3) echo "Data Read log: ok" ;;
  *) echo "Could not change the access settings; nothing was changed" ;;
esac
rm -f "$TMP"

step "3. Deploy the hourly download check"
cd functions && npm ci --silent && cd ..
npx -y firebase-tools deploy --only functions:audit:auditUsageCheck --project $P --force 2>&1 | grep -E 'Successful|Error|error|Deploy complete' | tail -6

step "4. Check the log has who and what (wait 5 minutes after step 2, then run this again if it's empty)"
gcloud logging read 'logName="projects/'$P'/logs/cloudaudit.googleapis.com%2Fdata_access" AND protoPayload.serviceName="firebasedatabase.googleapis.com"' \
  --project $P --limit 5 --freshness 1h \
  --format='table(timestamp.date("%H:%M"),protoPayload.methodName.basename():label=WHAT,protoPayload.metadata.path:label=PATH,protoPayload.metadata.estimatedPayloadSizeBytes:label=BYTES,protoPayload.authenticationInfo.principalEmail:label=GOOGLE_ACCOUNT,protoPayload.authenticationInfo.thirdPartyPrincipal.payload.email:label=APP_USER)'
echo
echo "Done. Each hour's who-downloaded-what is saved in security_log/usage_who, and download alerts show it."
