#!/usr/bin/env bash
# Download the rea-output artifact from the latest completed run and print
# decompiled pseudocode for each function.
set -euo pipefail
source ~/.secrets/github.env
REPO=hanhk112023-jpg/rea-aov
RUN="${1:-}"

if [ -z "$RUN" ]; then
  RUN=$(curl -s -H "Authorization: token $GITHUB_TOKEN" \
    "https://api.github.com/repos/$REPO/actions/runs?per_page=5" \
    | python3 -c "import sys,json;d=json.load(sys.stdin);print(next((r['id'] for r in d['workflow_runs'] if r['conclusion']=='success'),''))")
fi
echo "RUN=$RUN"
test -n "$RUN" || { echo "no successful run"; exit 1; }

ART=$(curl -s -H "Authorization: token $GITHUB_TOKEN" \
  "https://api.github.com/repos/$REPO/actions/runs/$RUN/artifacts" \
  | python3 -c "import sys,json;d=json.load(sys.stdin);a=d.get('artifacts',[]);print(a[0]['id'] if a else '')")
echo "ARTIFACT=$ART"
test -n "$ART" || { echo "no artifact"; exit 1; }

rm -rf /tmp/rea-out && mkdir -p /tmp/rea-out
curl -sL -H "Authorization: token $GITHUB_TOKEN" \
  "https://api.github.com/repos/$REPO/actions/artifacts/$ART/zip" -o /tmp/rea-out.zip
unzip -o -q /tmp/rea-out.zip -d /tmp/rea-out
echo "=== files ==="
find /tmp/rea-out -type f -printf '%f %s\n' | sort
