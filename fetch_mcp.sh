#!/usr/bin/env bash
# Download the rea-mcp-out artifact from a run and list/extract it.
set -euo pipefail
source ~/.secrets/github.env
REPO=hanhk112023-jpg/rea-aov
RUN="${1:?usage: fetch_mcp.sh RUN_ID}"
ART=$(curl -s -H "Authorization: token $GITHUB_TOKEN" \
  "https://api.github.com/repos/$REPO/actions/runs/$RUN/artifacts" \
  | python3 -c "import sys,json;d=json.load(sys.stdin);a=d.get('artifacts',[]);print(a[0]['id'] if a else '')")
echo "ARTIFACT=$ART"
test -n "$ART" || { echo "no artifact"; exit 1; }
rm -rf /tmp/rea-mcp-out /tmp/rea-mcp-out.zip && mkdir -p /tmp/rea-mcp-out
curl -sL -H "Authorization: token $GITHUB_TOKEN" \
  "https://api.github.com/repos/$REPO/actions/artifacts/$ART/zip" -o /tmp/rea-mcp-out.zip
unzip -o -q /tmp/rea-mcp-out.zip -d /tmp/rea-mcp-out
find /tmp/rea-mcp-out -type f -printf '%f %s\n' | sort
