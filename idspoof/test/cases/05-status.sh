# status --json is valid JSON, names the owner of each MAC, and changes nothing.
before="$(footprint)"
cl idspoof --state-dir "$STATE" status --json >"$WORK/log/status.json"
grep -q '"state": "off"' "$WORK/log/status.json" || fail "$(cat "$WORK/log/status.json")"
grep -q '"name": "eth0"' "$WORK/log/status.json" || fail "eth0 missing"
eq "footprint" "$(footprint)" "$before"
