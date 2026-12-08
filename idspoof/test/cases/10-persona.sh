# apply --netident must not break new connections once the command has exited
# (PR 25), and restore must leave no rule, queue or helper behind (TODO 5).
# Kernels from 2026 on drop rewritten packets inside a user namespace.
need_root
cl idspoof --state-dir "$STATE" -q apply --netident --persona windows || fail "apply exited $?"
pgrep -f __rewriter >/dev/null || fail "no rewriter running after apply: $(cat "$STATE/rewriter.log" 2>/dev/null)"
for i in 1 2 3; do
	eq "connection $i" "$(cl netprobe get http://203.0.113.80/)" 203.0.113.1
done
cl iptables -t mangle -S | grep -q IDSPOOF || fail "persona rules missing"
cl idspoof --state-dir "$STATE" -q restore --netident || fail "restore exited $?"
if pgrep -f __rewriter >/dev/null; then fail "rewriter still running"; fi
if cl iptables -t mangle -S | grep IDSPOOF; then fail "rules left behind"; fi
eq "after restore" "$(cl netprobe get http://203.0.113.80/)" 203.0.113.1
