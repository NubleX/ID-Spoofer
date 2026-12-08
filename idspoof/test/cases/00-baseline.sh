# Without idspoof: the web server sees the router, and DNS goes to the router.
eq "public address" "$(cl netprobe get http://203.0.113.80/)" 203.0.113.1
eq "lookup" "$(cl netprobe lookup 10.1.0.1:53 test.example)" 203.0.113.80
grep -q 'query test.example' "$WORK/log/router-dns" || fail "router did not see the query"
