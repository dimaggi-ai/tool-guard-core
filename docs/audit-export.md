# Verify and export the log

From the installation folder, check the chain before filtering.

```sh
tg verify -file audit/calls.jsonl
tg export -file audit/calls.jsonl -format jsonl
```

Check `intact`, `records` and `tail_hash`. Both commands include numbered
rotations oldest first. Save the full chain separately. A filtered export
can omit links and cannot replace the original for verification.

Use RFC 3339 timestamps for `-since` (inclusive) and `-until` (exclusive).
`-policy` matches a policy ID in the rule results, including a policy
that applied without a hit. `-action` matches `action_taken` exactly.
Repeat an option or separate its values with commas to accept alternatives.
Different filters must all match. Protect the output like the original log.
