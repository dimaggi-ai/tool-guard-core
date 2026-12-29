# Conformance cases

Each top-level JSON file names one call. Match `name` to the filename
without its extension. Include `description`, `mode`, `envelope` and
`expect`. Supply either `policy_file` or a list of distinct `policy_files`
relative to the case. Local policy inputs belong under `fixtures/`.

Record both `decision` and `action_taken`. For example, a shadow denial
can have `decision: denied` and `action_taken: allowed_shadow`.
Use `matched_rule_ids` for an exact match set. See the
[replay notes](../README.md) for retired cases and historical policies.
