# Released policies

Each version directory preserves the policy files from that release. Keep their bytes unchanged.
For the releases up to 0.8.1, the matching JSON Lines file in `../engine/golden/` records the 0.8.1 results on eligible conformance cases.
Cases start when the policy exists and the fixture's `policy_compat_since` version has been reached.
Multi-policy cases keep their local fixtures. See [the replay instructions](../README.md) for retired rules and the test command.
