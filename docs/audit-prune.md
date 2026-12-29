# Retain an audit chain

Version 0.9.0 has no prune command or checkpoint verifier. Use proxy rotation
to limit individual file sizes. Rotation does not set a retention period.

Stop the writer before archiving. Keep the active file and all numbered
siblings together with their original names. [Verify](audit-export.md)
the archive before retiring the source. Deleting a prefix breaks the
chain needed to verify later records.
