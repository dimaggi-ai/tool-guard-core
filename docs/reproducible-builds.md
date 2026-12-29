# Compare release builds

The [verification script](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/scripts/verify-reproducible.sh) needs a clean
commit and an empty output folder. Snapshot mode is the default. Release
mode requires an exact tag. CI and release mode require GoReleaser 2.18.3.

The script checks out the same commit twice in separate directories.
It sets the source date to the commit time, uses UTC and changes checkout
timestamps and permissions for the second build. Both builds skip publishing,
announcements, container images, SBOMs and signing.

Compare `build1.sha256` and `build2.sha256`. The script preserves both
output trees on a mismatch. A match covers the listed binaries and archives
under those build conditions.
