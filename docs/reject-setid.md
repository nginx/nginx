# Reject set-ID execution on Unix

Build with `./auto/configure --with-reject-setid && make`. The option
defaults to off and has no effect on Windows.

At entry to main, nginx exits with status 1 if the real and effective
user IDs differ or the real and effective group IDs differ. The check
precedes option parsing, configuration loading and module loading.
It also applies to version queries, configuration tests and signal commands.

Matching IDs pass even for root or when set-ID mode bits are present.
Keep those bits cleared and protect all configuration and code loaded by
a privileged master. This check does not restrict capabilities or saved IDs.

## Verification

Build once with the option and once without it. With matching IDs,
check that both binaries print their versions with `-V` and accept a
valid configuration with `-t`.

In an isolated test environment, simulate a real/effective UID mismatch,
a GID mismatch, then both. For each case the guarded build must exit 1
and print `nginx: refusing setuid or setgid execution` for `-v`, `-t`,
`-T`, `-s reload` and an invalid option. The default build should still
print its version with `-v`. Use a test-only system call shim to avoid
granting privileges to either binary.
