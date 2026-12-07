# Working with the Shadowrun 1.5 catalog

1. Read the feature's entry in [the porting map](docs/porting.md) and its release in [the changelog](CHANGELOG.md). Follow the native include from the role that runs that behavior. Establish whether code runs in a player host, guest, dedicated simulation, Discord worker or web receiver.
2. Use the executable fingerprint, section-relative addresses, original instructions, calling convention, object ownership and phase checks to find equivalent decompiled functions. Rebase every address. A similarly named variable alone is weak evidence.
3. Port the smallest behavioral unit. Test the trigger, role boundary, teardown, restart or delayed message, and unchanged modes. Keep UI presentation separate from decisions that affect simulation, matchmaking or Elo.
4. Record whether each result came from source, a published manifest, an offline replay, or a live test. Consult [the verification record](docs/verification.md) for cases that still require live play.
5. Use synthetic accounts and an isolated test guild for ranked changes. Preserve all ledger transactions and cutover markers during migrations. Keep private material outside tracked files, fixtures, Git history and release attachments.
