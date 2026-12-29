# Moving the auth database to Europe

D1 cannot change a database's region or add a jurisdiction later, so `auth` is copied into a new database and the
Workers are pointed at it. `scripts/move-d1.mjs` does the copy; `.github/workflows/move-auth-database.yml` runs it.

## What people notice

From step 3 until step 4 finishes, the old database is read-only. Signed-in people stay signed in and can read.
Signing in, signing up, signing out, changing settings and sending mail fail until the release finishes. Pick a quiet time.

Inbound mail keeps arriving: its two tables are left out of the freeze, and step 5 brings over what came in meanwhile.
Until step 5, that mail is not in the mailbox.

An access change (disabling an account, revoking a session or key) also fails during the window. If one is urgent,
run `rollback` first.

## Steps

1. Create the new, empty database (`--jurisdiction eu`, or `--location weur`). Note its ID.
2. Prepare a pull request that replaces the old `auth` ID in every `wrangler.toml` and in `scripts/verify-live-labs.mjs`.
   Get it green, but do not merge it.
3. Run the workflow with phase `copy`. It freezes the source, copies, and compares every table. If anything fails, it
   unfreezes the source and stops.
4. Merge the pull request at once. `Deploy platform` releases the verifying Workers first and `auth-api` last.
5. Run phase `catch-up` after the release succeeds.
6. Check sign-in, sign-out, Shield, SecOps, an API key and inbound mail.

Keep the old database, still frozen, until you are satisfied. Then delete it by hand: it holds password hashes.

## Going back

- Before step 4: run phase `rollback`.
- After step 4: do not just revert. New sessions and accounts exist only in the new database, and `rollback` refuses to
  run once the two differ. Fix forward, or copy back the same way.
