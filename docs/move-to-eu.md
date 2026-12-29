# Moving the live databases to the EU

D1 cannot change a database's region or jurisdiction, so each live database is copied into a new one created with
`jurisdiction: eu`, and the Workers are pointed at the copies. `scripts/move-to-eu.mjs` lists the databases and does the
copy; `.github/workflows/move-to-eu.yml` runs it.

The lock covers data stored in D1 and the mail attachment bucket. It does not cover where Workers run, model calls,
logs, or the Code and Labs containers.

## What people notice

From step 3 until step 4 finishes, the old databases are read-only. Signed-in people stay signed in and can read.
Anything that saves fails: signing in or out, scans, settings, SecOps ingestion, mail sending. Pick a quiet time.

Inbound mail keeps arriving: its two tables are left out of the freeze, and step 5 brings over what came in meanwhile.

An access change (disabling an account, revoking a session or key) also fails during the window. If one is urgent,
run `rollback` first.

## Steps

1. Run phase `prepare`. It creates the empty databases and the mail bucket, and prints their IDs.
2. Prepare a pull request with the new IDs and bucket. Get it green, but do not merge it.
3. Run phase `copy`. It freezes every source, copies, and compares every table. If anything fails, it unfreezes the
   sources and empties the copies.
4. Merge the pull request at once. `Deploy platform` releases the verifying Workers first and `auth-api` last.
5. Run phase `catch-up` after the release succeeds.
6. Check sign-in, sign-out, each app and inbound mail.

Keep the old databases, still frozen, until you are satisfied. Then delete them by hand: they hold password hashes.

## Going back

- Before step 4: run phase `rollback`.
- After step 4: do not just revert. New rows exist only in the new databases, and `rollback` refuses to run once the two
  differ. Fix forward.
