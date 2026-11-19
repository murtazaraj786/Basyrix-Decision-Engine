# Setup credential vault

Set the same dedicated, randomly generated 32-byte hexadecimal `SETUP_VAULT_KEY` as a Worker secret on auth-api and council-api. Keep it in approved recovery storage. The two Workers share the authentication D1 database. A missing key prevents credential saves. Replacing an existing key makes its rows unreadable, so preserve the key across deploys.

Personal Council and Chat credentials are bound to the signed-in user's ID, tenant ID, and provider. Torq credentials are bound to the workspace and provider. The browser can save, replace, remove, and see the configured providers. Council uses saved personal credentials server-side for deliberation, chat, and goal decomposition, including SecOps requests that forward the user's session.

Re-enter and rotate old browser or raw-settings credentials under the intended workspace. An old browser key has no trustworthy workspace metadata, so it is never migrated automatically or sent with Council requests. Saving a replacement removes that provider's old browser copy on the current origin. Reading settings removes recognized legacy credentials from the current database row with a compare-and-swap update. Prior backups may still contain those values.

Decision Engine's configured live provider uses Worker deployment secrets. Operations' file-based adapters do not accept live credentials. The shared raw-settings guard applies to both. Hyper-Automation can store a Torq credential securely here, while a live Torq execution adapter is outside this change.
