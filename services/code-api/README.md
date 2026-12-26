# code-api

Basyrix Code (`code.basyrix.com`, page `app/code.html`, frontend Worker `frontends/code`) and the
GitHub card on `secops.basyrix.com/connectors`.

| Part | Who | What it does |
|---|---|---|
| GitHub connector | `code:write` | Registers a private GitHub App per workspace through GitHub's manifest flow |
| Pipelines | `code:write`, or `code:read` to view | Scans GitHub Actions workflows and Dockerfiles, prepares fixes |
| Builder | `admin` only | Council models draft a code change or a new app |

## How a change reaches GitHub

1. A fix or a builder turn writes to a **draft** in D1. The model and its container have no route to GitHub.
2. A signed-in person with `code:approve` reads the diff and approves one exact revision. If the draft moved, it is refused.
3. The API checks paths and new secrets and commits to a branch: a new one (named by the person, `basyrix/...` by
   default), or an existing one chosen when the session started. A draft pull request is optional and can come later.
4. CI on that branch can be watched, started, re-run and cancelled. Starting a workflow needs `code:approve`, because it
   runs with the repository's secrets and may deploy.

Scans, fixes, sessions and CI all work on any branch. CI can also be used without a session (`/code/ci`). When a branch
gets newer pushes, `POST /code/sessions/:id/sync` moves the draft onto them: edits to different lines are combined, edits
to the same lines are refused by name, and the new revision has to be approved again.

Nothing here commits to a default or protected branch, force-pushes or merges.

## Boundaries

- One GitHub App per tenant. The private key is AES-256-GCM encrypted with `CODE_VAULT_KEY`, bound to
  the tenant and app id. Tokens are minted per request, for one repository, with only the permissions needed.
- `read` mode asks for metadata and contents read. `write` adds contents, pull requests and workflows
  and actions write, plus checks read. Connections made before 26 December 2026 lack actions: the page links to the
  setting, and GitHub then asks the owner to accept it. Changing mode means connecting again.
- The builder cannot change `.github/`, CODEOWNERS or other pipeline files, or read files that
  usually hold credentials. Only a pipeline fix may change a workflow.
- Requests that write must come from the same origin, because every `*.basyrix.com` app shares the cookie.
- Identity comes from `auth-api` (`/auth/me`). This Worker holds no session keys and does not bind
  `AUTH_DB`, so it is not part of the ML-DSA verifier inventory.
- Models: `council-api` `POST /council/complete`. Same catalogue and saved provider keys as Council.

## Session containers

Each builder session has its own Cloudflare Container (`sandbox/`, class `CodeSandbox` in `src/worker.ts`),
started the first time the model runs a command.

- `code-api` downloads the commit from GitHub and streams it in. No GitHub token, key or cookie enters the container.
- Before each command the workspace is reset to the commit plus the draft. Afterwards, changed text files go into the
  draft through the same path rules as any edit, so a command cannot alter `.github/` or credentials files.
- Only `registry.npmjs.org`, `pypi.org` and `files.pythonhosted.org` are reachable, read-only, through `CodeSandbox.outbound`.
- 3 minutes per command, 10 commands per request, 5 containers at once (`standard-2`: 1 vCPU, 6 GiB). It sleeps after 10
  idle minutes and is destroyed with the session. Its disk is disposable: the draft is in D1.
- Customers' pipeline fixes never start a container.

## Scanner limits

Rules live in `src/pipeline.ts` and are mapped to the OWASP CI/CD Top 10. It is a line-based static
check of up to 60 files on whichever branch is chosen (the default one unless another is picked). It does not follow reusable workflows or composite
actions, does not see repository settings beyond whether the branch is protected, and is not a
replacement for code or dependency scanning. GitLab and Azure DevOps are not supported.

## First deployment

1. Merge. `deploy-workers.yml` deploys `council-api` and `code-api`, and Wrangler creates the D1 database.
2. Run **Set Code vault key** once.
3. Run **Add app hostname** with `code.basyrix.com`, worker `code`, apply `true`.
4. Open Connections, choose **Connect GitHub**.
