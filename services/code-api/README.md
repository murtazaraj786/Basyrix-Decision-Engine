# code-api

Basyrix Code (`code.basyrix.com`, page `app/code.html`, frontend Worker `frontends/code`) and the
GitHub card on `secops.basyrix.com/connectors`.

| Part | Who | What it does |
|---|---|---|
| GitHub connector | `code:write` | Registers a private GitHub App per workspace through GitHub's manifest flow |
| Pipelines | `code:write`, or `code:read` to view | Scans GitHub Actions workflows and Dockerfiles, prepares fixes |
| Builder | `admin` only | Council models draft a code change or a new app |

## How a change reaches GitHub

1. A fix or a builder turn writes to a **draft** in D1. This is the default for the builder too.
2. A signed-in person with `code:approve` reads the diff and approves one exact revision. If the draft moved, it is refused.
3. The API checks paths and new secrets and commits to a branch: a new one (named by the person, `basyrix/...` by
   default), or an existing one chosen when the session started. A draft pull request is optional and can come later.
4. CI on that branch can be watched, started, re-run and cancelled. Starting a workflow needs `code:approve`, because it
   runs with the repository's secrets and may deploy.

Scans, fixes, sessions and CI all work on any branch. CI can also be used without a session (`/code/ci`). When a branch
gets newer pushes, `POST /code/sessions/:id/sync` moves the draft onto them: edits to different lines are combined, edits
to the same lines are refused by name, and the new revision has to be approved again.

The API itself never commits to a default or protected branch, force-pushes or merges. The builder's shell can: see below.

## CI from the chat

The builder can list runs, read the logs of failed jobs, wait for a run, start, re-run and cancel workflows, and change
workflow files in the draft. It acts with the rights of the person who asked (`code:approve`), and each action is audited
with the session. Anything shaped like a secret is removed from logs before a model sees them. **Repair** on a failed run
opens a session on that branch and hands it over.

## The conversation

- **Memory.** Each turn the model is shown the last 20 messages of the session. A message longer than 6,000 characters
  keeps its first 1,500 and its last 4,500, because a question or a conclusion is usually at the end. The commands an
  earlier reply ran are carried as one line each (command and whether it failed), and the answers a question offered
  are carried too; their output and the files it read are not. If the history passes 60,000 characters the oldest
  messages go first. The model can still read any file again, and every command's full result is in `cd_runs`.
- **Questions.** The model can stop and ask with an `<ask>` block: the question, then optional answers as `- ` lines
  (at most six, 120 characters each). The turn ends like `<done>`, the draft stays as it is, and the session shows the
  answers as buttons under the question until the next message. The person can click one or type their own; either
  arrives as their next message. If a reply has both `<ask>` and `<done>`, the question wins.

## Boundaries

- One GitHub App per tenant. The private key is AES-256-GCM encrypted with `CODE_VAULT_KEY`, bound to
  the tenant and app id. Tokens are minted per request, for one repository, with only the permissions needed.
- `read` mode asks for metadata and contents read. `write` adds contents, pull requests and workflows
  and actions write, plus checks read. Connections made before 26 December 2026 lack actions: the page links to the
  setting, and GitHub then asks the owner to accept it. Changing mode means connecting again.
- Drafts cannot hold credential files or new secrets, and the builder's file tools cannot open credential files. Pipeline
  and code-owner files can be drafted by anyone who may approve.
- Requests that write must come from the same origin, because every `*.basyrix.com` app shares the cookie.
- Identity comes from `auth-api` (`/auth/me`). This Worker holds no session keys and does not bind
  `AUTH_DB`, so it is not part of the ML-DSA verifier inventory.
- Models: `council-api` `POST /council/complete`. Same catalogue and saved provider keys as Council.

## Session containers

Each builder session has its own Cloudflare Container (`sandbox/`, class `CodeSandbox` in `src/worker.ts`),
started the first time the model runs a command.

- `code-api` downloads the commit from GitHub and streams it in. No GitHub token, key or cookie enters the container.
- It is one bash session: folder, variables and functions carry over between commands until the container sleeps.
- **Open by the owner's decision, 26 December 2026.** The internet is open, and `gh` and `git` can read and write every
  repository the workspace's GitHub App is installed on, including pushing to a default branch where GitHub allows it.
  The model is told to do that only when asked, but nothing enforces it: text it reads in a repository, a log or a web
  page could talk it into it, and so could a package it installs. Use GitHub branch protection for branches that must not move,
  and install the App only on repositories the builder should reach.
- `src/egress.ts` adds the GitHub token to requests after they leave the container, so nothing inside can copy it. Writes are
  recorded in Activity as `shell.github`.
- Before each command the workspace is reset to the commit plus the draft. Afterwards, changed text files go into the
  draft through the same path rules as any edit.
- 3 minutes per command, 20 commands per request, 5 containers at once (`standard-2`: 1 vCPU, 6 GiB). It sleeps after 10
  idle minutes, is deallocated by an hourly sweep once its session has been untouched for 24 hours (the session and draft
  stay; the next command starts a fresh container), and is destroyed with the session. Its disk is disposable: the draft
  is in D1.
- Every command's result is kept with its session as JSON (`cd_runs`, newest 500 per session): the command, exit code,
  timeout flag, output, which files it changed or deleted (path and size, not content), skipped paths, seconds and who
  ran it. Secrets are removed first. `GET /code/sessions/:id/runs` returns them; they go when the session is deleted.
- Customers' pipeline fixes never start a container.

## Scripts (Cloudflare Code Mode)

The builder's model can send one `<code>` script instead of many separate reads and edits. `src/codemode.ts` runs it in a
throwaway Worker through the `LOADER` binding and `@cloudflare/codemode`.

- A script can call `repo.find`, `read`, `edit`, `write` and `remove`, plus `ci.status` and `ci.log` for people who may run CI.
  They are the builder's own tools, with the same path rules, and every change is a step and lands in the draft.
- It has no network, bindings or secrets. Commands and anything that starts, re-runs or cancels CI are left out on purpose.
- 60 seconds, 10 seconds of CPU and 100 tool calls per script, 10 scripts per request. The CPU limit is enforced by
  Cloudflare and is not covered by the local tests.
- Dynamic Workers are in open beta and the package is experimental, so its version is pinned. To turn scripts off, remove
  `[[worker_loaders]]` from `wrangler.toml`: the model is then not offered them.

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
