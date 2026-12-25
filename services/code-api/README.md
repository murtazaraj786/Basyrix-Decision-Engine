# code-api

Basyrix Code (`code.basyrix.com`, page `app/code.html`, frontend Worker `frontends/code`) and the
GitHub card on `secops.basyrix.com/connectors`.

| Part | Who | What it does |
|---|---|---|
| GitHub connector | `code:write` | Registers a private GitHub App per workspace through GitHub's manifest flow |
| Pipelines | `code:write`, or `code:read` to view | Scans GitHub Actions workflows and Dockerfiles, prepares fixes |
| Builder | `admin` only | Council models draft a code change or a new app |

## How a change reaches GitHub

1. A fix or a builder turn writes to a **draft** in D1. The model has no route to GitHub.
2. A signed-in person with `code:approve` reads the diff and approves one exact revision. If the draft moved, it is refused.
3. The API checks paths and new secrets, commits to a `basyrix/...` branch and opens a draft pull request.

Nothing here pushes to a default branch, force-pushes or merges.

## Boundaries

- One GitHub App per tenant. The private key is AES-256-GCM encrypted with `CODE_VAULT_KEY`, bound to
  the tenant and app id. Tokens are minted per request, for one repository, with only the permissions needed.
- `read` mode asks for metadata and contents read. `write` adds contents, pull requests and workflows
  write, plus checks read. Changing mode means connecting again.
- The builder cannot change `.github/`, CODEOWNERS or other pipeline files, or read files that
  usually hold credentials. Only a pipeline fix may change a workflow.
- Requests that write must come from the same origin, because every `*.basyrix.com` app shares the cookie.
- Identity comes from `auth-api` (`/auth/me`). This Worker holds no session keys and does not bind
  `AUTH_DB`, so it is not part of the ML-DSA verifier inventory.
- Models: `council-api` `POST /council/complete`. Same catalogue and saved provider keys as Council.

## Scanner limits

Rules live in `src/pipeline.ts` and are mapped to the OWASP CI/CD Top 10. It is a line-based static
check of up to 60 files per repository on the default branch. It does not follow reusable workflows or composite
actions, does not see repository settings beyond whether the branch is protected, and is not a
replacement for code or dependency scanning. GitLab and Azure DevOps are not supported.

## First deployment

1. Merge. `deploy-workers.yml` deploys `council-api` and `code-api`, and Wrangler creates the D1 database.
2. Run **Set Code vault key** once.
3. Run **Add app hostname** with `code.basyrix.com`, worker `code`, apply `true`.
4. Open Connections, choose **Connect GitHub**.
