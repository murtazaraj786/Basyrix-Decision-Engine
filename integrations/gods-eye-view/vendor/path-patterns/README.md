# Owned path matching

`@basyrix/path-patterns` is Basyrix source code, version 1.0.0, with no npm dependencies. It is not an upstream picomatch release or a renamed upstream implementation. npm installs it under the `picomatch` compatibility name because existing Vite/Vitest tooling imports that name. Each consumer explicitly references the local directory and overrides transitive imports with `$picomatch`.

The matcher interprets path segments using memoized reachable positions. It supports literals, `*`, `?`, `**`, brace alternatives/ranges, character classes, extglobs, negation, ignore patterns, dot files, basename matching, and case/Windows path options. It never compiles repeated extglobs into a regular expression. Limits: 4096 characters per pattern/path, 32 nesting levels, 256 alternatives/patterns, 512 tokens per segment, and one million operations shared across one matching invocation. Excessive inputs throw an explicit error.

This is a scoped build-tool compatibility implementation. `makeRe` returns genuine regular expressions for simple path globs, and explicitly rejects complex extglobs, character classes, multiple globstars or multiple separated stars in one segment. Substring matching is unsupported. New consumer requirements must be added with compatibility and adversarial tests; unsupported features must not silently produce approximate matches.

The marketing fast-glob adapter uses this matcher and an owned filesystem walker. It has no tinyglobby or fdir dependency; Vite still uses its own tinyglobby/fdir traversal, with their matcher import redirected here. Source under the Godseye integration is canonical so it is available to that Container's build context. `prepare.mjs` copies it inside `.upstream/.basyrix/vendor` so local module links survive the final image copy.

`node scripts/check-owned-dependencies.mjs` checks every lockfile for registry picomatch copies and verifies local package identity and dependency-free metadata. The ordinary registry audit remains enforced at every severity, with no advisory exclusions. Run the matcher test, marketing compatibility test, and affected builds before updating it.
