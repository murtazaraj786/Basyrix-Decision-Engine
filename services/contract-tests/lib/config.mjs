// Derives throwaway wrangler configs from a service's real wrangler.toml, so the contract suite
// always runs with the compatibility date, flags and D1 bindings that actually deploy. Only what a
// local run has to change is changed: `main` becomes absolute (the derived file lives in a temp
// directory outside the repo), `[build]` and `[placement]` are dropped, and `[vars]` is replaced by
// the auth profile under test. Nothing derived is ever written inside the repository.
import { readFileSync, writeFileSync } from "node:fs";
import { parse, stringify } from "smol-toml";

export function readToml(path) {
  return parse(readFileSync(path, "utf8"));
}

/**
 * @param {string} sourceToml  the service's committed wrangler.toml
 * @param {string} outPath     where to write the derived config
 * @param {{ main: string, vars: Record<string,string>, databaseIds?: Record<string,string> }} options
 *   `databaseIds` maps a D1 binding name to a replacement database_id (a fixture database).
 */
export function deriveConfig(sourceToml, outPath, { main, vars, databaseIds = {} }) {
  const config = readToml(sourceToml);
  delete config.build;
  delete config.placement;
  config.main = main.replace(/\\/g, "/");
  config.vars = vars;
  config.d1_databases = (config.d1_databases ?? []).map((db) =>
    databaseIds[db.binding] ? { ...db, database_id: databaseIds[db.binding] } : db
  );
  writeFileSync(outPath, stringify(config));
  return outPath;
}

/** The parts of a wrangler config that must be identical between the TypeScript and Rust Workers. */
export function deployShape(tomlPath) {
  const config = readToml(tomlPath);
  return {
    compatibility_date: config.compatibility_date,
    compatibility_flags: config.compatibility_flags,
    d1_databases: (config.d1_databases ?? []).map(({ binding, database_name, database_id }) => ({ binding, database_name, database_id })),
    placement: config.placement,
    vars: config.vars,
  };
}
