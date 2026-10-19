import { build } from '../services/mail-api/node_modules/esbuild/lib/main.js';
import { readFileSync, writeFileSync } from 'node:fs';
const outfile = 'app/mail-crypto.js';
const result = await build({ entryPoints: ['services/mail-api/client/browser.mjs'], bundle: true,
  format: 'iife', globalName: 'BasyrixMailCrypto', target: ['es2022'], minify: true,
  legalComments: 'inline', write: false });
const output = result.outputFiles[0].text;
if (process.argv.includes('--check')) {
  if (readFileSync(outfile, 'utf8') !== output) throw new Error('Rebuild app/mail-crypto.js');
} else writeFileSync(outfile, output);
