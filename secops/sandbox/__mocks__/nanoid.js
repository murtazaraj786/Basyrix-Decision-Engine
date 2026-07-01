'use strict';

// CJS shim for nanoid (v5 is ESM-only; Jest runs in CJS mode).
// Uses Node's built-in crypto — no external dependencies.
const { randomBytes } = require('crypto');

function nanoid(size = 21) {
  return randomBytes(size).toString('base64url').slice(0, size);
}

module.exports = { nanoid };
