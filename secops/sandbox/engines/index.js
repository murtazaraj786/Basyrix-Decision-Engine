'use strict';

const LocalMockEngine = require('./localMockEngine');
const LookylooEngine = require('./lookylooEngine');
const AssemblylineEngine = require('./assemblylineEngine');
const CapeEngine = require('./capeEngine');

/**
 * Engine registry — singleton map of engine name -> engine instance.
 *
 * Engines are instantiated once at first access. Constructors do not
 * make network calls; configuration is read lazily from process.env
 * inside each method, so env var changes are reflected at call time.
 */
let _registry = null;

function _buildRegistry() {
  return {
    localMockEngine: new LocalMockEngine(),
    lookyloo: new LookylooEngine(),
    assemblyline: new AssemblylineEngine(),
    cape: new CapeEngine()
  };
}

function _getRegistry() {
  if (!_registry) {
    _registry = _buildRegistry();
  }
  return _registry;
}

/**
 * Return an engine by name. Falls back to localMockEngine for unknown names.
 *
 * @param {string} name
 * @returns {import('./baseEngine')}
 */
function getEngine(name) {
  const registry = _getRegistry();
  return registry[name] || registry.localMockEngine;
}

/**
 * List registered engine names.
 *
 * @returns {string[]}
 */
function listEngines() {
  return Object.keys(_getRegistry());
}

/**
 * Reset the registry. Intended for testing only.
 * @private
 */
function _resetRegistry() {
  _registry = null;
}

module.exports = { getEngine, listEngines, _resetRegistry };
