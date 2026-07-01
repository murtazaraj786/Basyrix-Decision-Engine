const fs = require('fs');
const path = require('path');

function getDefaultStorePath() {
  if (process.platform !== 'win32' && fs.existsSync('/home')) {
    return '/home/data/soc-triage/submissions.json';
  }
  return path.join(process.cwd(), 'data', 'submissions.json');
}

function getStorePath() {
  const configured = process.env.SUBMISSIONS_DB_PATH || '';
  if (configured) {
    // Accept the configured path but use .json extension if .db was given
    return configured.replace(/\.db$/, '.json');
  }
  return getDefaultStorePath();
}

function ensureParentDirectory(filePath) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
}

function readStore(storePath) {
  try {
    return JSON.parse(fs.readFileSync(storePath, 'utf8'));
  } catch {
    return {};
  }
}

function writeStore(storePath, data) {
  const tmp = storePath + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(data), 'utf8');
  fs.renameSync(tmp, storePath);
}

class SubmissionStore {
  constructor() {
    this.storePath = getStorePath();
    ensureParentDirectory(this.storePath);
    this.ready = Promise.resolve();
  }

  async upsert(record) {
    await this.ready;
    const persisted = { ...record };
    delete persisted.fileBuffer;
    const data = readStore(this.storePath);
    data[persisted.id] = persisted;
    writeStore(this.storePath, data);
    return persisted;
  }

  async getById(id) {
    await this.ready;
    const data = readStore(this.storePath);
    return data[id] || null;
  }

  async list() {
    await this.ready;
    const data = readStore(this.storePath);
    return Object.values(data).sort((a, b) =>
      (b.createdUtc || '').localeCompare(a.createdUtc || '')
    );
  }
}

module.exports = {
  SubmissionStore
};
