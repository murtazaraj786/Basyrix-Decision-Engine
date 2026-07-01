function scoreSubmission(submission) {
  const text = `${submission.sampleName} ${submission.notes}`.toLowerCase();
  let score = 25;

  if (submission.sha256 && submission.sha256.length >= 40) {
    score += 10;
  }
  if (text.includes('powershell') || text.includes('macro')) {
    score += 25;
  }
  if (text.includes('credential') || text.includes('ransom')) {
    score += 30;
  }
  if (text.includes('test') || text.includes('simulation')) {
    score -= 10;
  }

  return Math.max(1, Math.min(99, score));
}

function buildIocs(submission) {
  const iocs = [];
  if (submission.sha256 && submission.sha256 !== 'unknown') {
    iocs.push({ type: 'sha256', value: submission.sha256 });
  }
  iocs.push({ type: 'host', value: 'simulated-c2.example' });
  iocs.push({ type: 'ip', value: '203.0.113.20' });
  return iocs;
}

module.exports = {
  scoreSubmission,
  buildIocs
};
