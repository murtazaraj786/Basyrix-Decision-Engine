function hashToScore(input) {
  let acc = 0;
  for (let i = 0; i < input.length; i += 1) {
    acc = (acc + input.charCodeAt(i) * (i + 3)) % 1000;
  }
  return acc;
}

function feedPulse(submission) {
  const seed = hashToScore(submission.sampleName + submission.sha256);
  return {
    source: 'pulse-feed',
    confidence: 40 + (seed % 60),
    tags: seed % 2 === 0 ? ['phishing', 'loader'] : ['credential-theft', 'powershell']
  };
}

function feedGraph(submission) {
  const seed = hashToScore(submission.source + submission.notes);
  return {
    source: 'graph-feed',
    confidence: 35 + (seed % 50),
    campaignHint: seed % 3 === 0 ? 'storm-amber' : 'night-slate',
    firstSeenDaysAgo: 1 + (seed % 30)
  };
}

function enrichSubmission(submission) {
  const pulse = feedPulse(submission);
  const graph = feedGraph(submission);

  const aggregateConfidence = Math.round((pulse.confidence + graph.confidence) / 2);
  const priority = aggregateConfidence >= 75 ? 'high' : aggregateConfidence >= 55 ? 'medium' : 'low';

  return {
    enrichedAtUtc: new Date().toISOString(),
    aggregateConfidence,
    priority,
    pulse,
    graph
  };
}

module.exports = {
  enrichSubmission
};
