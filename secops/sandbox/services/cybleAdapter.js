function normalizeCybleAlert(alert) {
  const tags = Array.isArray(alert.tags) ? alert.tags : [];
  const indicators = Array.isArray(alert.indicators) ? alert.indicators : [];
  const hashIndicator = indicators.find((x) => x.type === 'sha256' && x.value);

  return {
    sampleName: alert.title || `cyble-alert-${alert.id || 'unknown'}`,
    source: 'cyble',
    sha256: hashIndicator ? hashIndicator.value : 'unknown',
    notes: [
      `Cyble alert id: ${alert.id || 'n/a'}`,
      `Category: ${alert.category || 'unknown'}`,
      `Severity: ${alert.severity || 'unknown'}`,
      `Tags: ${tags.join(', ')}`
    ].join(' | ')
  };
}

function normalizeCybleBatch(payload) {
  const alerts = Array.isArray(payload?.alerts) ? payload.alerts : [];
  return alerts.map(normalizeCybleAlert);
}

module.exports = {
  normalizeCybleBatch
};
