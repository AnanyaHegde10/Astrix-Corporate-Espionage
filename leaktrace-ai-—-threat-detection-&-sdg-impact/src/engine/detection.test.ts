import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DetectionEngine,
  SAMPLE_TELEMETRY_EVENTS,
} from './index';
import {
  analyzePhishingEmail,
  PHISHING_DEMO_PRESETS,
} from './phishingDetector';

test('Checkpoint 1: DetectionEngine scores EVT-9012 as 100 High Risk with 2 rules', () => {
  const engine = new DetectionEngine();
  const results = engine.evaluateBatch(SAMPLE_TELEMETRY_EVENTS);
  const summary = engine.summarize(results);

  assert.equal(summary.totalEventsScanned, 15);
  assert.equal(summary.highRiskCount, 6);
  assert.equal(summary.mediumRiskCount, 5);
  assert.equal(summary.lowRiskCount, 4);

  const evt9012 = results.find((r) => r.eventId === 'EVT-9012');
  assert.ok(evt9012);
  assert.equal(evt9012.riskScore, 100);
  assert.equal(evt9012.riskLevel, 'High Risk');
  assert.equal(evt9012.matchedRules.length, 2);
  assert.ok(evt9012.suggestedAction.length > 0);
});

test('Checkpoint 2: Phishing detector flags lookalike sender, urgency, credentials, and shortened URL as HIGH', () => {
  const result = analyzePhishingEmail(PHISHING_DEMO_PRESETS[0].input);
  assert.equal(result.riskLevel, 'HIGH');
  assert.ok(result.riskScore >= 70 && result.riskScore <= 100);
  assert.ok(result.findings.some((f) => f.category === 'Suspicious Sender'));
  assert.ok(result.findings.some((f) => f.category === 'Suspicious Message'));
  assert.ok(result.findings.some((f) => f.category === 'Suspicious Links'));
});

test('Checkpoint 2: Phishing detector classifies legitimate internal email as LOW', () => {
  const result = analyzePhishingEmail(PHISHING_DEMO_PRESETS[3].input);
  assert.equal(result.riskLevel, 'LOW');
  assert.ok(result.riskScore < 35);
  assert.equal(result.findings.length, 0);
});

test('Checkpoint 2: Phishing detector spots display-name vs webmail mismatch and raw IP link', () => {
  const result = analyzePhishingEmail(PHISHING_DEMO_PRESETS[1].input);
  assert.equal(result.riskLevel, 'HIGH');
  assert.ok(result.findings.some((f) => f.id === 'SND-02'));
  assert.ok(result.findings.some((f) => f.id === 'LNK-03'));
});
