import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decisionPipeline, isDecisionEvent } from '../src/algorithms/decisionEvents';
import type { PipelineEvent } from '../src/api/types';

test('the dashboard distinguishes recording, verification, uncertainty and a confirmed outcome', () => {
  const cases: [PipelineEvent, string, string][] = [
    [{ type: 'decision_recorded' }, 'pending', 'pending'],
    [{ type: 'decision_recorded', proofStatus: 'failed' }, 'failed', 'pending'],
    [{ type: 'decision_verified' }, 'complete', 'pending'],
    [{ type: 'execution_unresolved' }, 'complete', 'unresolved'],
    [{ type: 'decision_completed', proofStatus: 'verified', executionStatus: 'success' }, 'complete', 'complete'],
    [{ type: 'decision_completed', proofStatus: 'verified', executionStatus: 'failed' }, 'complete', 'failed'],
  ];
  for (const [event, verify, execute] of cases) {
    assert.ok(isDecisionEvent(event));
    const result = decisionPipeline({ ...event, decisionId: 'current' });
    assert.equal(result.decisionId, 'current');
    assert.equal(result.stages.find(s => s.stage === 'verify')?.status, verify);
    assert.equal(result.stages.find(s => s.stage === 'execute')?.status, execute);
  }
  assert.ok(!isDecisionEvent({ type: 'alert_raised' }));
});
