import type { LivePipelineState, PipelineEvent, StageStatus } from '../api/types';

export function isDecisionEvent(event: PipelineEvent): boolean {
  return event.type === 'decision_completed' || event.type === 'decision_recorded'
    || event.type === 'decision_verified' || event.type === 'execution_unresolved';
}

export function decisionPipeline(event: PipelineEvent): LivePipelineState {
  const unresolved = event.type === 'execution_unresolved' || event.executionStatus === 'unresolved';
  const verified = event.type === 'decision_verified' || unresolved;
  const proof = event.proofStatus ?? (verified ? 'verified' : 'pending');
  const verify: StageStatus = proof === 'verified' ? 'complete' : proof === 'failed' ? 'failed' : 'pending';
  const execute: StageStatus = unresolved ? 'unresolved'
    : verify !== 'complete' ? 'pending'
    : event.executionStatus === 'failed' ? 'failed'
    : event.executionStatus === 'success' ? 'complete' : 'pending';

  return {
    decisionId: event.decisionId,
    policyHash: event.policyHash,
    stateHash: event.stateHash,
    candidateCount: event.candidateCount,
    stages: [
      { stage: 'state', status: 'complete' },
      { stage: 'propose', status: 'complete' },
      { stage: 'evaluate', status: 'complete' },
      { stage: 'select', status: 'complete' },
      { stage: 'token', status: 'complete' },
      { stage: 'attest', status: verify === 'pending' ? 'pending' : 'complete' },
      { stage: 'verify', status: verify },
      { stage: 'execute', status: execute },
    ],
    startedAt: Date.now(),
  };
}
