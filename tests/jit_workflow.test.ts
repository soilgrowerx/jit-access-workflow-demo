import test from 'node:test';
import assert from 'node:assert/strict';
import { validateAccessRequest } from '../src/schema.js';
import { evaluateAccessPolicy } from '../src/policy.js';
import { JitWorkflowExecutor } from '../src/jit_executor.js';

test('rejects malformed requests missing valid email, justification, or TTL bounds', () => {
  const res = validateAccessRequest({
    requestId: 'req-001',
    requesterEmail: 'not-an-email',
    targetSystem: 'okta-prod-admin',
    justification: 'short',
    requestedMinutes: 9999,
  });
  assert.equal(res.ok, false);
  if (!res.ok) {
    assert.ok(res.errors.length >= 3);
  }
});

test('enforces deterministic 403 RBAC denial for contractors on production or break-glass roles', () => {
  const parsed = validateAccessRequest({
    requestId: 'req-002',
    requesterEmail: 'contractor@partner.org',
    requesterRole: 'contractor',
    targetSystem: 'okta-prod-admin',
    justification: 'Need super-admin access for quarterly billing audit',
    requestedMinutes: 60,
  });
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;

  const decision = evaluateAccessPolicy(parsed.value);
  assert.equal(decision.status, 'DENIED');
  assert.equal(decision.httpCode, 403);

  const exec = new JitWorkflowExecutor();
  const record = exec.submit(parsed.value);
  assert.equal(record.state, 'DENIED');
  assert.equal(exec.activeGrants().length, 0);
});

test('enforces manager gate for standard prod read-only access and auto-revokes on expiry', () => {
  let clockMs = Date.parse('2026-12-14T18:00:00Z');
  const exec = new JitWorkflowExecutor(() => clockMs);

  const req = validateAccessRequest({
    requestId: 'req-003',
    requesterEmail: 'sre@company.com',
    requesterRole: 'employee',
    targetSystem: 'aws-prod-readonly',
    justification: 'Investigate elevated 502 latency on checkout ingress',
    requestedMinutes: 30,
  });
  assert.equal(req.ok, true);
  if (!req.ok) return;

  const submitted = exec.submit(req.value);
  assert.equal(submitted.state, 'AWAITING_APPROVAL');
  assert.deepEqual(submitted.decision.requiredApprovers, ['manager']);

  const blocked = exec.executeApproved('req-003');
  assert.equal(blocked.ok, false);

  const mgr = exec.approve('req-003', 'manager@company.com', 'manager');
  assert.equal(mgr.ok, true);

  const granted = exec.executeApproved('req-003');
  assert.equal(granted.ok, true);
  assert.equal(exec.activeGrants().length, 1);

  clockMs += 31 * 60 * 1000;
  const revoked = exec.sweepExpired();
  assert.deepEqual(revoked, ['req-003']);
  assert.equal(exec.activeGrants().length, 0);
});

test('enforces dual manager + security gates, blocks self-approval, caps TTL at 60m, and emits JSONL', () => {
  let clockMs = Date.parse('2026-12-14T19:00:00Z');
  const streamed: string[] = [];
  const exec = new JitWorkflowExecutor({
    nowMs: () => clockMs,
    onAuditEvent: (line) => streamed.push(line),
  });

  const req = validateAccessRequest({
    requestId: 'req-004',
    requesterEmail: 'oncall@company.com',
    requesterRole: 'employee',
    targetSystem: 'okta-prod-admin',
    justification: 'Emergency SSO IdP certificate rotation during outage',
    requestedMinutes: 180,
  });
  assert.equal(req.ok, true);
  if (!req.ok) return;

  const submitted = exec.submit(req.value);
  assert.equal(submitted.decision.maxMinutes, 60);
  assert.deepEqual(submitted.decision.requiredApprovers, ['manager', 'security']);

  const selfApproval = exec.approve('req-004', 'oncall@company.com', 'manager');
  assert.equal(selfApproval.ok, false);

  assert.equal(exec.approve('req-004', 'manager@company.com', 'manager').ok, true);

  const reuseApprover = exec.approve('req-004', 'manager@company.com', 'security');
  assert.equal(reuseApprover.ok, false);

  const partial = exec.executeApproved('req-004');
  assert.equal(partial.ok, false);
  assert.match(partial.reason, /security/);

  assert.equal(exec.approve('req-004', 'secops@company.com', 'security').ok, true);
  assert.equal(exec.executeApproved('req-004').ok, true);

  clockMs += 60 * 60 * 1000;
  assert.deepEqual(exec.sweepExpired(), ['req-004']);

  const jsonlLines = exec.auditJsonl().split('\n');
  assert.equal(jsonlLines.length, streamed.length);
  const parsedActions = jsonlLines.map((line) => (JSON.parse(line) as { action: string }).action);
  assert.deepEqual(parsedActions, [
    'SUBMITTED',
    'APPROVAL_BLOCKED',
    'APPROVED',
    'APPROVAL_BLOCKED',
    'APPROVED',
    'PROVISIONED',
    'EXPIRED_REVOKED',
  ]);
});
