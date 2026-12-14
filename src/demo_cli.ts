import { validateAccessRequest } from './schema.js';
import { JitWorkflowExecutor } from './jit_executor.js';

let clockMs = Date.parse('2026-12-14T15:00:00Z');
const exec = new JitWorkflowExecutor({
  nowMs: () => clockMs,
});

console.log('=== Deterministic JIT Access Workflow Demo ===\n');

console.log('1) Schema validation gate (malformed payload)');
const bad = validateAccessRequest({
  requestId: 'req-101',
  requesterEmail: 'invalid-email',
  requesterRole: 'employee',
  targetSystem: 'okta-prod-admin',
  justification: 'short',
  requestedMinutes: 900,
});
console.log('   Result:', bad);

console.log('\n2) Deterministic RBAC denial (contractor -> break-glass production)');
const contractor = validateAccessRequest({
  requestId: 'req-102',
  requesterEmail: 'contractor@partner.org',
  requesterRole: 'contractor',
  targetSystem: 'okta-prod-admin',
  justification: 'Temporary billing schema verification in production',
  requestedMinutes: 30,
});
if (contractor.ok) {
  const denied = exec.submit(contractor.value);
  console.log(`   State=${denied.state} HTTP=${denied.decision.httpCode} Reason="${denied.decision.reason}"`);
}

console.log('\n3) Break-glass Okta request (dual manager + security gate, 60m TTL cap)');
const breakGlass = validateAccessRequest({
  requestId: 'req-103',
  requesterEmail: 'oncall.sre@company.com',
  requesterRole: 'employee',
  targetSystem: 'okta-prod-admin',
  justification: 'Mitigate SAML assertion outage on primary SSO tenant',
  requestedMinutes: 120,
});
if (breakGlass.ok) {
  const submitted = exec.submit(breakGlass.value);
  console.log(
    `   Submitted: state=${submitted.state} cappedTtl=${submitted.decision.maxMinutes}m required=${submitted.decision.requiredApprovers.join('+')}`,
  );

  const selfAttempt = exec.approve('req-103', 'oncall.sre@company.com', 'manager');
  console.log(`   Self-approval attempt: ok=${selfAttempt.ok} reason="${selfAttempt.reason}"`);

  const mgrApprove = exec.approve('req-103', 'eng.manager@company.com', 'manager');
  console.log(`   Manager approval: ok=${mgrApprove.ok}`);

  const partialExec = exec.executeApproved('req-103');
  console.log(`   Execute before security sign-off: ok=${partialExec.ok} reason="${partialExec.reason}"`);

  const secApprove = exec.approve('req-103', 'sec.lead@company.com', 'security');
  console.log(`   Security approval: ok=${secApprove.ok}`);

  const granted = exec.executeApproved('req-103');
  console.log(`   Execute after dual gate: ok=${granted.ok} activeGrants=${exec.activeGrants().length}`);
}

console.log('\n4) Clock advance (+61m) -> deterministic TTL sweeper');
clockMs += 61 * 60 * 1000;
const revoked = exec.sweepExpired();
console.log(`   Revoked=${JSON.stringify(revoked)} activeGrants=${exec.activeGrants().length}`);

console.log('\n=== JSONL Audit Trail ===');
console.log(exec.auditJsonl());
