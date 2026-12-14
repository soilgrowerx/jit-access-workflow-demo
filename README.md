# Deterministic JIT Access Workflow Engine

Zero-runtime-dependency TypeScript reference implementation demonstrating strict separation between **schema validation**, **deterministic RBAC policy enforcement (`403`)**, **multi-tier human approval gates**, **TTL-bounded provisioning**, **automatic expiry revocation**, and **JSONL audit logging**.

**Interactive Playground (GitHub Pages):** `https://soilgrowerx.github.io/jit-access-workflow-demo/`

## Architecture Boundary

```text
  Access Request
        |
        v
  [1. Schema Validation] -------- invalid email / justification / TTL ---> REJECTED
        |
        v
  [2. Deterministic RBAC] ------- contractor -> prod / break-glass ------> DENIED (403)
        |
        v
  [3. Human Approval Gates] <---- blocks self-approval & duplicate tier
        |                         requires manager (standard) or
        |                         manager + security (break-glass, max 60m)
        v
  [4. TTL Provisioning] --------> Active entitlement + expiresAtMs
        |
        v
  [5. TTL Sweeper] -------------> EXPIRED_REVOKED + JSONL audit trail
```

Why this pattern matters for enterprise IT automation: an LLM or intake agent can parse user intent into a request payload, while hard RBAC rules, separation-of-duties checks, and time-bounded execution remain purely deterministic code that cannot be talked past.

## Quickstart

```bash
npm install
npm test
npm run demo
```

## Sample Demo Output (`npm run demo`)

```text
=== Deterministic JIT Access Workflow Demo ===

1) Schema validation gate (malformed payload)
   Result: {
  ok: false,
  errors: [
    'requesterEmail must be a valid email address',
    'justification must be at least 10 characters',
    'requestedMinutes must be between 5 and 480'
  ]
}

2) Deterministic RBAC denial (contractor -> break-glass production)
   State=DENIED HTTP=403 Reason="Contractors cannot request production or break-glass IAM entitlements"

3) Break-glass Okta request (dual manager + security gate, 60m TTL cap)
   Submitted: state=AWAITING_APPROVAL cappedTtl=60m required=manager+security
   Self-approval attempt: ok=false reason="Self-approval is prohibited by separation-of-duties policy"
   Manager approval: ok=true
   Execute before security sign-off: ok=false reason="Missing required approval gates: security"
   Security approval: ok=true
   Execute after dual gate: ok=true activeGrants=1

4) Clock advance (+61m) -> deterministic TTL sweeper
   Revoked=["req-103"] activeGrants=0
```

## Project Layout

* `src/schema.ts`: Input validation (`requestId`, `requesterEmail`, `requesterRole`, `targetSystem`, `justification`, `requestedMinutes` within `5..480`).
* `src/policy.ts`: Deterministic `403` RBAC rules and approval tier assignment (`manager` vs `manager` + `security` for break-glass targets).
* `src/jit_executor.ts`: Gate-enforced state machine (`DENIED`, `AWAITING_APPROVAL`, `PROVISIONED`, `EXPIRED_REVOKED`), self-approval and duplicate-approver blocks, TTL sweeper, and `auditJsonl()`.
* `src/demo_cli.ts`: Runnable 4-scenario CLI walkthrough (`npm run demo`).
* `tests/jit_workflow.test.ts`: Node built-in test suite (`node:test`) covering schema rejection, `403` denial, standard gate, dual break-glass gate, separation of duties, TTL revocation, and JSONL output.
* `docs/index.html` + `docs/engine/`: Browser workbench compiled directly from `src/*.ts` (`npm run build:pages`) for zero-backend GitHub Pages hosting.
