import type { AccessRequest } from './schema.js';
import { evaluateAccessPolicy, type ApproverTier, type PolicyDecision } from './policy.js';

export type WorkflowState = 'DENIED' | 'AWAITING_APPROVAL' | 'PROVISIONED' | 'EXPIRED_REVOKED';

export interface AuditEvent {
  atIso: string;
  requestId: string;
  action: 'SUBMITTED' | 'DENIED' | 'APPROVAL_BLOCKED' | 'APPROVED' | 'PROVISIONED' | 'EXPIRED_REVOKED';
  actor: string;
  detail: string;
}

export interface ApprovalEntry {
  tier: ApproverTier;
  approverEmail: string;
  approvedAtIso: string;
}

export interface GrantRecord {
  request: AccessRequest;
  decision: PolicyDecision;
  state: WorkflowState;
  approvals: ApprovalEntry[];
  expiresAtMs: number | null;
}

export interface ExecutorOptions {
  nowMs?: () => number;
  onAuditEvent?: (jsonlLine: string, event: AuditEvent) => void;
}

export class JitWorkflowExecutor {
  private readonly records = new Map<string, GrantRecord>();
  private readonly events: AuditEvent[] = [];
  private readonly nowMs: () => number;
  private readonly onAuditEvent?: (jsonlLine: string, event: AuditEvent) => void;

  constructor(options: ExecutorOptions | (() => number) = {}) {
    if (typeof options === 'function') {
      this.nowMs = options;
    } else {
      this.nowMs = options.nowMs ?? (() => Date.now());
      this.onAuditEvent = options.onAuditEvent;
    }
  }

  private log(requestId: string, action: AuditEvent['action'], actor: string, detail: string): void {
    const event: AuditEvent = {
      atIso: new Date(this.nowMs()).toISOString(),
      requestId,
      action,
      actor,
      detail,
    };
    this.events.push(event);
    if (this.onAuditEvent) {
      this.onAuditEvent(JSON.stringify(event), event);
    }
  }

  submit(req: AccessRequest): GrantRecord {
    const decision = evaluateAccessPolicy(req);
    if (decision.status === 'DENIED') {
      const denied: GrantRecord = {
        request: req,
        decision,
        state: 'DENIED',
        approvals: [],
        expiresAtMs: null,
      };
      this.records.set(req.requestId, denied);
      this.log(req.requestId, 'DENIED', 'policy-engine', `${decision.httpCode}: ${decision.reason}`);
      return denied;
    }

    const rec: GrantRecord = {
      request: req,
      decision,
      state: 'AWAITING_APPROVAL',
      approvals: [],
      expiresAtMs: null,
    };
    this.records.set(req.requestId, rec);
    this.log(
      req.requestId,
      'SUBMITTED',
      req.requesterEmail,
      `target=${req.targetSystem} ttl=${decision.maxMinutes}m required=${decision.requiredApprovers.join('+')}`,
    );
    return rec;
  }

  approve(
    requestId: string,
    approverEmail: string,
    tier?: ApproverTier,
  ): { ok: boolean; reason: string } {
    const rec = this.records.get(requestId);
    if (!rec) return { ok: false, reason: 'Unknown requestId' };
    if (rec.state !== 'AWAITING_APPROVAL') {
      return { ok: false, reason: `Cannot approve request in state ${rec.state}` };
    }

    const normalizedApprover = approverEmail.trim().toLowerCase();
    if (!normalizedApprover) {
      return { ok: false, reason: 'approverEmail is required' };
    }

    if (normalizedApprover === rec.request.requesterEmail.trim().toLowerCase()) {
      const reason = 'Self-approval is prohibited by separation-of-duties policy';
      this.log(requestId, 'APPROVAL_BLOCKED', approverEmail, reason);
      return { ok: false, reason };
    }

    const targetTier: ApproverTier | undefined =
      tier ?? rec.decision.requiredApprovers.find((t) => !rec.approvals.some((a) => a.tier === t));

    if (!targetTier || !rec.decision.requiredApprovers.includes(targetTier)) {
      return { ok: false, reason: `Tier ${tier ?? 'none'} is not required for this request` };
    }

    if (rec.approvals.some((a) => a.tier === targetTier)) {
      return { ok: false, reason: `Tier ${targetTier} already approved` };
    }

    if (rec.approvals.some((a) => a.approverEmail.toLowerCase() === normalizedApprover)) {
      const reason = 'Distinct human approvers are required across tiers';
      this.log(requestId, 'APPROVAL_BLOCKED', approverEmail, reason);
      return { ok: false, reason };
    }

    rec.approvals.push({
      tier: targetTier,
      approverEmail,
      approvedAtIso: new Date(this.nowMs()).toISOString(),
    });
    this.log(
      requestId,
      'APPROVED',
      approverEmail,
      `tier=${targetTier} progress=${rec.approvals.length}/${rec.decision.requiredApprovers.length}`,
    );
    return { ok: true, reason: `Approved tier ${targetTier}` };
  }

  missingApprovers(requestId: string): ApproverTier[] {
    const rec = this.records.get(requestId);
    if (!rec) return [];
    const satisfied = new Set(rec.approvals.map((a) => a.tier));
    return rec.decision.requiredApprovers.filter((t) => !satisfied.has(t));
  }

  executeApproved(requestId: string): { ok: boolean; reason: string } {
    const rec = this.records.get(requestId);
    if (!rec) return { ok: false, reason: 'Unknown requestId' };
    if (rec.state !== 'AWAITING_APPROVAL') return { ok: false, reason: `Invalid state ${rec.state}` };

    const missing = this.missingApprovers(requestId);
    if (missing.length > 0) {
      return { ok: false, reason: `Missing required approval gates: ${missing.join(', ')}` };
    }

    rec.state = 'PROVISIONED';
    rec.expiresAtMs = this.nowMs() + rec.decision.maxMinutes * 60 * 1000;
    this.log(
      requestId,
      'PROVISIONED',
      'okta-scim-connector',
      `Granted ${rec.request.targetSystem} for ${rec.decision.maxMinutes}m`,
    );
    return { ok: true, reason: 'Provisioned' };
  }

  sweepExpired(): string[] {
    const now = this.nowMs();
    const revoked: string[] = [];
    for (const rec of this.records.values()) {
      if (rec.state === 'PROVISIONED' && rec.expiresAtMs !== null && now >= rec.expiresAtMs) {
        rec.state = 'EXPIRED_REVOKED';
        this.log(rec.request.requestId, 'EXPIRED_REVOKED', 'ttl-sweeper', `Revoked ${rec.request.targetSystem}`);
        revoked.push(rec.request.requestId);
      }
    }
    return revoked;
  }

  getRecord(requestId: string): GrantRecord | undefined {
    return this.records.get(requestId);
  }

  allRecords(): GrantRecord[] {
    return [...this.records.values()];
  }

  activeGrants(): GrantRecord[] {
    return [...this.records.values()].filter((r) => r.state === 'PROVISIONED');
  }

  auditLog(): AuditEvent[] {
    return [...this.events];
  }

  auditJsonl(): string {
    return this.events.map((ev) => JSON.stringify(ev)).join('\n');
  }
}
