import { evaluateAccessPolicy } from './policy.js';
export class JitWorkflowExecutor {
    records = new Map();
    events = [];
    nowMs;
    onAuditEvent;
    constructor(options = {}) {
        if (typeof options === 'function') {
            this.nowMs = options;
        }
        else {
            this.nowMs = options.nowMs ?? (() => Date.now());
            this.onAuditEvent = options.onAuditEvent;
        }
    }
    log(requestId, action, actor, detail) {
        const event = {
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
    submit(req) {
        const decision = evaluateAccessPolicy(req);
        if (decision.status === 'DENIED') {
            const denied = {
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
        const rec = {
            request: req,
            decision,
            state: 'AWAITING_APPROVAL',
            approvals: [],
            expiresAtMs: null,
        };
        this.records.set(req.requestId, rec);
        this.log(req.requestId, 'SUBMITTED', req.requesterEmail, `target=${req.targetSystem} ttl=${decision.maxMinutes}m required=${decision.requiredApprovers.join('+')}`);
        return rec;
    }
    approve(requestId, approverEmail, tier) {
        const rec = this.records.get(requestId);
        if (!rec)
            return { ok: false, reason: 'Unknown requestId' };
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
        const targetTier = tier ?? rec.decision.requiredApprovers.find((t) => !rec.approvals.some((a) => a.tier === t));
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
        this.log(requestId, 'APPROVED', approverEmail, `tier=${targetTier} progress=${rec.approvals.length}/${rec.decision.requiredApprovers.length}`);
        return { ok: true, reason: `Approved tier ${targetTier}` };
    }
    missingApprovers(requestId) {
        const rec = this.records.get(requestId);
        if (!rec)
            return [];
        const satisfied = new Set(rec.approvals.map((a) => a.tier));
        return rec.decision.requiredApprovers.filter((t) => !satisfied.has(t));
    }
    executeApproved(requestId) {
        const rec = this.records.get(requestId);
        if (!rec)
            return { ok: false, reason: 'Unknown requestId' };
        if (rec.state !== 'AWAITING_APPROVAL')
            return { ok: false, reason: `Invalid state ${rec.state}` };
        const missing = this.missingApprovers(requestId);
        if (missing.length > 0) {
            return { ok: false, reason: `Missing required approval gates: ${missing.join(', ')}` };
        }
        rec.state = 'PROVISIONED';
        rec.expiresAtMs = this.nowMs() + rec.decision.maxMinutes * 60 * 1000;
        this.log(requestId, 'PROVISIONED', 'okta-scim-connector', `Granted ${rec.request.targetSystem} for ${rec.decision.maxMinutes}m`);
        return { ok: true, reason: 'Provisioned' };
    }
    sweepExpired() {
        const now = this.nowMs();
        const revoked = [];
        for (const rec of this.records.values()) {
            if (rec.state === 'PROVISIONED' && rec.expiresAtMs !== null && now >= rec.expiresAtMs) {
                rec.state = 'EXPIRED_REVOKED';
                this.log(rec.request.requestId, 'EXPIRED_REVOKED', 'ttl-sweeper', `Revoked ${rec.request.targetSystem}`);
                revoked.push(rec.request.requestId);
            }
        }
        return revoked;
    }
    getRecord(requestId) {
        return this.records.get(requestId);
    }
    allRecords() {
        return [...this.records.values()];
    }
    activeGrants() {
        return [...this.records.values()].filter((r) => r.state === 'PROVISIONED');
    }
    auditLog() {
        return [...this.events];
    }
    auditJsonl() {
        return this.events.map((ev) => JSON.stringify(ev)).join('\n');
    }
}
