export const BREAK_GLASS_TARGETS = new Set([
    'okta-prod-admin',
    'aws-root-breakglass',
    'entra-global-admin',
]);
export function evaluateAccessPolicy(req) {
    if (req.requesterRole === 'contractor' &&
        (BREAK_GLASS_TARGETS.has(req.targetSystem) || req.targetSystem.includes('prod'))) {
        return {
            status: 'DENIED',
            httpCode: 403,
            requiredApprovers: [],
            maxMinutes: 0,
            reason: 'Contractors cannot request production or break-glass IAM entitlements',
        };
    }
    if (BREAK_GLASS_TARGETS.has(req.targetSystem)) {
        return {
            status: 'ALLOWED_WITH_GATE',
            httpCode: 200,
            requiredApprovers: ['manager', 'security'],
            maxMinutes: Math.min(req.requestedMinutes, 60),
            reason: 'Break-glass access requires dual manager and security approval (max 60m)',
        };
    }
    return {
        status: 'ALLOWED_WITH_GATE',
        httpCode: 200,
        requiredApprovers: ['manager'],
        maxMinutes: Math.min(req.requestedMinutes, 240),
        reason: 'Standard JIT access requires manager approval before provisioning',
    };
}
