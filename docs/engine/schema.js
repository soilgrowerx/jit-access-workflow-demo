const ALLOWED_ROLES = new Set(['employee', 'contractor', 'admin']);
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
export function validateAccessRequest(raw) {
    const errors = [];
    if (!raw || typeof raw !== 'object') {
        return { ok: false, errors: ['Payload must be an object'] };
    }
    const obj = raw;
    const requestId = typeof obj.requestId === 'string' ? obj.requestId.trim() : '';
    if (!requestId)
        errors.push('requestId is required');
    const requesterEmail = typeof obj.requesterEmail === 'string' ? obj.requesterEmail.trim() : '';
    if (!EMAIL_RE.test(requesterEmail))
        errors.push('requesterEmail must be a valid email address');
    const requesterRole = (typeof obj.requesterRole === 'string' ? obj.requesterRole : 'employee');
    if (!ALLOWED_ROLES.has(requesterRole))
        errors.push('requesterRole must be employee, contractor, or admin');
    const targetSystem = typeof obj.targetSystem === 'string' ? obj.targetSystem.trim() : '';
    if (!targetSystem)
        errors.push('targetSystem is required');
    const justification = typeof obj.justification === 'string' ? obj.justification.trim() : '';
    if (justification.length < 10)
        errors.push('justification must be at least 10 characters');
    const requestedMinutes = typeof obj.requestedMinutes === 'number' ? obj.requestedMinutes : NaN;
    if (!Number.isFinite(requestedMinutes) || requestedMinutes < 5 || requestedMinutes > 480) {
        errors.push('requestedMinutes must be between 5 and 480');
    }
    if (errors.length > 0)
        return { ok: false, errors };
    return {
        ok: true,
        value: {
            requestId,
            requesterEmail,
            requesterRole,
            targetSystem,
            justification,
            requestedMinutes,
        },
    };
}
