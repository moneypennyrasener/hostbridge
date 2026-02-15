/**
 * Audit Log Model
 * 
 * Tracks all impersonation events for security and compliance.
 */

const { v4: uuidv4 } = require('uuid');
const logger = require('../utils/logger');

const AUDIT_EVENTS = {
  IMPERSONATION_START: 'impersonation.start',
  IMPERSONATION_END: 'impersonation.end',
  IMPERSONATION_FAILED: 'impersonation.failed',
  ACTION_WHILE_IMPERSONATING: 'impersonation.action',
  NESTED_IMPERSONATION_ATTEMPT: 'impersonation.nested_attempt_blocked'
};

class AuditLog {
  constructor(data) {
    this.id = data.id || uuidv4();
    this.event = data.event;
    this.actorId = data.actorId;           // User performing the action (admin/support)
    this.targetId = data.targetId;         // User being impersonated (if applicable)
    this.sessionId = data.sessionId;       // Session identifier
    this.ipAddress = data.ipAddress;
    this.userAgent = data.userAgent;
    this.metadata = data.metadata || {};
    this.createdAt = data.createdAt || new Date();
    this.success = data.success !== false;
    this.errorMessage = data.errorMessage || null;
  }

  toJSON() {
    return {
      id: this.id,
      event: this.event,
      actorId: this.actorId,
      targetId: this.targetId,
      sessionId: this.sessionId,
      ipAddress: this.ipAddress,
      userAgent: this.userAgent,
      metadata: this.metadata,
      createdAt: this.createdAt,
      success: this.success,
      errorMessage: this.errorMessage
    };
  }
}

// In-memory storage - replace with database in production
const auditLogs = [];
const MAX_LOGS_IN_MEMORY = 10000;

class AuditLogRepository {
  static async create(data) {
    const log = new AuditLog(data);
    auditLogs.unshift(log);
    
    // Prevent memory bloat
    if (auditLogs.length > MAX_LOGS_IN_MEMORY) {
      auditLogs.pop();
    }

    // Also log to Winston
    logger.info('Audit Event', {
      auditEvent: log.event,
      actorId: log.actorId,
      targetId: log.targetId,
      success: log.success,
      errorMessage: log.errorMessage
    });

    return log;
  }

  static async findByActor(actorId, limit = 100) {
    return auditLogs
      .filter(log => log.actorId === actorId)
      .slice(0, limit);
  }

  static async findByTarget(targetId, limit = 100) {
    return auditLogs
      .filter(log => log.targetId === targetId)
      .slice(0, limit);
  }

  static async findRecent(limit = 100) {
    return auditLogs.slice(0, limit);
  }

  static async findImpersonationSessions(actorId) {
    return auditLogs.filter(log => 
      log.actorId === actorId && 
      (log.event === AUDIT_EVENTS.IMPERSONATION_START || 
       log.event === AUDIT_EVENTS.IMPERSONATION_END)
    );
  }

  static async getActiveImpersonation(actorId) {
    const sessions = await this.findImpersonationSessions(actorId);
    
    // Look for a start event without a corresponding end event
    const activeSessions = [];
    for (const log of sessions) {
      if (log.event === AUDIT_EVENTS.IMPERSONATION_START) {
        activeSessions.push(log);
      } else if (log.event === AUDIT_EVENTS.IMPERSONATION_END && activeSessions.length > 0) {
        activeSessions.pop();
      }
    }
    
    return activeSessions.length > 0 ? activeSessions[activeSessions.length - 1] : null;
  }
}

module.exports = { 
  AuditLog, 
  AuditLogRepository, 
  AUDIT_EVENTS 
};
