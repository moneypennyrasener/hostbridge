/**
 * Impersonation Service
 * 
 * Core business logic for user impersonation.
 * 
 * Features:
 * - Start/end impersonation sessions
 * - Prevent nested impersonation
 * - Audit logging for all actions
 * - Session management
 */

const { v4: uuidv4 } = require('uuid');
const { User, UserRepository } = require('../models/User');
const { AuditLogRepository, AUDIT_EVENTS } = require('../models/AuditLog');
const logger = require('../utils/logger');

// In-memory session storage (use Redis in production)
const impersonationSessions = new Map();

class ImpersonationService {
  /**
   * Start an impersonation session
   * 
   * @param {Object} params
   * @param {User} params.adminUser - The admin/support user starting impersonation
   * @param {string} params.targetUserId - ID of user to impersonate
   * @param {Object} params.requestInfo - Request metadata (IP, user agent)
   * @returns {Object} Result with success flag, token, and user data
   */
  static async startImpersonation({ adminUser, targetUserId, requestInfo }) {
    try {
      // Check if adminUser is already impersonating someone (prevent nesting)
      if (adminUser.isCurrentlyImpersonating()) {
        await AuditLogRepository.create({
          event: AUDIT_EVENTS.NESTED_IMPERSONATION_ATTEMPT,
          actorId: adminUser.id,
          targetId: targetUserId,
          sessionId: requestInfo.sessionId,
          ipAddress: requestInfo.ipAddress,
          userAgent: requestInfo.userAgent,
          success: false,
          errorMessage: 'Nested impersonation attempt blocked',
          metadata: {
            currentImpersonation: adminUser.impersonatedBy
          }
        });

        return {
          success: false,
          error: 'You are already impersonating another user. End the current session first.',
          code: 'NESTED_IMPERSONATION_BLOCKED'
        };
      }

      // Verify adminUser has impersonation privileges
      if (!adminUser.canImpersonate()) {
        await AuditLogRepository.create({
          event: AUDIT_EVENTS.IMPERSONATION_FAILED,
          actorId: adminUser.id,
          targetId: targetUserId,
          sessionId: requestInfo.sessionId,
          ipAddress: requestInfo.ipAddress,
          userAgent: requestInfo.userAgent,
          success: false,
          errorMessage: 'User lacks impersonation privileges'
        });

        return {
          success: false,
          error: 'You do not have permission to impersonate users',
          code: 'IMPERSONATION_NOT_ALLOWED'
        };
      }

      // Find target user
      const targetUser = await UserRepository.findById(targetUserId);
      
      if (!targetUser) {
        await AuditLogRepository.create({
          event: AUDIT_EVENTS.IMPERSONATION_FAILED,
          actorId: adminUser.id,
          targetId: targetUserId,
          sessionId: requestInfo.sessionId,
          ipAddress: requestInfo.ipAddress,
          userAgent: requestInfo.userAgent,
          success: false,
          errorMessage: 'Target user not found'
        });

        return {
          success: false,
          error: 'Target user not found',
          code: 'USER_NOT_FOUND'
        };
      }

      if (!targetUser.isActive) {
        await AuditLogRepository.create({
          event: AUDIT_EVENTS.IMPERSONATION_FAILED,
          actorId: adminUser.id,
          targetId: targetUserId,
          sessionId: requestInfo.sessionId,
          ipAddress: requestInfo.ipAddress,
          userAgent: requestInfo.userAgent,
          success: false,
          errorMessage: 'Target user account is deactivated'
        });

        return {
          success: false,
          error: 'Target user account is deactivated',
          code: 'USER_DEACTIVATED'
        };
      }

      // Check if target can be impersonated by this admin
      if (!targetUser.canBeImpersonatedBy(adminUser)) {
        await AuditLogRepository.create({
          event: AUDIT_EVENTS.IMPERSONATION_FAILED,
          actorId: adminUser.id,
          targetId: targetUserId,
          sessionId: requestInfo.sessionId,
          ipAddress: requestInfo.ipAddress,
          userAgent: requestInfo.userAgent,
          success: false,
          errorMessage: `User ${adminUser.role} cannot impersonate user ${targetUser.role}`
        });

        return {
          success: false,
          error: 'You cannot impersonate this user type',
          code: 'IMPERSONATION_NOT_ALLOWED'
        };
      }

      // Generate session ID
      const sessionId = uuidv4();

      // Create impersonation session
      const session = {
        id: sessionId,
        adminUserId: adminUser.id,
        targetUserId: targetUser.id,
        startedAt: new Date(),
        ipAddress: requestInfo.ipAddress,
        userAgent: requestInfo.userAgent
      };

      // Store session
      impersonationSessions.set(sessionId, session);

      // Update target user with impersonation state
      targetUser.originalUserId = targetUser.id;
      targetUser.impersonatedBy = adminUser.id;
      await UserRepository.save(targetUser);

      // Log the impersonation start
      await AuditLogRepository.create({
        event: AUDIT_EVENTS.IMPERSONATION_START,
        actorId: adminUser.id,
        targetId: targetUserId,
        sessionId: sessionId,
        ipAddress: requestInfo.ipAddress,
        userAgent: requestInfo.userAgent,
        success: true,
        metadata: {
          adminRole: adminUser.role,
          targetRole: targetUser.role,
          targetEmail: targetUser.email
        }
      });

      logger.info(`Impersonation started: ${adminUser.email} -> ${targetUser.email}`, {
        adminId: adminUser.id,
        targetId: targetUser.id,
        sessionId
      });

      return {
        success: true,
        sessionId,
        user: targetUser.toJSON(),
        impersonation: {
          startedAt: session.startedAt,
          adminUserId: adminUser.id,
          adminUserName: adminUser.name
        }
      };

    } catch (error) {
      logger.error('Error starting impersonation:', error);
      
      await AuditLogRepository.create({
        event: AUDIT_EVENTS.IMPERSONATION_FAILED,
        actorId: adminUser.id,
        targetId: targetUserId,
        sessionId: requestInfo.sessionId,
        ipAddress: requestInfo.ipAddress,
        userAgent: requestInfo.userAgent,
        success: false,
        errorMessage: error.message
      });

      return {
        success: false,
        error: 'Failed to start impersonation session',
        code: 'INTERNAL_ERROR'
      };
    }
  }

  /**
   * End an impersonation session
   * 
   * @param {Object} params
   * @param {User} params.adminUser - The admin/support user ending impersonation
   * @param {string} params.sessionId - The impersonation session ID
   * @param {Object} params.requestInfo - Request metadata
   * @returns {Object} Result with success flag
   */
  static async endImpersonation({ adminUser, sessionId, requestInfo }) {
    try {
      const session = impersonationSessions.get(sessionId);

      if (!session) {
        return {
          success: false,
          error: 'Impersonation session not found',
          code: 'SESSION_NOT_FOUND'
        };
      }

      // Verify the admin user owns this session
      if (session.adminUserId !== adminUser.id) {
        await AuditLogRepository.create({
          event: AUDIT_EVENTS.IMPERSONATION_FAILED,
          actorId: adminUser.id,
          sessionId: sessionId,
          ipAddress: requestInfo.ipAddress,
          userAgent: requestInfo.userAgent,
          success: false,
          errorMessage: 'Attempted to end session owned by another user'
        });

        return {
          success: false,
          error: 'You do not own this impersonation session',
          code: 'SESSION_OWNERSHIP_MISMATCH'
        };
      }

      // Get target user and clear impersonation state
      const targetUser = await UserRepository.findById(session.targetUserId);
      if (targetUser) {
        targetUser.originalUserId = null;
        targetUser.impersonatedBy = null;
        await UserRepository.save(targetUser);
      }

      // Calculate session duration
      const endedAt = new Date();
      const duration = endedAt - session.startedAt;

      // Remove session
      impersonationSessions.delete(sessionId);

      // Log the impersonation end
      await AuditLogRepository.create({
        event: AUDIT_EVENTS.IMPERSONATION_END,
        actorId: adminUser.id,
        targetId: session.targetUserId,
        sessionId: sessionId,
        ipAddress: requestInfo.ipAddress,
        userAgent: requestInfo.userAgent,
        success: true,
        metadata: {
          startedAt: session.startedAt,
          endedAt: endedAt,
          durationMs: duration
        }
      });

      logger.info(`Impersonation ended: ${adminUser.id} -> ${session.targetUserId}`, {
        adminId: adminUser.id,
        targetId: session.targetUserId,
        sessionId,
        duration
      });

      return {
        success: true,
        data: {
          sessionId,
          startedAt: session.startedAt,
          endedAt: endedAt,
          durationMs: duration
        }
      };

    } catch (error) {
      logger.error('Error ending impersonation:', error);
      
      return {
        success: false,
        error: 'Failed to end impersonation session',
        code: 'INTERNAL_ERROR'
      };
    }
  }

  /**
   * Get the current impersonation status for a user
   * 
   * @param {User} user - The user to check
   * @returns {Object|null} Impersonation status or null
   */
  static async getImpersonationStatus(user) {
    if (!user.isCurrentlyImpersonating()) {
      return null;
    }

    // Find the active session
    for (const session of impersonationSessions.values()) {
      if (session.adminUserId === user.id) {
        const targetUser = await UserRepository.findById(session.targetUserId);
        const adminUser = await UserRepository.findById(session.adminUserId);
        
        return {
          isImpersonating: true,
          sessionId: session.id,
          startedAt: session.startedAt,
          targetUser: targetUser ? targetUser.toJSON() : null,
          adminUser: adminUser ? {
            id: adminUser.id,
            name: adminUser.name,
            email: adminUser.email
          } : null
        };
      }
    }

    return null;
  }

  /**
   * Get all active impersonation sessions (for admin monitoring)
   * 
   * @returns {Array} List of active sessions
   */
  static async getActiveSessions() {
    const sessions = [];
    
    for (const session of impersonationSessions.values()) {
      const adminUser = await UserRepository.findById(session.adminUserId);
      const targetUser = await UserRepository.findById(session.targetUserId);
      
      sessions.push({
        sessionId: session.id,
        startedAt: session.startedAt,
        durationMs: Date.now() - session.startedAt.getTime(),
        adminUser: adminUser ? {
          id: adminUser.id,
          name: adminUser.name,
          email: adminUser.email
        } : null,
        targetUser: targetUser ? {
          id: targetUser.id,
          name: targetUser.name,
          email: targetUser.email
        } : null
      });
    }

    return sessions;
  }

  /**
   * Cleanup old sessions (call periodically)
   */
  static async cleanupOldSessions(maxAgeHours = 24) {
    const maxAge = maxAgeHours * 60 * 60 * 1000;
    const now = Date.now();
    let cleaned = 0;

    for (const [sessionId, session] of impersonationSessions.entries()) {
      if (now - session.startedAt.getTime() > maxAge) {
        // Clear impersonation state from user
        const targetUser = await UserRepository.findById(session.targetUserId);
        if (targetUser) {
          targetUser.originalUserId = null;
          targetUser.impersonatedBy = null;
          await UserRepository.save(targetUser);
        }

        impersonationSessions.delete(sessionId);
        cleaned++;

        logger.warn(`Cleaned up stale impersonation session: ${sessionId}`);
      }
    }

    return { cleaned };
  }
}

module.exports = { ImpersonationService };
