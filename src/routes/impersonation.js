/**
 * Impersonation Routes
 * 
 * API endpoints for managing impersonation sessions.
 * 
 * Routes:
 * - POST /api/impersonation/start - Start impersonating a user
 * - POST /api/impersonation/end - End current impersonation session
 * - GET /api/impersonation/status - Get current impersonation status
 * - GET /api/impersonation/sessions - List active sessions (admin only)
 */

const express = require('express');
const { body, validationResult } = require('express-validator');
const { authenticate, requireImpersonationCapability, generateToken } = require('../middleware/auth');
const { ImpersonationService } = require('../services/impersonationService');
const { AuditLogRepository } = require('../models/AuditLog');
const logger = require('../utils/logger');

const router = express.Router();

/**
 * Helper to extract request info for audit logging
 */
function getRequestInfo(req) {
  return {
    sessionId: req.sessionId,
    ipAddress: req.ip || req.connection.remoteAddress,
    userAgent: req.headers['user-agent']
  };
}

/**
 * POST /api/impersonation/start
 * Start impersonating a target user
 */
router.post('/start',
  authenticate,
  requireImpersonationCapability,
  [
    body('targetUserId')
      .notEmpty()
      .withMessage('targetUserId is required')
      .isString()
      .withMessage('targetUserId must be a string')
  ],
  async (req, res) => {
    try {
      // Validate request
      const errors = validationResult(req);
      if (!errors.isEmpty()) {
        return res.status(400).json({
          success: false,
          error: 'Validation failed',
          code: 'VALIDATION_ERROR',
          details: errors.array()
        });
      }

      const { targetUserId } = req.body;
      const requestInfo = getRequestInfo(req);

      const result = await ImpersonationService.startImpersonation({
        adminUser: req.user,
        targetUserId,
        requestInfo
      });

      if (!result.success) {
        return res.status(result.code === 'USER_NOT_FOUND' ? 404 : 403).json(result);
      }

      // Generate new JWT token with impersonation data
      const token = generateToken(result.user, {
        originalUserId: req.user.id,
        impersonatedBy: req.user.id,
        startedAt: result.impersonation.startedAt,
        sessionId: result.sessionId
      });

      res.json({
        success: true,
        data: {
          token,
          user: result.user,
          impersonation: result.impersonation,
          message: `You are now impersonating ${result.user.name}`
        }
      });

    } catch (error) {
      logger.error('Error in POST /impersonation/start:', error);
      res.status(500).json({
        success: false,
        error: 'Internal server error',
        code: 'INTERNAL_ERROR'
      });
    }
  }
);

/**
 * POST /api/impersonation/end
 * End current impersonation session
 */
router.post('/end',
  authenticate,
  async (req, res) => {
    try {
      const requestInfo = getRequestInfo(req);
      
      // Get session ID from token impersonation data
      const sessionId = req.user?.impersonatedBy ? 
        Array.from(require('../services/impersonationService').impersonationSessions?.keys() || [])
          .find(key => {
            const s = require('../services/impersonationService').impersonationSessions.get(key);
            return s && s.adminUserId === req.user.impersonatedBy;
          }) : null;

      if (!sessionId) {
        // Try to find from the JWT token payload
        const jwt = require('jsonwebtoken');
        const token = req.token;
        if (token) {
          const decoded = jwt.decode(token);
          if (decoded?.impersonation?.sessionId) {
            // We need to get the admin user who started the impersonation
            const adminUserId = decoded.impersonation.impersonatedBy;
            const { UserRepository } = require('../models/User');
            const adminUser = await UserRepository.findById(adminUserId);
            
            if (adminUser) {
              const result = await ImpersonationService.endImpersonation({
                adminUser,
                sessionId: decoded.impersonation.sessionId,
                requestInfo
              });

              if (result.success) {
                // Generate new token for the admin user
                const newToken = generateToken(adminUser);

                return res.json({
                  success: true,
                  data: {
                    token: newToken,
                    user: adminUser.toJSON(),
                    message: 'Impersonation session ended successfully'
                  }
                });
              }
            }
          }
        }

        return res.status(400).json({
          success: false,
          error: 'No active impersonation session found',
          code: 'NO_ACTIVE_SESSION'
        });
      }

      const result = await ImpersonationService.endImpersonation({
        adminUser: req.user,
        sessionId,
        requestInfo
      });

      if (!result.success) {
        return res.status(400).json(result);
      }

      // Generate new token without impersonation
      const newToken = generateToken(req.user);

      res.json({
        success: true,
        data: {
          token: newToken,
          user: req.user.toJSON(),
          message: 'Impersonation session ended successfully'
        }
      });

    } catch (error) {
      logger.error('Error in POST /impersonation/end:', error);
      res.status(500).json({
        success: false,
        error: 'Internal server error',
        code: 'INTERNAL_ERROR'
      });
    }
  }
);

/**
 * GET /api/impersonation/status
 * Get current impersonation status
 */
router.get('/status',
  authenticate,
  async (req, res) => {
    try {
      const status = await ImpersonationService.getImpersonationStatus(req.user);

      res.json({
        success: true,
        data: {
          isImpersonating: !!status,
          ...status
        }
      });

    } catch (error) {
      logger.error('Error in GET /impersonation/status:', error);
      res.status(500).json({
        success: false,
        error: 'Internal server error',
        code: 'INTERNAL_ERROR'
      });
    }
  }
);

/**
 * GET /api/impersonation/sessions
 * List all active impersonation sessions (admin only)
 */
router.get('/sessions',
  authenticate,
  requireImpersonationCapability,
  async (req, res) => {
    try {
      const sessions = await ImpersonationService.getActiveSessions();

      res.json({
        success: true,
        data: {
          count: sessions.length,
          sessions
        }
      });

    } catch (error) {
      logger.error('Error in GET /impersonation/sessions:', error);
      res.status(500).json({
        success: false,
        error: 'Internal server error',
        code: 'INTERNAL_ERROR'
      });
    }
  }
);

/**
 * GET /api/impersonation/audit
 * Get audit logs for impersonation events
 */
router.get('/audit',
  authenticate,
  requireImpersonationCapability,
  async (req, res) => {
    try {
      const { userId, limit = 50 } = req.query;
      
      let logs;
      if (userId) {
        logs = await AuditLogRepository.findByActor(userId, parseInt(limit));
      } else {
        logs = await AuditLogRepository.findRecent(parseInt(limit));
      }

      res.json({
        success: true,
        data: {
          count: logs.length,
          logs: logs.map(log => log.toJSON())
        }
      });

    } catch (error) {
      logger.error('Error in GET /impersonation/audit:', error);
      res.status(500).json({
        success: false,
        error: 'Internal server error',
        code: 'INTERNAL_ERROR'
      });
    }
  }
);

module.exports = router;
