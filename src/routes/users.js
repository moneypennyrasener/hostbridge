/**
 * User Routes
 * 
 * User management endpoints
 */

const express = require('express');
const { UserRepository } = require('../models/User');
const { authenticate, requireImpersonationCapability } = require('../middleware/auth');
const logger = require('../utils/logger');

const router = express.Router();

/**
 * GET /api/users
 * List all users (for impersonation selection)
 * Only accessible by admin/support users
 */
router.get('/',
  authenticate,
  requireImpersonationCapability,
  async (req, res) => {
    try {
      const { role } = req.query;
      let users = await UserRepository.getAll();

      // Filter by role if specified
      if (role) {
        users = users.filter(u => u.role === role);
      }

      // Filter out other admins/support (they can't be impersonated)
      users = users.filter(u => u.canBeImpersonatedBy(req.user));

      res.json({
        success: true,
        data: {
          count: users.length,
          users: users.map(u => ({
            ...u.toJSON(),
            canImpersonate: u.canBeImpersonatedBy(req.user)
          }))
        }
      });

    } catch (error) {
      logger.error('Error in GET /users:', error);
      res.status(500).json({
        success: false,
        error: 'Internal server error',
        code: 'INTERNAL_ERROR'
      });
    }
  }
);

/**
 * GET /api/users/:id
 * Get user by ID
 */
router.get('/:id',
  authenticate,
  async (req, res) => {
    try {
      const user = await UserRepository.findById(req.params.id);

      if (!user) {
        return res.status(404).json({
          success: false,
          error: 'User not found',
          code: 'USER_NOT_FOUND'
        });
      }

      res.json({
        success: true,
        data: {
          user: user.toJSON()
        }
      });

    } catch (error) {
      logger.error('Error in GET /users/:id:', error);
      res.status(500).json({
        success: false,
        error: 'Internal server error',
        code: 'INTERNAL_ERROR'
      });
    }
  }
);

module.exports = router;
