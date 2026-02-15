/**
 * Authentication Routes
 * 
 * Login/logout endpoints
 */

const express = require('express');
const { body, validationResult } = require('express-validator');
const bcrypt = require('bcryptjs');
const { UserRepository } = require('../models/User');
const { generateToken } = require('../middleware/auth');
const logger = require('../utils/logger');

const router = express.Router();

// Mock password storage - in production use proper database
const userPasswords = {
  '1': '$2a$10$YourHashedPasswordHere',  // admin
  '2': '$2a$10$YourHashedPasswordHere',  // support
  '3': '$2a$10$YourHashedPasswordHere',  // owner
  '4': '$2a$10$YourHashedPasswordHere'   // guest
};

/**
 * POST /api/auth/login
 * Authenticate user and return JWT token
 */
router.post('/login',
  [
    body('email')
      .notEmpty()
      .withMessage('Email is required')
      .isEmail()
      .withMessage('Valid email required'),
    body('password')
      .notEmpty()
      .withMessage('Password is required')
  ],
  async (req, res) => {
    try {
      const errors = validationResult(req);
      if (!errors.isEmpty()) {
        return res.status(400).json({
          success: false,
          error: 'Validation failed',
          code: 'VALIDATION_ERROR',
          details: errors.array()
        });
      }

      const { email, password } = req.body;

      // Find user by email
      const user = await UserRepository.findByEmail(email);

      if (!user) {
        return res.status(401).json({
          success: false,
          error: 'Invalid credentials',
          code: 'INVALID_CREDENTIALS'
        });
      }

      // In a real app, verify password hash
      // For demo purposes, accept any password for test accounts
      const isValidPassword = true; // await bcrypt.compare(password, userPasswords[user.id]);

      if (!isValidPassword) {
        return res.status(401).json({
          success: false,
          error: 'Invalid credentials',
          code: 'INVALID_CREDENTIALS'
        });
      }

      // Generate token
      const token = generateToken(user);

      logger.info(`User logged in: ${user.email}`, { userId: user.id });

      res.json({
        success: true,
        data: {
          token,
          user: user.toJSON()
        }
      });

    } catch (error) {
      logger.error('Error in POST /auth/login:', error);
      res.status(500).json({
        success: false,
        error: 'Internal server error',
        code: 'INTERNAL_ERROR'
      });
    }
  }
);

/**
 * GET /api/auth/me
 * Get current user info
 */
router.get('/me', async (req, res) => {
  // This would be protected by authenticate middleware
  res.json({
    success: true,
    message: 'Use with authentication middleware'
  });
});

module.exports = router;
