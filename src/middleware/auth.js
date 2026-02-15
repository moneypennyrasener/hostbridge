/**
 * Authentication & Authorization Middleware
 * 
 * Handles JWT verification and role-based access control.
 */

const jwt = require('jsonwebtoken');
const { User, UserRepository } = require('../models/User');
const logger = require('../utils/logger');

const JWT_SECRET = process.env.JWT_SECRET || 'your-super-secret-jwt-key-change-in-production';

/**
 * Extract token from Authorization header
 */
function extractToken(req) {
  const authHeader = req.headers.authorization;
  if (!authHeader) return null;
  
  const parts = authHeader.split(' ');
  if (parts.length !== 2 || parts[0] !== 'Bearer') return null;
  
  return parts[1];
}

/**
 * Main authentication middleware
 * Verifies JWT and attaches user to request
 */
async function authenticate(req, res, next) {
  try {
    const token = extractToken(req);
    
    if (!token) {
      return res.status(401).json({
        success: false,
        error: 'Authentication required',
        code: 'AUTH_REQUIRED'
      });
    }

    let decoded;
    try {
      decoded = jwt.verify(token, JWT_SECRET);
    } catch (err) {
      return res.status(401).json({
        success: false,
        error: 'Invalid or expired token',
        code: 'INVALID_TOKEN'
      });
    }

    const user = await UserRepository.findById(decoded.userId);
    
    if (!user) {
      return res.status(401).json({
        success: false,
        error: 'User not found',
        code: 'USER_NOT_FOUND'
      });
    }

    if (!user.isActive) {
      return res.status(401).json({
        success: false,
        error: 'Account is deactivated',
        code: 'ACCOUNT_DEACTIVATED'
      });
    }

    // Attach user to request
    req.user = user;
    req.token = token;
    req.sessionId = decoded.sessionId || decoded.jti;
    
    next();
  } catch (error) {
    logger.error('Authentication error:', error);
    return res.status(500).json({
      success: false,
      error: 'Authentication failed',
      code: 'AUTH_ERROR'
    });
  }
}

/**
 * Require specific roles
 */
function requireRoles(...roles) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({
        success: false,
        error: 'Authentication required',
        code: 'AUTH_REQUIRED'
      });
    }

    if (!roles.includes(req.user.role)) {
      return res.status(403).json({
        success: false,
        error: 'Insufficient permissions',
        code: 'FORBIDDEN',
        requiredRoles: roles,
        currentRole: req.user.role
      });
    }

    next();
  };
}

/**
 * Require impersonation capability
 */
function requireImpersonationCapability(req, res, next) {
  if (!req.user) {
    return res.status(401).json({
      success: false,
      error: 'Authentication required',
      code: 'AUTH_REQUIRED'
    });
  }

  if (!req.user.canImpersonate()) {
    return res.status(403).json({
      success: false,
      error: 'You do not have permission to impersonate users',
      code: 'IMPERSONATION_NOT_ALLOWED'
    });
  }

  next();
}

/**
 * Generate JWT token for user
 */
function generateToken(user, impersonationData = null) {
  const payload = {
    userId: user.id,
    email: user.email,
    role: user.role,
    sessionId: require('uuid').v4(),
    iat: Math.floor(Date.now() / 1000)
  };

  // Include impersonation info if present
  if (impersonationData) {
    payload.impersonation = {
      originalUserId: impersonationData.originalUserId,
      impersonatedBy: impersonationData.impersonatedBy,
      startedAt: impersonationData.startedAt
    };
  }

  return jwt.sign(payload, JWT_SECRET, {
    expiresIn: process.env.JWT_EXPIRES_IN || '24h'
  });
}

module.exports = {
  authenticate,
  requireRoles,
  requireImpersonationCapability,
  generateToken,
  JWT_SECRET
};
