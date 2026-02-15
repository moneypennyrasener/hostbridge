/**
 * Hostbridge API Server
 * 
 * Main entry point for the application.
 */

require('dotenv').config();

const express = require('express');
const cors = require('cors');
const path = require('path');
const fs = require('fs');

const logger = require('./utils/logger');
const { authenticate } = require('./middleware/auth');

// Import routes
const authRoutes = require('./routes/auth');
const userRoutes = require('./routes/users');
const impersonationRoutes = require('./routes/impersonation');

// Create logs directory if it doesn't exist
const logsDir = path.join(__dirname, '..', 'logs');
if (!fs.existsSync(logsDir)) {
  fs.mkdirSync(logsDir, { recursive: true });
}

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Request logging middleware
app.use((req, res, next) => {
  logger.info(`${req.method} ${req.path}`, {
    ip: req.ip,
    userAgent: req.headers['user-agent']
  });
  next();
});

// Health check endpoint
app.get('/health', (req, res) => {
  res.json({
    success: true,
    data: {
      status: 'healthy',
      timestamp: new Date().toISOString(),
      version: process.env.npm_package_version || '1.0.0'
    }
  });
});

// API routes
app.use('/api/auth', authRoutes);
app.use('/api/users', userRoutes);
app.use('/api/impersonation', impersonationRoutes);

// Protected route example
app.get('/api/protected', authenticate, (req, res) => {
  res.json({
    success: true,
    data: {
      message: 'This is a protected route',
      user: req.user.toJSON()
    }
  });
});

// Impersonation indicator endpoint
// Returns visual indicator data for frontend
app.get('/api/impersonation/indicator', authenticate, (req, res) => {
  const isImpersonating = req.user?.isCurrentlyImpersonating();
  
  res.json({
    success: true,
    data: {
      showIndicator: isImpersonating,
      message: isImpersonating ? 
        `Impersonating ${req.user.name} (ID: ${req.user.id})` : 
        null,
      style: {
        backgroundColor: '#ff6b6b',
        color: '#ffffff',
        position: 'fixed',
        top: '0',
        left: '0',
        right: '0',
        zIndex: '9999',
        padding: '10px',
        textAlign: 'center'
      }
    }
  });
});

// Error handling middleware
app.use((err, req, res, next) => {
  logger.error('Unhandled error:', err);
  res.status(500).json({
    success: false,
    error: 'Internal server error',
    code: 'INTERNAL_ERROR'
  });
});

// 404 handler
app.use((req, res) => {
  res.status(404).json({
    success: false,
    error: 'Endpoint not found',
    code: 'NOT_FOUND'
  });
});

// Start server
app.listen(PORT, () => {
  logger.info(`Hostbridge API server running on port ${PORT}`);
  logger.info(`Environment: ${process.env.NODE_ENV || 'development'}`);
  logger.info(`Health check: http://localhost:${PORT}/health`);
});

module.exports = app;
