/**
 * User Model
 * 
 * Roles:
 * - admin: Full system access, can impersonate anyone
 * - support: Support staff, can impersonate guests and property owners
 * - owner: Property owner (cannot impersonate)
 * - guest: Regular user (cannot impersonate)
 */

const VALID_ROLES = ['admin', 'support', 'owner', 'guest'];
const CAN_IMPERSONATE = ['admin', 'support'];

class User {
  constructor(data) {
    this.id = data.id;
    this.email = data.email;
    this.name = data.name;
    this.role = data.role || 'guest';
    this.createdAt = data.createdAt || new Date();
    this.updatedAt = data.updatedAt || new Date();
    this.isActive = data.isActive !== false;
    
    // Impersonation state
    this.impersonatedBy = data.impersonatedBy || null;  // ID of admin/support user who started impersonation
    this.originalUserId = data.originalUserId || null;  // Original user ID when being impersonated
  }

  static get VALID_ROLES() {
    return VALID_ROLES;
  }

  static get CAN_IMPERSONATE() {
    return CAN_IMPERSONATE;
  }

  canImpersonate() {
    return CAN_IMPERSONATE.includes(this.role) && this.isActive;
  }

  canBeImpersonatedBy(adminUser) {
    // Cannot impersonate other admins or support users
    if (['admin', 'support'].includes(this.role)) {
      return false;
    }
    
    // Support can only impersonate guests and owners
    if (adminUser.role === 'support' && !['guest', 'owner'].includes(this.role)) {
      return false;
    }
    
    return true;
  }

  isCurrentlyImpersonating() {
    return this.impersonatedBy !== null;
  }

  isBeingImpersonated() {
    return this.originalUserId !== null;
  }

  toJSON() {
    return {
      id: this.id,
      email: this.email,
      name: this.name,
      role: this.role,
      createdAt: this.createdAt,
      updatedAt: this.updatedAt,
      isActive: this.isActive,
      isImpersonating: this.isCurrentlyImpersonating()
    };
  }
}

// Mock database - in production, replace with actual database queries
const users = new Map();

// Seed some test users
users.set('1', new User({
  id: '1',
  email: 'admin@hostbridge.com',
  name: 'System Admin',
  role: 'admin'
}));

users.set('2', new User({
  id: '2',
  email: 'support@hostbridge.com',
  name: 'Support Agent',
  role: 'support'
}));

users.set('3', new User({
  id: '3',
  email: 'owner@example.com',
  name: 'Property Owner',
  role: 'owner'
}));

users.set('4', new User({
  id: '4',
  email: 'guest@example.com',
  name: 'Regular Guest',
  role: 'guest'
}));

class UserRepository {
  static async findById(id) {
    return users.get(id) || null;
  }

  static async findByEmail(email) {
    for (const user of users.values()) {
      if (user.email === email) return user;
    }
    return null;
  }

  static async save(user) {
    users.set(user.id, user);
    return user;
  }

  static async getAll() {
    return Array.from(users.values());
  }
}

module.exports = { User, UserRepository, VALID_ROLES, CAN_IMPERSONATE };
