# Hostbridge API

Backend API for Hostbridge platform with user impersonation support.

## Features

- **User Authentication**: JWT-based authentication
- **Role-Based Access Control**: Admin, Support, Owner, Guest roles
- **User Impersonation**: Admin/Support can impersonate other users for debugging and support
- **Audit Logging**: Full audit trail of impersonation events
- **Security**: No nested impersonation, session timeouts, permission checks

## Stack

- **Runtime**: Node.js
- **Framework**: Express.js
- **Authentication**: JWT (jsonwebtoken)
- **Validation**: express-validator
- **Logging**: Winston
- **Testing**: Jest, Supertest

## Quick Start

```bash
# Install dependencies
npm install

# Copy environment file
cp .env.example .env

# Start development server
npm run dev

# Or start production server
npm start
```

## API Endpoints

### Authentication

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/auth/login` | Authenticate and get JWT token |

### Users

| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| GET | `/api/users` | List users (for impersonation selection) | Yes (Admin/Support only) |
| GET | `/api/users/:id` | Get user by ID | Yes |

### Impersonation

| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| POST | `/api/impersonation/start` | Start impersonating a user | Yes (Admin/Support) |
| POST | `/api/impersonation/end` | End impersonation session | Yes |
| GET | `/api/impersonation/status` | Get current impersonation status | Yes |
| GET | `/api/impersonation/sessions` | List active sessions (monitoring) | Yes (Admin/Support) |
| GET | `/api/impersonation/audit` | View impersonation audit logs | Yes (Admin/Support) |

## Test Users

| Email | Password | Role | Can Impersonate |
|-------|----------|------|-----------------|
| `admin@hostbridge.com` | any | admin | ✅ Yes |
| `support@hostbridge.com` | any | support | ✅ Yes (guests/owners only) |
| `owner@example.com` | any | owner | ❌ No |
| `guest@example.com` | any | guest | ❌ No |

## Usage Examples

### Login as Admin

```bash
curl -X POST http://localhost:3000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email": "admin@hostbridge.com", "password": "any"}'
```

Response:
```json
{
  "success": true,
  "data": {
    "token": "eyJhbGc...",
    "user": {
      "id": "1",
      "email": "admin@hostbridge.com",
      "name": "System Admin",
      "role": "admin"
    }
  }
}
```

### List Users for Impersonation

```bash
curl http://localhost:3000/api/users \
  -H "Authorization: Bearer YOUR_TOKEN"
```

### Start Impersonation

```bash
curl -X POST http://localhost:3000/api/impersonation/start \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer ADMIN_TOKEN" \
  -d '{"targetUserId": "4"}'
```

Response:
```json
{
  "success": true,
  "data": {
    "token": "eyJhbGc...NEW_TOKEN_WITH_IMPERSONATION...",
    "user": {
      "id": "4",
      "email": "guest@example.com",
      "name": "Regular Guest",
      "role": "guest",
      "isImpersonating": true
    },
    "impersonation": {
      "startedAt": "2024-01-15T10:30:00.000Z",
      "adminUserId": "1",
      "adminUserName": "System Admin"
    },
    "message": "You are now impersonating Regular Guest"
  }
}
```

### Check Impersonation Status

```bash
curl http://localhost:3000/api/impersonation/status \
  -H "Authorization: Bearer IMPERSONATION_TOKEN"
```

Response:
```json
{
  "success": true,
  "data": {
    "isImpersonating": true,
    "sessionId": "550e8400-e29b-41d4-a716-446655440000",
    "startedAt": "2024-01-15T10:30:00.000Z",
    "targetUser": {
      "id": "4",
      "name": "Regular Guest",
      "email": "guest@example.com"
    },
    "adminUser": {
      "id": "1",
      "name": "System Admin",
      "email": "admin@hostbridge.com"
    }
  }
}
```

### End Impersonation

```bash
curl -X POST http://localhost:3000/api/impersonation/end \
  -H "Authorization: Bearer IMPERSONATION_TOKEN"
```

Response:
```json
{
  "success": true,
  "data": {
    "token": "eyJhbGc...ORIGINAL_ADMIN_TOKEN...",
    "user": {
      "id": "1",
      "email": "admin@hostbridge.com",
      "name": "System Admin",
      "role": "admin"
    },
    "message": "Impersonation session ended successfully"
  }
}
```

### View Audit Logs

```bash
curl http://localhost:3000/api/impersonation/audit \
  -H "Authorization: Bearer ADMIN_TOKEN"
```

## Security Features

### 1. Role-Based Impersonation
- **Admin**: Can impersonate any non-admin user
- **Support**: Can only impersonate guests and property owners
- **Owner/Guest**: Cannot impersonate

### 2. Nested Impersonation Prevention
- Users already impersonating someone cannot start another impersonation session
- Returns error: `NESTED_IMPERSONATION_BLOCKED`

### 3. Audit Trail
All impersonation events are logged:
- `impersonation.start` - Session started
- `impersonation.end` - Session ended
- `impersonation.failed` - Failed attempt
- `impersonation.nested_attempt_blocked` - Nested attempt blocked

Each log entry includes:
- Actor ID (who performed the action)
- Target ID (who was impersonated)
- IP Address
- User Agent
- Timestamp
- Success/Failure status

### 4. Session Management
- Sessions stored in memory (use Redis in production)
- Automatic cleanup of stale sessions (24h default)
- Session ownership validation

### 5. Visual Indicator API
Frontend can use `/api/impersonation/indicator` to display a warning banner when in impersonation mode.

## Frontend Integration

### React/Vue Component Example

```javascript
// ImpersonationBanner.jsx
import { useEffect, useState } from 'react';

function ImpersonationBanner() {
  const [indicator, setIndicator] = useState(null);

  useEffect(() => {
    fetch('/api/impersonation/indicator', {
      headers: { 'Authorization': `Bearer ${localStorage.getItem('token')}` }
    })
    .then(res => res.json())
    .then(data => {
      if (data.data.showIndicator) {
        setIndicator(data.data);
      }
    });
  }, []);

  if (!indicator) return null;

  return (
    <div style={indicator.style}>
      ⚠️ {indicator.message}
      <button onClick={endImpersonation}>Exit Impersonation</button>
    </div>
  );
}
```

## Configuration

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `NODE_ENV` | Environment mode | `development` |
| `PORT` | Server port | `3000` |
| `JWT_SECRET` | JWT signing secret | Required |
| `JWT_EXPIRES_IN` | Token expiration | `24h` |
| `LOG_LEVEL` | Logging level | `info` |

## Testing

```bash
# Run all tests
npm test

# Run with coverage
npm test -- --coverage
```

## Architecture

```
src/
├── index.js              # Main server entry
├── middleware/
│   └── auth.js           # JWT authentication & role checks
├── models/
│   ├── User.js           # User model with impersonation state
│   └── AuditLog.js       # Audit logging model
├── routes/
│   ├── auth.js           # Authentication routes
│   ├── users.js          # User management routes
│   └── impersonation.js  # Impersonation API routes
├── services/
│   └── impersonationService.js  # Core impersonation logic
└── utils/
    └── logger.js         # Winston logger configuration
```

## Production Considerations

1. **Database**: Replace in-memory storage with PostgreSQL/MongoDB
2. **Sessions**: Use Redis for session storage
3. **Passwords**: Implement bcrypt hashing
4. **Rate Limiting**: Add express-rate-limit
5. **HTTPS**: Use TLS certificates
6. **CORS**: Restrict to known origins
7. **Monitoring**: Add health checks and metrics

## License

MIT
