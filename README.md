# Sentinel-Gate

**A Hardened B2B SaaS Orchestration Gateway**

Sentinel-Gate is a production-ready, multi-tenant API gateway that proxies requests to a private n8n instance with enterprise-grade security, credit-based billing, and comprehensive audit logging.

## Features

- 🔐 **Multi-tenant Authentication**: API key-based authentication with optional HMAC signature verification
- 💳 **Credit-based Billing**: Atomic credit deduction with race condition prevention
- 🚦 **Rate Limiting**: Redis-backed sliding window rate limiting per tenant
- 🔒 **Secret Management**: AES-256-GCM encrypted storage for tenant credentials
- 📊 **Audit Logging**: Comprehensive security and usage logging
- 🛡️ **XSS Prevention**: Input sanitization using bleach
- 🔄 **Replay Protection**: Timestamp-based signature validation
- 🐳 **Docker Ready**: Production-ready Docker Compose configuration

## Architecture

```
                                    ┌─────────────────┐
                                    │                 │
┌──────────┐    ┌──────────────┐   │   ┌─────────┐   │
│  Client  │───▶│ Sentinel-Gate│───┼──▶│  n8n    │   │
└──────────┘    │   (FastAPI)  │   │   └─────────┘   │
                └──────────────┘   │                 │
                       │           │   gateway_net   │
                       │           │   (isolated)    │
                ┌──────┴──────┐    │                 │
                │             │    └─────────────────┘
         ┌──────┴─────┐ ┌─────┴─────┐
         │   Redis    │ │  Supabase │
         │ (Rate Limit)│ │    (DB)   │
         └────────────┘ └───────────┘
```

## Quick Start

### Prerequisites

- Docker and Docker Compose v2.0+
- Python 3.12+ (for local development)
- A Supabase project (free tier works)

### 1. Clone and Configure

```bash
# Clone the repository
git clone <repository-url>
cd sentinel-gate

# Copy environment template
cp .env.example .env

# Generate secure keys
openssl rand -hex 32  # For ENCRYPTION_KEY
openssl rand -hex 32  # For N8N_ENCRYPTION_KEY
openssl rand -hex 32  # For N8N_INTERNAL_SECRET
openssl rand -hex 64  # For JWT_SECRET_KEY
```

Edit `.env` with your Supabase credentials and generated keys.

### 2. Set Up Database

Run the SQL migration in your Supabase SQL Editor:

```bash
# Copy the contents of migrations/01_init_schema.sql
# and execute in Supabase SQL Editor
```

### 3. Start Services

```bash
# Build and start all services
docker-compose up -d

# Check service health
docker-compose ps

# View logs
docker-compose logs -f api
```

### 4. Create Your First Organization

```bash
# Create an organization (replace with your admin secret)
curl -X POST http://localhost:8000/api/v1/admin/organizations \
  -H "Content-Type: application/json" \
  -H "X-Admin-Secret: your-n8n-internal-secret" \
  -d '{
    "name": "My Organization",
    "email": "admin@example.com",
    "initial_credits": 1000
  }'
```

**Save the returned `api_key` securely - it won't be shown again!**

### 5. Execute a Workflow

```bash
curl -X POST http://localhost:8000/api/v1/execute \
  -H "Content-Type: application/json" \
  -H "X-Tenant-ID: tenant_xxxxx" \
  -H "X-API-Key: sg_xxxxx" \
  -d '{
    "workflow_id": "your-workflow-uuid",
    "parameters": {
      "input": "Hello, World!"
    }
  }'
```

## API Reference

### Authentication

All protected endpoints require two headers:

| Header | Description |
|--------|-------------|
| `X-Tenant-ID` | Your organization's tenant identifier |
| `X-API-Key` | Your secret API key |

### Optional Signature Verification

For enhanced security, include:

| Header | Description |
|--------|-------------|
| `X-Signature` | HMAC-SHA256 signature |
| `X-Timestamp` | Unix timestamp |

**Signature Format:**
```
signature = HMAC-SHA256(
  key: SIGNING_SECRET,
  message: "{timestamp}.{METHOD}.{path}.{SHA256(body)}"
)
```

### Endpoints

#### Execute Workflow
```
POST /api/v1/execute
```

**Request Body:**
```json
{
  "workflow_id": "uuid",
  "parameters": { ... },
  "metadata": { ... },
  "timeout_seconds": 30
}
```

**Response:**
```json
{
  "success": true,
  "data": {
    "execution_id": "uuid",
    "workflow_id": "uuid",
    "status": "completed",
    "result": { ... },
    "credits_remaining": 999,
    "execution_time_ms": 150
  },
  "request_id": "uuid"
}
```

#### Get Credit Balance
```
GET /api/v1/credits
```

#### Get Usage History
```
GET /api/v1/usage?limit=100
```

#### Create Credential
```
POST /api/v1/admin/credentials
```

**Request Body:**
```json
{
  "key_name": "STRIPE_SECRET_KEY",
  "value": "sk_live_xxxx",
  "description": "Production Stripe key"
}
```

### Health Checks

| Endpoint | Purpose |
|----------|---------|
| `GET /health` | Basic health check |
| `GET /health/live` | Kubernetes liveness probe |
| `GET /health/ready` | Readiness with dependency checks |

## Security Configuration

### Master Encryption Key

The `ENCRYPTION_KEY` is used to encrypt all tenant secrets stored in the database.

```bash
# Generate a secure key
openssl rand -hex 32
```

**Best Practices:**
- Never commit this key to version control
- Rotate periodically (see Key Rotation section)
- Store in a secrets manager in production

### API Key Format

API keys follow this format: `sg_{64 hex characters}`

Example: `sg_a1b2c3d4e5f6789012345678901234567890abcdef0123456789abcdef012345`

### API Key Rotation

Rotate keys via the admin API:

```bash
curl -X POST http://localhost:8000/api/v1/admin/organizations/{tenant_id}/rotate-key \
  -H "X-Admin-Secret: your-admin-secret" \
  -d "rotated_by=admin"
```

The old key is immediately invalidated, and a new key is returned.

## Supabase Setup

### Row Level Security (RLS)

The migration script enables RLS on all tables. For additional security:

1. **Create Application Policies:**
```sql
-- Example: Tenants can only see their own data
CREATE POLICY "Tenants see own credentials"
ON tenant_credentials
FOR SELECT
TO authenticated
USING (org_id = auth.uid());
```

2. **Enable Realtime (optional):**
```sql
ALTER PUBLICATION supabase_realtime ADD TABLE security_logs;
```

### Database Functions

The schema includes these critical RPC functions:

| Function | Purpose |
|----------|---------|
| `deduct_credits(tenant_id, cost)` | Atomic credit deduction |
| `add_credits(tenant_id, amount)` | Add credits to organization |
| `rotate_api_key(tenant_id, new_hash)` | Rotate API key |
| `log_security_event(...)` | Log security events |

## Rate Limiting

Rate limits are configured per organization:

| Setting | Default | Description |
|---------|---------|-------------|
| `rate_limit_rpm` | 60 | Requests per minute |

The rate limiter uses Redis with a sliding window algorithm for accurate limiting.

### Redis Configuration

```yaml
# docker-compose.yml
redis:
  command: >
    redis-server
    --requirepass ${REDIS_PASSWORD}
    --maxmemory 256mb
    --maxmemory-policy allkeys-lru
```

## n8n Integration

### Workflow Setup

1. Create a webhook workflow in n8n
2. Copy the workflow UUID from the URL
3. Use that UUID when calling `/api/v1/execute`

### Accessing Tenant Secrets in n8n

Secrets are passed in the webhook payload:

```javascript
// In n8n Function node
const secrets = $input.first().json.secrets;
const stripeKey = secrets.STRIPE_KEY;
```

### Internal Authentication

Sentinel-Gate sends `X-Internal-Secret` header to n8n. You can validate this in your workflows.

## Monitoring

### Logs

```bash
# View API logs
docker-compose logs -f api

# View all logs
docker-compose logs -f
```

### Structured Logging

In production, logs are JSON-formatted:

```json
{
  "timestamp": "2024-01-15T10:30:00Z",
  "level": "info",
  "event": "Request completed",
  "request_id": "uuid",
  "duration_ms": 150,
  "tenant_id": "tenant_xxx"
}
```

### Health Endpoints

```bash
# Quick health check
curl http://localhost:8000/health

# Detailed readiness check
curl http://localhost:8000/health/ready
```

## Development

### Local Setup

```bash
# Create virtual environment
python -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Run locally
uvicorn app.main:app --reload --port 8000
```

### Running Tests

```bash
# Install test dependencies
pip install -r requirements.txt

# Run all tests
pytest

# Run with coverage
pytest --cov=app --cov-report=html

# Run specific test file
pytest tests/test_security.py -v

# Run tests matching pattern
pytest -k "test_api_key" -v
```

### Type Checking

```bash
mypy app/ --ignore-missing-imports
```

### Linting

```bash
ruff check app/ tests/
ruff format app/ tests/
```

## Production Deployment

### Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `SUPABASE_URL` | Yes | Supabase project URL |
| `SUPABASE_KEY` | Yes | Supabase anon key |
| `SUPABASE_SERVICE_ROLE_KEY` | Yes | Supabase service role key |
| `ENCRYPTION_KEY` | Yes | Master encryption key (32+ chars) |
| `N8N_INTERNAL_SECRET` | Yes | Shared secret with n8n |
| `JWT_SECRET_KEY` | Yes | JWT signing key (32+ chars) |
| `REDIS_PASSWORD` | Yes | Redis password |
| `APP_ENV` | No | Environment (production/development) |
| `LOG_LEVEL` | No | Log level (INFO/DEBUG/WARNING) |

### Docker Production Build

```bash
# Build production image
docker build -t sentinel-gate:latest .

# Run with production settings
docker run -d \
  --name sentinel-gate \
  -p 8000:8000 \
  --env-file .env \
  sentinel-gate:latest
```

### Kubernetes Deployment

Example deployment manifest:

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: sentinel-gate
spec:
  replicas: 3
  selector:
    matchLabels:
      app: sentinel-gate
  template:
    spec:
      containers:
      - name: api
        image: sentinel-gate:latest
        ports:
        - containerPort: 8000
        livenessProbe:
          httpGet:
            path: /health/live
            port: 8000
          initialDelaySeconds: 10
          periodSeconds: 30
        readinessProbe:
          httpGet:
            path: /health/ready
            port: 8000
          initialDelaySeconds: 5
          periodSeconds: 10
        env:
        - name: SUPABASE_URL
          valueFrom:
            secretKeyRef:
              name: sentinel-secrets
              key: supabase-url
        # ... other env vars from secrets
```

## Troubleshooting

### Common Issues

**"Redis not initialized"**
- Ensure Redis is running and accessible
- Check `REDIS_URL` configuration
- Verify Redis password

**"Organization not found"**
- Verify `X-Tenant-ID` header is correct
- Check organization exists in database

**"Invalid API key"**
- API keys are case-sensitive
- Ensure no extra whitespace
- Check if key was rotated

**"Insufficient credits"**
- Add credits via admin API
- Check current balance with `/api/v1/credits`

### Debug Mode

For development, set:

```bash
APP_ENV=development
DEBUG=true
LOG_LEVEL=DEBUG
```

This enables:
- OpenAPI documentation at `/docs`
- Detailed error messages
- Debug endpoint at `/debug/config`

## License

MIT License - see LICENSE file for details.

## Contributing

1. Fork the repository
2. Create a feature branch
3. Run tests: `pytest`
4. Submit a pull request

## Support

- GitHub Issues: Report bugs and feature requests
- Documentation: This README and inline code documentation
