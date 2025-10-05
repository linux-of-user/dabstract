# REST API Server

A high-performance HTTP REST API server providing remote database access with comprehensive authentication, authorization, and rate limiting capabilities.

## Purpose

The `web-api` crate provides a production-ready REST API server that exposes the Universal Database Abstraction Layer functionality over HTTP. It enables remote database access with enterprise-grade security features including JWT authentication, OAuth2 support, role-based access control, and intelligent rate limiting.

## Architecture Overview

### Core Technologies

- **Web Framework**: Built on Axum (or Actix-web) for high-performance async HTTP handling
- **Authentication**: JWT-based authentication with refresh token support
- **Authorization**: Role-based access control (RBAC) integrated with the security module
- **Rate Limiting**: Token bucket algorithm with per-user and IP-based limits
- **Documentation**: Automatic OpenAPI/Swagger specification generation
- **Observability**: Prometheus metrics, structured logging, and distributed tracing

### Design Principles

- **Security-First**: All endpoints require authentication by default
- **Performance**: Async/await throughout, connection pooling, response caching
- **Reliability**: Graceful degradation, circuit breakers, health checks
- **Observability**: Comprehensive metrics, logging, and tracing
- **Standards Compliance**: RESTful design, OpenAPI 3.0 specification

## Planned Directory Structure

```
web-api/
├── src/
│   ├── main.rs                 # Web server entry point and initialization
│   ├── config.rs               # Configuration management
│   ├── error.rs                # Error types and HTTP error responses
│   ├── state.rs                # Shared application state
│   ├── routes/
│   │   ├── mod.rs              # Route module aggregation
│   │   ├── query.rs            # Query execution endpoints
│   │   ├── transaction.rs      # Transaction management endpoints
│   │   ├── auth.rs             # Authentication endpoints
│   │   ├── schema.rs           # Schema introspection endpoints
│   │   ├── backup.rs           # Backup and restore endpoints
│   │   ├── cache.rs            # Cache management endpoints
│   │   └── health.rs           # Health check and metrics endpoints
│   ├── middleware/
│   │   ├── mod.rs              # Middleware module aggregation
│   │   ├── auth.rs             # JWT authentication middleware
│   │   ├── rate_limit.rs       # Rate limiting middleware
│   │   ├── logging.rs          # Request/response logging middleware
│   │   ├── cors.rs             # CORS configuration middleware
│   │   ├── compression.rs      # Response compression middleware
│   │   └── metrics.rs          # Prometheus metrics middleware
│   ├── handlers/
│   │   ├── mod.rs              # Handler module aggregation
│   │   ├── query_handler.rs    # Query execution logic
│   │   ├── transaction_handler.rs  # Transaction management logic
│   │   ├── auth_handler.rs     # Authentication logic
│   │   ├── schema_handler.rs   # Schema introspection logic
│   │   ├── backup_handler.rs   # Backup operations logic
│   │   └── cache_handler.rs    # Cache management logic
│   ├── models/
│   │   ├── mod.rs              # Model module aggregation
│   │   ├── request.rs          # Request DTOs
│   │   ├── response.rs         # Response DTOs
│   │   └── auth.rs             # Authentication models
│   └── openapi/
│       ├── mod.rs              # OpenAPI specification generation
│       └── schemas.rs          # OpenAPI schema definitions
├── tests/
│   ├── integration_tests.rs    # API integration tests
│   ├── auth_tests.rs           # Authentication tests
│   └── rate_limit_tests.rs     # Rate limiting tests
└── examples/
    ├── basic_client.rs         # Example API client
    └── curl_examples.sh        # cURL command examples
```

## API Endpoints

### Query Execution

#### POST /api/v1/query

Execute a SQL query against the configured database.

**Request Body:**
```json
{
  "query": "SELECT * FROM users WHERE id = $1",
  "params": [123],
  "database": "primary",
  "timeout_ms": 5000
}
```

**Response:**
```json
{
  "columns": ["id", "name", "email"],
  "rows": [
    [123, "John Doe", "john@example.com"]
  ],
  "rows_affected": 1,
  "execution_time_ms": 42
}
```

**Features:**
- Parameterized query support to prevent SQL injection
- Query timeout configuration
- Multi-database routing
- Automatic result serialization
- Query plan caching

### Transaction Management

#### POST /api/v1/transaction/begin

Begin a new database transaction.

**Request Body:**
```json
{
  "database": "primary",
  "isolation_level": "ReadCommitted",
  "timeout_ms": 30000
}
```

**Response:**
```json
{
  "transaction_id": "txn_abc123def456",
  "expires_at": "2024-01-15T10:30:00Z"
}
```

#### POST /api/v1/transaction/{transaction_id}/execute

Execute a query within an existing transaction.

#### POST /api/v1/transaction/{transaction_id}/commit

Commit the transaction.

#### POST /api/v1/transaction/{transaction_id}/rollback

Rollback the transaction.

**Features:**
- ACID transaction guarantees
- Configurable isolation levels
- Automatic transaction timeout and cleanup
- Savepoint support
- Cross-shard transaction coordination

### Health and Monitoring

#### GET /health

Health check endpoint for load balancers and orchestration systems.

**Response:**
```json
{
  "status": "healthy",
  "version": "0.1.0",
  "uptime_seconds": 3600,
  "checks": {
    "database": "healthy",
    "cache": "healthy",
    "memory": "healthy"
  }
}
```

#### GET /metrics

Prometheus-compatible metrics endpoint.

**Metrics Exposed:**
- Request count and latency histograms
- Active connection count
- Query execution time
- Cache hit/miss rates
- Rate limit violations
- Authentication success/failure rates

### Authentication

#### POST /api/v1/auth/login

Authenticate and receive JWT tokens.

**Request Body:**
```json
{
  "username": "user@example.com",
  "password": "secure_password",
  "mfa_code": "123456"
}
```

**Response:**
```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIs...",
  "refresh_token": "eyJhbGciOiJIUzI1NiIs...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "user": {
    "id": "user_123",
    "username": "user@example.com",
    "roles": ["user", "analyst"]
  }
}
```

#### POST /api/v1/auth/refresh

Refresh an expired access token using a refresh token.

**Request Body:**
```json
{
  "refresh_token": "eyJhbGciOiJIUzI1NiIs..."
}
```

#### POST /api/v1/auth/logout

Invalidate current tokens and logout.

**Features:**
- JWT with RS256/HS256 signing
- Refresh token rotation
- Token revocation list
- Multi-factor authentication support
- OAuth2 integration (authorization code, client credentials flows)
- API key authentication for service accounts

### Schema Introspection

#### GET /api/v1/schema

Retrieve database schema information.

**Query Parameters:**
- `database`: Target database name
- `include_tables`: Comma-separated list of tables (optional)
- `include_views`: Include views (default: false)

**Response:**
```json
{
  "database": "primary",
  "tables": [
    {
      "name": "users",
      "columns": [
        {
          "name": "id",
          "type": "INTEGER",
          "nullable": false,
          "primary_key": true
        },
        {
          "name": "email",
          "type": "VARCHAR(255)",
          "nullable": false,
          "unique": true
        }
      ],
      "indexes": [
        {
          "name": "idx_users_email",
          "columns": ["email"],
          "unique": true
        }
      ]
    }
  ]
}
```

### Backup Operations

#### POST /api/v1/backup

Trigger a database backup operation.

**Request Body:**
```json
{
  "database": "primary",
  "backup_type": "full",
  "compression": true,
  "encryption": true,
  "destination": "s3://backups/db-backup-2024-01-15.sql.gz.enc"
}
```

**Response:**
```json
{
  "backup_id": "backup_xyz789",
  "status": "in_progress",
  "started_at": "2024-01-15T10:00:00Z",
  "estimated_completion": "2024-01-15T10:15:00Z"
}
```

#### GET /api/v1/backup/{backup_id}/status

Check backup operation status.

### Cache Management

#### GET /api/v1/cache/stats

Retrieve cache statistics.

**Response:**
```json
{
  "total_entries": 15420,
  "memory_usage_bytes": 104857600,
  "hit_rate": 0.87,
  "miss_rate": 0.13,
  "evictions": 342,
  "by_tier": {
    "l1_memory": {
      "entries": 1000,
      "hit_rate": 0.95
    },
    "l2_redis": {
      "entries": 14420,
      "hit_rate": 0.85
    }
  }
}
```

#### POST /api/v1/cache/clear

Clear cache entries.

**Request Body:**
```json
{
  "pattern": "user:*",
  "tier": "all"
}
```

#### POST /api/v1/cache/warm

Warm cache with frequently accessed data.

## Authentication

### JWT-Based Authentication

**Token Structure:**
- **Access Token**: Short-lived (15 minutes - 1 hour), used for API requests
- **Refresh Token**: Long-lived (7-30 days), used to obtain new access tokens
- **Claims**: User ID, roles, permissions, expiration, issuer

**Token Validation:**
- Signature verification using RS256 or HS256
- Expiration check
- Issuer and audience validation
- Token revocation list check
- Rate limit bypass for service accounts

### OAuth2 Support

**Supported Flows:**
- Authorization Code Flow (for web applications)
- Client Credentials Flow (for service-to-service)
- Resource Owner Password Credentials (for trusted clients)

**Providers:**
- Generic OAuth2 provider support
- Pre-configured integrations: Google, GitHub, Microsoft Azure AD
- Custom OIDC provider support

### API Key Authentication

**Use Cases:**
- Service accounts
- CI/CD pipelines
- Monitoring systems
- Automated scripts

**Features:**
- API key generation and rotation
- Scoped permissions per key
- Usage tracking and analytics
- Automatic expiration

### Role-Based Access Control

**Roles:**
- `admin`: Full system access
- `developer`: Query execution, schema read
- `analyst`: Read-only query access
- `service`: Programmatic access with limited permissions

**Permission Model:**
- Fine-grained permissions (e.g., `query:execute`, `schema:read`, `backup:create`)
- Role inheritance
- Dynamic permission evaluation
- Integration with security module RBAC/ABAC

## Rate Limiting

### Strategies

#### Per-User Rate Limiting

- Limits based on authenticated user identity
- Configurable per role or individual user
- Default: 1000 requests per hour for standard users

#### IP-Based Rate Limiting

- Fallback for unauthenticated requests
- Protection against DDoS attacks
- Default: 100 requests per hour per IP

#### Endpoint-Specific Limits

- Different limits for different endpoints
- Higher limits for read operations
- Lower limits for write operations and expensive queries

### Algorithm

**Token Bucket Algorithm:**
- Configurable bucket size (burst capacity)
- Configurable refill rate
- Distributed rate limiting using Redis
- Graceful degradation if Redis unavailable

### Configuration

```yaml
rate_limiting:
  enabled: true
  default_limit: 1000
  default_window: 3600  # seconds
  per_endpoint:
    "/api/v1/query": 500
    "/api/v1/transaction/begin": 100
  per_role:
    admin: 10000
    developer: 5000
    analyst: 2000
  burst_multiplier: 1.5
```

### Response Headers

```
X-RateLimit-Limit: 1000
X-RateLimit-Remaining: 847
X-RateLimit-Reset: 1705315200
Retry-After: 3600
```

### Rate Limit Exceeded Response

```json
{
  "error": {
    "code": "RATE_LIMIT_EXCEEDED",
    "message": "Rate limit exceeded. Please try again later.",
    "retry_after": 3600,
    "limit": 1000,
    "window": 3600
  }
}
```

## Middleware

### Authentication Middleware

- Extract and validate JWT from Authorization header
- Support for Bearer token and API key authentication
- Populate request context with user information
- Skip authentication for public endpoints (health, metrics)

### Authorization Middleware

- Verify user has required permissions for endpoint
- Role-based access control enforcement
- Attribute-based policy evaluation
- Audit logging of authorization decisions

### Rate Limiting Middleware

- Check rate limit before processing request
- Update rate limit counters
- Return 429 Too Many Requests if limit exceeded
- Add rate limit headers to response

### Logging Middleware

- Structured logging of all requests and responses
- Request ID generation and propagation
- Log request method, path, status code, duration
- Configurable log levels and filtering
- PII redaction in logs

### CORS Middleware

- Configurable allowed origins, methods, headers
- Preflight request handling
- Credentials support
- Security headers (HSTS, CSP, X-Frame-Options)

### Compression Middleware

- Automatic response compression (gzip, brotli)
- Content-type based compression
- Configurable compression level
- Minimum size threshold

### Metrics Middleware

- Prometheus metrics collection
- Request count by endpoint, method, status
- Request duration histograms
- Active request gauge
- Custom business metrics

## Error Handling

### Error Response Format

All errors follow a consistent JSON structure:

```json
{
  "error": {
    "code": "QUERY_EXECUTION_ERROR",
    "message": "Failed to execute query: syntax error at position 15",
    "details": {
      "position": 15,
      "query": "SELECT * FORM users"
    },
    "request_id": "req_abc123",
    "timestamp": "2024-01-15T10:30:00Z"
  }
}
```

### Error Codes

- `AUTHENTICATION_REQUIRED`: Missing or invalid authentication
- `AUTHORIZATION_FAILED`: Insufficient permissions
- `RATE_LIMIT_EXCEEDED`: Rate limit exceeded
- `INVALID_REQUEST`: Malformed request body or parameters
- `QUERY_EXECUTION_ERROR`: Database query execution failed
- `TRANSACTION_ERROR`: Transaction operation failed
- `DATABASE_UNAVAILABLE`: Database connection failed
- `INTERNAL_SERVER_ERROR`: Unexpected server error

### HTTP Status Codes

- `200 OK`: Successful request
- `201 Created`: Resource created successfully
- `400 Bad Request`: Invalid request parameters
- `401 Unauthorized`: Authentication required or failed
- `403 Forbidden`: Insufficient permissions
- `404 Not Found`: Resource not found
- `429 Too Many Requests`: Rate limit exceeded
- `500 Internal Server Error`: Server error
- `503 Service Unavailable`: Service temporarily unavailable

### Error Context

- Request ID for tracing
- Detailed error messages (sanitized in production)
- Stack traces (development only)
- Suggested actions for resolution
- Links to documentation

## Documentation

### OpenAPI/Swagger Specification

**Automatic Generation:**
- OpenAPI 3.0 specification generated from code
- Type-safe schema definitions
- Request/response examples
- Authentication requirements
- Rate limit information

**Interactive Documentation:**
- Swagger UI at `/api/docs`
- Try-it-out functionality
- Authentication integration
- Example requests and responses

**Specification Endpoint:**
- OpenAPI JSON at `/api/openapi.json`
- OpenAPI YAML at `/api/openapi.yaml`

### API Versioning

- URL-based versioning (`/api/v1/`, `/api/v2/`)
- Backward compatibility guarantees
- Deprecation notices in responses
- Migration guides for version upgrades

### Client Libraries

**Planned Support:**
- Rust client library
- Python client library
- JavaScript/TypeScript client library
- Go client library
- Auto-generated from OpenAPI specification

## Testing Strategy

### Unit Tests

- Handler function tests with mocked dependencies
- Middleware tests with test requests
- Authentication logic tests
- Rate limiting algorithm tests
- Error handling tests

### Integration Tests

**API Endpoint Tests:**
- Test all endpoints with valid requests
- Test error cases and edge conditions
- Test request validation
- Test response serialization

**Authentication Tests:**
- JWT token generation and validation
- Token refresh flow
- Token revocation
- OAuth2 flow integration
- API key authentication
- Permission enforcement

**Rate Limiting Tests:**
- Verify rate limits are enforced
- Test burst capacity
- Test limit reset
- Test distributed rate limiting with Redis
- Test graceful degradation

**Database Integration Tests:**
- Query execution through API
- Transaction management
- Connection pooling
- Error handling for database failures

### Load Testing

**Tools:**
- Apache Bench (ab)
- wrk
- Gatling
- k6

**Scenarios:**
- Sustained load testing
- Spike testing
- Stress testing
- Endurance testing

**Metrics:**
- Requests per second
- Response time percentiles (p50, p95, p99)
- Error rate
- Resource utilization (CPU, memory, connections)

### Security Testing

- Authentication bypass attempts
- Authorization bypass attempts
- SQL injection attempts (should be blocked)
- Rate limit bypass attempts
- CORS policy validation
- Security header validation

### Test Infrastructure

- Testcontainers for database setup
- Mock authentication server
- Mock rate limit store
- Test fixtures and factories
- Snapshot testing for API responses

## Configuration

### Environment Variables

```bash
# Server Configuration
SERVER_HOST=0.0.0.0
SERVER_PORT=8080
SERVER_WORKERS=4

# Database Configuration
DATABASE_URL=postgresql://user:pass@localhost/db
DATABASE_POOL_SIZE=20

# Authentication
JWT_SECRET=your-secret-key
JWT_EXPIRATION=3600
OAUTH2_CLIENT_ID=your-client-id
OAUTH2_CLIENT_SECRET=your-client-secret

# Rate Limiting
RATE_LIMIT_ENABLED=true
RATE_LIMIT_REDIS_URL=redis://localhost:6379

# Observability
LOG_LEVEL=info
METRICS_ENABLED=true
TRACING_ENABLED=true

# CORS
CORS_ALLOWED_ORIGINS=https://example.com,https://app.example.com
```

### Configuration File

```yaml
server:
  host: 0.0.0.0
  port: 8080
  workers: 4
  keep_alive: 75
  request_timeout: 30

database:
  url: postgresql://user:pass@localhost/db
  pool_size: 20
  connection_timeout: 5

authentication:
  jwt:
    secret: ${JWT_SECRET}
    algorithm: RS256
    expiration: 3600
  oauth2:
    enabled: true
    providers:
      - name: google
        client_id: ${GOOGLE_CLIENT_ID}
        client_secret: ${GOOGLE_CLIENT_SECRET}

rate_limiting:
  enabled: true
  redis_url: redis://localhost:6379
  default_limit: 1000
  default_window: 3600

cors:
  allowed_origins:
    - https://example.com
  allowed_methods:
    - GET
    - POST
  allowed_headers:
    - Authorization
    - Content-Type

logging:
  level: info
  format: json
  output: stdout
```

## Performance Considerations

- **Async/Await**: Non-blocking I/O throughout
- **Connection Pooling**: Reuse database connections
- **Response Caching**: Cache frequently accessed data
- **Compression**: Reduce response size
- **Query Optimization**: Leverage core query optimizer
- **Horizontal Scaling**: Stateless design for easy scaling
- **Load Balancing**: Support for multiple instances

## Security Considerations

- **HTTPS Only**: Enforce TLS in production
- **Security Headers**: HSTS, CSP, X-Frame-Options
- **Input Validation**: Strict request validation
- **SQL Injection Prevention**: Parameterized queries only
- **Rate Limiting**: Prevent abuse and DDoS
- **Audit Logging**: Log all security-relevant events
- **Secret Management**: Never log or expose secrets

## Deployment

### Docker

```dockerfile
FROM rust:latest as builder
WORKDIR /app
COPY . .
RUN cargo build --release --bin universal-db-web-api

FROM debian:bookworm-slim
COPY --from=builder /app/target/release/universal-db-web-api /usr/local/bin/
EXPOSE 8080
CMD ["universal-db-web-api"]
```

### Kubernetes

- Deployment with multiple replicas
- Service for load balancing
- Ingress for external access
- ConfigMap for configuration
- Secret for sensitive data
- HorizontalPodAutoscaler for auto-scaling

## Future Enhancements

- GraphQL API support
- WebSocket support for real-time queries
- Server-Sent Events (SSE) for streaming results
- gRPC API for high-performance clients
- API gateway integration (Kong, Tyk)
- Advanced query result pagination
- Query result streaming for large datasets
- Multi-tenancy support
- API usage analytics and billing
- Custom plugin system for middleware

## Dependencies

- **axum** or **actix-web**: Web framework
- **tokio**: Async runtime
- **tower**: Middleware framework
- **jsonwebtoken**: JWT handling
- **oauth2**: OAuth2 client
- **redis**: Rate limiting backend
- **prometheus**: Metrics collection
- **tracing**: Structured logging
- **serde**: Serialization
- **utoipa**: OpenAPI generation

## Contributing

Contributions are welcome! Please ensure:
- All endpoints have OpenAPI documentation
- Authentication and authorization are properly tested
- Rate limiting is configured appropriately
- Error handling follows the standard format
- Integration tests cover new functionality
- Performance impact is measured

## License

Dual-licensed under MIT OR Apache-2.0