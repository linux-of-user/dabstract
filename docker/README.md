# Docker and Kubernetes Deployment

This directory contains containerization and orchestration configuration for deploying the Universal Database Abstraction Layer in production and development environments.

## Overview

The deployment configuration supports multiple deployment scenarios:

- **Local Development**: Docker Compose setup with all required services
- **Production Deployment**: Kubernetes manifests for scalable, highly-available deployments
- **CI/CD Integration**: Optimized Docker images for automated builds and deployments

## Files

### Docker Configuration

- **`Dockerfile`**: Multi-stage Docker build for optimized production images
  - Builder stage with full Rust toolchain
  - Minimal runtime stage with only necessary dependencies
  - Security-hardened with non-root user
  - Optimized for layer caching and fast rebuilds

- **`docker-compose.yml`**: Complete local development environment
  - PostgreSQL, MySQL, MongoDB, Redis, Cassandra databases
  - Application container with hot-reload support
  - Prometheus and Grafana monitoring stack
  - Pre-configured networking and volumes

### Kubernetes Configuration

- **`kubernetes/deployment.yaml`**: Application deployment manifests
  - Replica configuration with rolling updates
  - Resource requests and limits
  - Health checks (liveness and readiness probes)
  - Security contexts and pod security policies

- **`kubernetes/service.yaml`**: Service definitions and networking
  - ClusterIP services for internal communication
  - LoadBalancer/Ingress for external access
  - ConfigMaps for application configuration
  - Secrets for sensitive data management

- **`kubernetes/ingress.yaml`**: Ingress configuration for external access
  - TLS/SSL termination
  - Path-based routing
  - Rate limiting and security policies

- **`kubernetes/configmap.yaml`**: Application configuration
  - Database connection strings
  - Feature flags
  - Environment-specific settings

- **`kubernetes/secret.yaml`**: Sensitive data management
  - Database credentials
  - API keys and tokens
  - TLS certificates

- **`kubernetes/pvc.yaml`**: Persistent volume claims
  - Database data persistence
  - Log storage
  - Backup storage

- **`kubernetes/hpa.yaml`**: Horizontal Pod Autoscaler
  - CPU-based autoscaling
  - Memory-based autoscaling
  - Custom metrics support

## Docker Image

### Multi-Stage Build

The Dockerfile uses a multi-stage build process to create minimal, secure production images:

1. **Builder Stage**:
   - Based on `rust:latest` with full toolchain
   - Copies source code and builds release binaries
   - Optimized dependency caching with separate Cargo.toml build
   - Strips debug symbols for smaller binaries

2. **Runtime Stage**:
   - Based on minimal `debian:bookworm-slim` or `alpine` image
   - Copies only compiled binaries from builder stage
   - Installs minimal runtime dependencies (OpenSSL, CA certificates)
   - Creates non-root user for security
   - Final image size: ~50-100MB (depending on base image)

### Security Features

- **Non-root user**: Application runs as unprivileged user
- **Minimal attack surface**: Only essential packages installed
- **Security scanning**: Compatible with Trivy, Snyk, and other scanners
- **Read-only root filesystem**: Enhanced security posture
- **No shell in production**: Reduces attack vectors

### Layer Caching Optimization

- Dependencies cached separately from application code
- Cargo registry and build cache optimized
- Fast incremental builds during development
- Efficient CI/CD pipeline integration

## Docker Compose

### Services

The `docker-compose.yml` provides a complete local development environment:

#### Database Services

- **PostgreSQL** (port 5432)
  - Version: 15-alpine
  - Persistent volume: `postgres_data`
  - Default database: `universal_db`
  - Health checks enabled

- **MySQL** (port 3306)
  - Version: 8.0
  - Persistent volume: `mysql_data`
  - Default database: `universal_db`
  - Character set: utf8mb4

- **MongoDB** (port 27017)
  - Version: 6.0
  - Persistent volume: `mongodb_data`
  - Replica set configuration for transactions
  - Authentication enabled

- **Redis** (port 6379)
  - Version: 7-alpine
  - Persistent volume: `redis_data`
  - AOF persistence enabled
  - Memory limit: 512MB

- **Cassandra** (port 9042) - Optional
  - Version: 4.1
  - Persistent volume: `cassandra_data`
  - Single-node configuration for development
  - JVM heap size: 1GB

#### Application Service

- **app**
  - Built from local Dockerfile
  - Depends on all database services
  - Environment variables for database connections
  - Volume mount for hot-reload during development
  - Exposed ports: 8080 (HTTP), 9090 (metrics)

#### Monitoring Stack

- **Prometheus** (port 9091)
  - Scrapes metrics from application
  - Persistent volume: `prometheus_data`
  - Retention: 15 days
  - Configuration via `prometheus.yml`

- **Grafana** (port 3000)
  - Pre-configured dashboards
  - Persistent volume: `grafana_data`
  - Default credentials: admin/admin
  - Prometheus datasource auto-configured

### Networks

- **app-network**: Bridge network for service communication
  - Automatic DNS resolution between services
  - Isolated from host network

### Volumes

Named volumes for data persistence:
- `postgres_data`: PostgreSQL data directory
- `mysql_data`: MySQL data directory
- `mongodb_data`: MongoDB data directory
- `redis_data`: Redis persistence files
- `cassandra_data`: Cassandra data directory
- `prometheus_data`: Prometheus time-series database
- `grafana_data`: Grafana dashboards and configuration

### Environment Variables

Configuration via `.env` file:
```env
# Database Credentials
POSTGRES_PASSWORD=secure_password
MYSQL_ROOT_PASSWORD=secure_password
MONGODB_ROOT_PASSWORD=secure_password

# Application Configuration
RUST_LOG=info
DATABASE_URL=postgres://user:pass@postgres:5432/universal_db
REDIS_URL=redis://redis:6379
MONGODB_URL=mongodb://root:pass@mongodb:27017

# Security
JWT_SECRET=your_jwt_secret
ENCRYPTION_KEY=your_encryption_key

# Feature Flags
ENABLE_CACHING=true
ENABLE_SHARDING=false
ENABLE_AUDIT_LOGGING=true
```

## Kubernetes Deployment

### Architecture

The Kubernetes deployment provides a production-ready, highly-available setup:

- **Multi-replica deployment**: 3+ replicas for high availability
- **Rolling updates**: Zero-downtime deployments
- **Health checks**: Automatic pod restart on failures
- **Resource management**: CPU and memory limits/requests
- **Horizontal autoscaling**: Automatic scaling based on load
- **Persistent storage**: StatefulSets for databases
- **Service mesh ready**: Compatible with Istio, Linkerd

### Deployment Manifests

#### Application Deployment

```yaml
# Key features:
- Replica count: 3 (configurable)
- Rolling update strategy: maxSurge=1, maxUnavailable=0
- Resource requests: 500m CPU, 512Mi memory
- Resource limits: 2 CPU, 2Gi memory
- Liveness probe: HTTP GET /health every 10s
- Readiness probe: HTTP GET /ready every 5s
- Security context: non-root user, read-only filesystem
```

#### Service Definitions

- **ClusterIP Service**: Internal service discovery
  - Port 8080 for HTTP API
  - Port 9090 for Prometheus metrics
  - Session affinity: ClientIP (optional)

- **LoadBalancer Service**: External access (cloud providers)
  - Automatic external IP allocation
  - Health check configuration
  - TLS termination at load balancer

#### ConfigMaps

Application configuration stored in ConfigMaps:
- Database connection strings (non-sensitive)
- Feature flags and toggles
- Logging configuration
- Cache settings
- Sharding configuration

#### Secrets

Sensitive data stored in Kubernetes Secrets:
- Database credentials (base64 encoded)
- API keys and tokens
- TLS certificates and private keys
- Encryption keys
- JWT signing keys

**Note**: Use external secret management (Vault, AWS Secrets Manager) for production.

#### Persistent Volume Claims

StatefulSets with persistent storage:
- **PostgreSQL**: 50Gi SSD storage
- **MongoDB**: 100Gi SSD storage
- **Redis**: 20Gi SSD storage
- **Application logs**: 10Gi storage
- **Backup storage**: 500Gi storage

Storage classes:
- `fast-ssd`: High-performance SSD for databases
- `standard`: Standard persistent disks for logs
- `backup`: Cost-effective storage for backups

#### Ingress Configuration

NGINX Ingress Controller configuration:
- **TLS/SSL**: Automatic certificate management with cert-manager
- **Path-based routing**: `/api/*` to application service
- **Rate limiting**: 100 requests/minute per IP
- **CORS**: Configurable CORS policies
- **Authentication**: OAuth2 proxy integration
- **Web Application Firewall**: ModSecurity rules

#### Horizontal Pod Autoscaler

Automatic scaling based on metrics:
- **CPU-based**: Scale when CPU > 70%
- **Memory-based**: Scale when memory > 80%
- **Custom metrics**: Query latency, queue depth
- **Min replicas**: 3
- **Max replicas**: 20
- **Scale-up policy**: Add 2 pods every 60s
- **Scale-down policy**: Remove 1 pod every 300s

### Database Deployment

For production, use managed database services or dedicated StatefulSets:

- **PostgreSQL**: Use CloudSQL, RDS, or PostgreSQL Operator
- **MongoDB**: Use MongoDB Atlas or MongoDB Operator
- **Redis**: Use ElastiCache, Redis Enterprise, or Redis Operator
- **Cassandra**: Use Cassandra Operator for multi-node clusters

## Usage Instructions

### Building Docker Image

#### Local Build

```bash
# Build the Docker image
docker build -t universal-db-abstraction:latest -f docker/Dockerfile .

# Build with specific target
docker build --target runtime -t universal-db-abstraction:latest .

# Build with build arguments
docker build --build-arg RUST_VERSION=1.75 -t universal-db-abstraction:latest .

# Multi-platform build (requires buildx)
docker buildx build --platform linux/amd64,linux/arm64 -t universal-db-abstraction:latest .
```

#### Optimized Build

```bash
# Enable BuildKit for better caching
export DOCKER_BUILDKIT=1

# Build with cache mount
docker build --cache-from universal-db-abstraction:cache -t universal-db-abstraction:latest .

# Push cache layers
docker build --cache-to type=registry,ref=universal-db-abstraction:cache .
```

#### Security Scanning

```bash
# Scan with Trivy
trivy image universal-db-abstraction:latest

# Scan with Snyk
snyk container test universal-db-abstraction:latest

# Scan with Docker Scout
docker scout cves universal-db-abstraction:latest
```

### Running with Docker Compose

#### Start All Services

```bash
# Start all services in detached mode
docker-compose up -d

# Start with build
docker-compose up -d --build

# View logs
docker-compose logs -f app

# View logs for specific service
docker-compose logs -f postgres
```

#### Development Workflow

```bash
# Start only databases
docker-compose up -d postgres mysql mongodb redis

# Run application locally (connects to Docker databases)
cargo run --bin universal-db-cli

# Restart application service
docker-compose restart app

# Rebuild and restart
docker-compose up -d --build app
```

#### Database Management

```bash
# Connect to PostgreSQL
docker-compose exec postgres psql -U postgres -d universal_db

# Connect to MySQL
docker-compose exec mysql mysql -u root -p universal_db

# Connect to MongoDB
docker-compose exec mongodb mongosh -u root -p

# Connect to Redis
docker-compose exec redis redis-cli

# Backup PostgreSQL
docker-compose exec postgres pg_dump -U postgres universal_db > backup.sql

# Restore PostgreSQL
docker-compose exec -T postgres psql -U postgres universal_db < backup.sql
```

#### Monitoring

```bash
# Access Prometheus
open http://localhost:9091

# Access Grafana
open http://localhost:3000

# View application metrics
curl http://localhost:9090/metrics
```

#### Cleanup

```bash
# Stop all services
docker-compose down

# Stop and remove volumes (WARNING: deletes all data)
docker-compose down -v

# Remove orphaned containers
docker-compose down --remove-orphans

# Clean up everything
docker-compose down -v --rmi all
```

### Deploying to Kubernetes

#### Prerequisites

```bash
# Install kubectl
curl -LO "https://dl.k8s.io/release/$(curl -L -s https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl"

# Install helm (optional)
curl https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash

# Verify cluster access
kubectl cluster-info
kubectl get nodes
```

#### Deploy Application

```bash
# Create namespace
kubectl create namespace universal-db

# Apply ConfigMaps and Secrets
kubectl apply -f docker/kubernetes/configmap.yaml -n universal-db
kubectl apply -f docker/kubernetes/secret.yaml -n universal-db

# Deploy application
kubectl apply -f docker/kubernetes/deployment.yaml -n universal-db
kubectl apply -f docker/kubernetes/service.yaml -n universal-db

# Deploy ingress
kubectl apply -f docker/kubernetes/ingress.yaml -n universal-db

# Deploy autoscaler
kubectl apply -f docker/kubernetes/hpa.yaml -n universal-db

# Verify deployment
kubectl get pods -n universal-db
kubectl get services -n universal-db
kubectl get ingress -n universal-db
```

#### Update Deployment

```bash
# Update image
kubectl set image deployment/universal-db-app app=universal-db-abstraction:v1.2.0 -n universal-db

# Rollout status
kubectl rollout status deployment/universal-db-app -n universal-db

# Rollback if needed
kubectl rollout undo deployment/universal-db-app -n universal-db

# View rollout history
kubectl rollout history deployment/universal-db-app -n universal-db
```

#### Scaling

```bash
# Manual scaling
kubectl scale deployment/universal-db-app --replicas=5 -n universal-db

# Verify autoscaler
kubectl get hpa -n universal-db

# View autoscaler events
kubectl describe hpa universal-db-app-hpa -n universal-db
```

#### Monitoring and Debugging

```bash
# View logs
kubectl logs -f deployment/universal-db-app -n universal-db

# View logs for specific pod
kubectl logs -f pod/universal-db-app-xxxxx -n universal-db

# Execute command in pod
kubectl exec -it pod/universal-db-app-xxxxx -n universal-db -- /bin/sh

# Port forward for local access
kubectl port-forward service/universal-db-app 8080:8080 -n universal-db

# View events
kubectl get events -n universal-db --sort-by='.lastTimestamp'

# Describe resources
kubectl describe deployment/universal-db-app -n universal-db
kubectl describe pod/universal-db-app-xxxxx -n universal-db
```

#### Configuration Management

```bash
# Update ConfigMap
kubectl edit configmap universal-db-config -n universal-db

# Update Secret
kubectl create secret generic universal-db-secrets \
  --from-literal=db-password=new_password \
  --dry-run=client -o yaml | kubectl apply -f - -n universal-db

# Restart pods to pick up new config
kubectl rollout restart deployment/universal-db-app -n universal-db

# View current configuration
kubectl get configmap universal-db-config -o yaml -n universal-db
```

#### Database Setup

```bash
# Deploy PostgreSQL (using operator or StatefulSet)
kubectl apply -f docker/kubernetes/postgres-statefulset.yaml -n universal-db

# Deploy MongoDB
kubectl apply -f docker/kubernetes/mongodb-statefulset.yaml -n universal-db

# Deploy Redis
kubectl apply -f docker/kubernetes/redis-statefulset.yaml -n universal-db

# Verify database pods
kubectl get statefulsets -n universal-db
kubectl get pvc -n universal-db
```

#### Backup and Restore

```bash
# Create backup job
kubectl apply -f docker/kubernetes/backup-cronjob.yaml -n universal-db

# Manual backup
kubectl create job --from=cronjob/universal-db-backup manual-backup-$(date +%s) -n universal-db

# Restore from backup
kubectl apply -f docker/kubernetes/restore-job.yaml -n universal-db

# View backup logs
kubectl logs job/universal-db-backup-xxxxx -n universal-db
```

#### Cleanup

```bash
# Delete all resources in namespace
kubectl delete namespace universal-db

# Delete specific resources
kubectl delete -f docker/kubernetes/ -n universal-db

# Delete persistent volumes (WARNING: deletes data)
kubectl delete pvc --all -n universal-db
```

## Configuration Management

### Environment-Specific Configuration

Use different configuration files for each environment:

```bash
# Development
docker-compose -f docker-compose.yml -f docker-compose.dev.yml up

# Staging
kubectl apply -f kubernetes/overlays/staging/ -n universal-db-staging

# Production
kubectl apply -f kubernetes/overlays/production/ -n universal-db-prod
```

### Secrets Management

#### Docker Compose

Use `.env` file (never commit to git):
```bash
# Create .env from template
cp .env.example .env
# Edit .env with actual values
```

#### Kubernetes

Use external secret management:

```bash
# Using Sealed Secrets
kubeseal --format=yaml < secret.yaml > sealed-secret.yaml
kubectl apply -f sealed-secret.yaml

# Using External Secrets Operator
kubectl apply -f external-secret.yaml

# Using Vault
vault kv put secret/universal-db/config db-password=xxx
```

### Feature Flags

Control features via environment variables or ConfigMaps:

```yaml
ENABLE_CACHING: "true"
ENABLE_SHARDING: "false"
ENABLE_AUDIT_LOGGING: "true"
ENABLE_ENCRYPTION: "true"
ENABLE_RBAC: "true"
LOG_LEVEL: "info"
MAX_CONNECTIONS: "100"
CACHE_TTL: "3600"
```

## Performance Tuning

### Docker

- Use multi-stage builds to minimize image size
- Enable BuildKit for better caching
- Use `.dockerignore` to exclude unnecessary files
- Pin base image versions for reproducibility

### Docker Compose

- Allocate sufficient resources to database containers
- Use volumes for data persistence
- Configure connection pools appropriately
- Enable health checks for automatic recovery

### Kubernetes

- Set appropriate resource requests and limits
- Use horizontal pod autoscaling
- Configure pod disruption budgets
- Use node affinity for database pods
- Enable cluster autoscaling
- Use persistent volumes with high IOPS

## Security Best Practices

### Docker

- Run as non-root user
- Use minimal base images (Alpine, Distroless)
- Scan images for vulnerabilities
- Sign images with Docker Content Trust
- Use read-only root filesystem
- Drop unnecessary capabilities

### Kubernetes

- Use Network Policies to restrict traffic
- Enable Pod Security Standards
- Use RBAC for access control
- Rotate secrets regularly
- Enable audit logging
- Use service mesh for mTLS
- Implement admission controllers

## Troubleshooting

### Common Issues

#### Docker Build Fails

```bash
# Clear build cache
docker builder prune -a

# Build without cache
docker build --no-cache -t universal-db-abstraction:latest .

# Check disk space
docker system df
docker system prune
```

#### Container Won't Start

```bash
# Check logs
docker logs container_name

# Inspect container
docker inspect container_name

# Check health
docker ps -a
```

#### Database Connection Issues

```bash
# Verify network connectivity
docker-compose exec app ping postgres

# Check database logs
docker-compose logs postgres

# Verify credentials
docker-compose exec postgres psql -U postgres -c "SELECT 1"
```

#### Kubernetes Pod Crashes

```bash
# Check pod status
kubectl describe pod pod_name -n universal-db

# View logs
kubectl logs pod_name -n universal-db --previous

# Check events
kubectl get events -n universal-db

# Verify resource limits
kubectl top pods -n universal-db
```

#### Performance Issues

```bash
# Check resource usage
docker stats
kubectl top pods -n universal-db
kubectl top nodes

# Profile application
docker-compose exec app cargo flamegraph

# Check database performance
docker-compose exec postgres pg_stat_statements
```

## CI/CD Integration

### GitHub Actions

```yaml
# Build and push Docker image
- name: Build Docker image
  run: docker build -t universal-db-abstraction:${{ github.sha }} .

- name: Push to registry
  run: docker push universal-db-abstraction:${{ github.sha }}

- name: Deploy to Kubernetes
  run: kubectl set image deployment/universal-db-app app=universal-db-abstraction:${{ github.sha }}
```

### GitLab CI

```yaml
build:
  script:
    - docker build -t $CI_REGISTRY_IMAGE:$CI_COMMIT_SHA .
    - docker push $CI_REGISTRY_IMAGE:$CI_COMMIT_SHA

deploy:
  script:
    - kubectl set image deployment/universal-db-app app=$CI_REGISTRY_IMAGE:$CI_COMMIT_SHA
```

## Additional Resources

- [Docker Documentation](https://docs.docker.com/)
- [Docker Compose Documentation](https://docs.docker.com/compose/)
- [Kubernetes Documentation](https://kubernetes.io/docs/)
- [Helm Documentation](https://helm.sh/docs/)
- [NGINX Ingress Controller](https://kubernetes.github.io/ingress-nginx/)
- [cert-manager](https://cert-manager.io/docs/)

## Support

For deployment issues or questions:
- Open an issue on GitHub
- Check the troubleshooting guide
- Review logs and metrics
- Consult the main project README

## License

This deployment configuration is part of the Universal Database Abstraction Layer project and is licensed under MIT OR Apache-2.0.