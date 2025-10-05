# Command-Line Interface Tool

A comprehensive CLI tool for database management, migrations, monitoring, and administration across multiple database backends.

## Purpose

The `universal-db-cli` provides a unified command-line interface for managing databases through the Universal Database Abstraction Layer. It offers powerful tools for:

- Database initialization and configuration
- Schema migrations and version control
- Backup and restore operations
- Real-time monitoring and health checks
- Security and access control management
- Cache and sharding administration
- Ad-hoc query execution

## Architecture Overview

### Design Principles

- **Clap-based Command Structure**: Leverages the Clap crate for robust argument parsing, subcommands, and help generation
- **Subcommands for Different Operations**: Each major functionality is organized as a subcommand with its own options and flags
- **Configuration File Support**: Supports YAML, TOML, and JSON configuration files with environment variable overrides
- **Interactive and Non-Interactive Modes**: Provides both guided interactive setup and scriptable non-interactive execution

### Core Components

```
CLI Entry Point (main.rs)
    ├── Command Parser (Clap)
    ├── Configuration Manager
    ├── Output Formatter (Human/JSON/YAML)
    └── Subcommand Router
         ├── Init Command
         ├── Migrate Command
         ├── Backup/Restore Commands
         ├── Monitor Command
         ├── Query Command
         ├── Security Command
         ├── Cache Command
         └── Shard Command
```

## Planned Directory Structure

```
cli/
├── src/
│   ├── main.rs                    # CLI entry point with command parsing
│   ├── config.rs                  # Configuration management
│   ├── output.rs                  # Output formatting (human, JSON, YAML)
│   ├── error.rs                   # CLI-specific error types
│   ├── utils.rs                   # Utility functions
│   └── commands/                  # Subcommand implementations
│       ├── mod.rs                 # Command module exports
│       ├── init.rs                # Initialize database configuration
│       ├── migrate.rs             # Database migration commands
│       ├── backup.rs              # Backup and restore commands
│       ├── monitor.rs             # Monitoring and health check commands
│       ├── query.rs               # Ad-hoc query execution
│       ├── security.rs            # RBAC and security management
│       ├── cache.rs               # Cache management
│       └── shard.rs               # Sharding management
├── tests/
│   ├── integration/               # Integration tests
│   ├── command_tests.rs           # Command execution tests
│   └── config_tests.rs            # Configuration parsing tests
├── examples/
│   ├── basic_usage.sh             # Basic CLI usage examples
│   └── advanced_workflows.sh      # Advanced workflow examples
├── Cargo.toml
└── README.md
```

## Commands

### Global Options

Available for all commands:

```bash
--config <FILE>        # Path to configuration file (YAML/TOML/JSON)
--output <FORMAT>      # Output format: human, json, yaml (default: human)
--verbose, -v          # Enable verbose logging
--quiet, -q            # Suppress non-error output
--no-color             # Disable colored output
--help, -h             # Display help information
--version, -V          # Display version information
```

### `init` - Initialize Database Configuration

Initialize database configuration and connection settings.

#### Features

- **Interactive Setup**: Guided wizard for database configuration
- **Connection Testing**: Verify database connectivity before saving configuration
- **Configuration File Generation**: Create configuration file in YAML, TOML, or JSON format
- **Credential Management**: Secure credential storage with encryption support
- **Multi-Database Support**: Configure connections for multiple databases simultaneously

#### Usage

```bash
# Interactive mode (guided setup)
universal-db-cli init

# Non-interactive mode with flags
universal-db-cli init \
  --database postgres \
  --host localhost \
  --port 5432 \
  --username myuser \
  --password mypass \
  --database-name mydb \
  --output-file config.yaml

# Test connection without saving
universal-db-cli init --test-only

# Initialize with encryption enabled
universal-db-cli init --enable-encryption --encryption-key-file key.pem
```

#### Options

- `--database <TYPE>`: Database type (postgres, mysql, sqlite, mssql, mongodb, redis, etc.)
- `--host <HOST>`: Database host address
- `--port <PORT>`: Database port
- `--username <USER>`: Database username
- `--password <PASS>`: Database password (prompted securely if not provided)
- `--database-name <NAME>`: Database name
- `--output-file <FILE>`: Configuration file path (default: `db-config.yaml`)
- `--format <FORMAT>`: Configuration format (yaml, toml, json)
- `--test-only`: Test connection without saving configuration
- `--enable-encryption`: Enable encryption at rest
- `--enable-rbac`: Enable role-based access control
- `--enable-caching`: Enable caching layer
- `--enable-sharding`: Enable database sharding

#### Interactive Prompts

1. Select database type
2. Enter connection details (host, port, credentials)
3. Configure security features (encryption, RBAC, audit logging)
4. Configure performance features (caching, connection pooling)
5. Configure sharding (if applicable)
6. Test connection
7. Save configuration

### `migrate` - Database Migration Management

Manage database schema migrations with version control.

#### Features

- **Up**: Apply pending migrations in order
- **Down**: Rollback migrations
- **Status**: Show current migration status and pending migrations
- **Create**: Generate new migration files with templates
- **Redo**: Rollback and reapply the last migration
- **Version Control**: Track migration history and versions
- **Dry Run**: Preview migration changes without applying

#### Usage

```bash
# Apply all pending migrations
universal-db-cli migrate up

# Apply specific number of migrations
universal-db-cli migrate up --steps 3

# Rollback last migration
universal-db-cli migrate down

# Rollback specific number of migrations
universal-db-cli migrate down --steps 2

# Show migration status
universal-db-cli migrate status

# Create new migration
universal-db-cli migrate create --name add_users_table

# Redo last migration
universal-db-cli migrate redo

# Dry run (preview changes)
universal-db-cli migrate up --dry-run
```

#### Subcommands

**`migrate up`** - Apply pending migrations

- `--steps <N>`: Apply N migrations (default: all)
- `--target <VERSION>`: Migrate to specific version
- `--dry-run`: Preview changes without applying
- `--force`: Force migration even with warnings

**`migrate down`** - Rollback migrations

- `--steps <N>`: Rollback N migrations (default: 1)
- `--target <VERSION>`: Rollback to specific version
- `--all`: Rollback all migrations
- `--dry-run`: Preview changes without applying

**`migrate status`** - Show migration status

- `--verbose`: Show detailed migration information
- `--pending-only`: Show only pending migrations

**`migrate create`** - Create new migration

- `--name <NAME>`: Migration name (required)
- `--template <TYPE>`: Migration template (sql, rust)
- `--reversible`: Generate both up and down migrations

**`migrate redo`** - Rollback and reapply last migration

- `--steps <N>`: Redo N migrations

#### Migration File Structure

```
migrations/
├── 20240101_000001_initial_schema.sql
├── 20240101_000002_add_users_table.sql
├── 20240101_000003_add_indexes.sql
└── migration_history.json
```

### `backup` - Database Backup Operations

Create and manage database backups with compression and encryption.

#### Features

- **Full Backup**: Complete database backup
- **Incremental Backup**: Backup only changes since last backup
- **Compression**: Compress backup files (gzip, zstd, lz4)
- **Encryption**: Encrypt backup files with AES-256
- **Cloud Storage**: Upload to S3, Azure Blob Storage, Google Cloud Storage
- **Scheduling**: Schedule automatic backups
- **Verification**: Verify backup integrity

#### Usage

```bash
# Create full backup
universal-db-cli backup create --output backup.sql

# Create compressed backup
universal-db-cli backup create --output backup.sql.gz --compress gzip

# Create encrypted backup
universal-db-cli backup create --output backup.sql.enc --encrypt --key-file key.pem

# Create incremental backup
universal-db-cli backup create --incremental --output backup-inc.sql

# Upload to S3
universal-db-cli backup create --output backup.sql --upload s3://my-bucket/backups/

# List backups
universal-db-cli backup list

# Verify backup integrity
universal-db-cli backup verify --file backup.sql.gz
```

#### Options

- `--output <FILE>`: Backup file path
- `--compress <TYPE>`: Compression algorithm (gzip, zstd, lz4, none)
- `--encrypt`: Enable encryption
- `--key-file <FILE>`: Encryption key file
- `--incremental`: Create incremental backup
- `--upload <URI>`: Upload to cloud storage (s3://, azure://, gs://)
- `--tables <TABLES>`: Backup specific tables (comma-separated)
- `--exclude-tables <TABLES>`: Exclude specific tables
- `--parallel <N>`: Number of parallel backup threads

### `restore` - Database Restore Operations

Restore database from backup files.

#### Features

- **Full Restore**: Restore complete database
- **Partial Restore**: Restore specific tables or schemas
- **Point-in-Time Recovery**: Restore to specific timestamp
- **Dry Run**: Preview restore without applying changes
- **Cloud Download**: Download backups from cloud storage

#### Usage

```bash
# Restore from backup file
universal-db-cli restore --file backup.sql

# Restore compressed backup
universal-db-cli restore --file backup.sql.gz

# Restore encrypted backup
universal-db-cli restore --file backup.sql.enc --key-file key.pem

# Restore specific tables
universal-db-cli restore --file backup.sql --tables users,orders

# Download and restore from S3
universal-db-cli restore --download s3://my-bucket/backups/backup.sql.gz

# Dry run
universal-db-cli restore --file backup.sql --dry-run

# Point-in-time recovery
universal-db-cli restore --file backup.sql --point-in-time "2024-01-01 12:00:00"
```

#### Options

- `--file <FILE>`: Backup file path
- `--key-file <FILE>`: Decryption key file
- `--download <URI>`: Download from cloud storage
- `--tables <TABLES>`: Restore specific tables
- `--dry-run`: Preview restore without applying
- `--point-in-time <TIMESTAMP>`: Restore to specific timestamp
- `--force`: Force restore even with warnings
- `--parallel <N>`: Number of parallel restore threads

### `monitor` - Database Monitoring and Health Checks

Monitor database health, performance, and resource utilization.

#### Features

- **Health Check**: Database connectivity and health status
- **Performance Metrics**: Query performance, throughput, latency
- **Connection Pool Stats**: Active connections, pool utilization
- **Cache Statistics**: Cache hit rates, eviction stats, memory usage
- **Shard Status**: Shard health, distribution, rebalancing status
- **Real-Time Monitoring**: Continuous monitoring with live updates
- **Alerting**: Configure alerts for threshold violations

#### Usage

```bash
# Basic health check
universal-db-cli monitor health

# Show performance metrics
universal-db-cli monitor metrics

# Show connection pool statistics
universal-db-cli monitor connections

# Show cache statistics
universal-db-cli monitor cache

# Show shard status
universal-db-cli monitor shards

# Real-time monitoring (continuous updates)
universal-db-cli monitor watch --interval 5s

# Export metrics to Prometheus
universal-db-cli monitor export --format prometheus --output metrics.txt
```

#### Subcommands

**`monitor health`** - Database health check

- `--timeout <DURATION>`: Health check timeout (default: 5s)
- `--detailed`: Show detailed health information

**`monitor metrics`** - Performance metrics

- `--interval <DURATION>`: Metrics collection interval
- `--duration <DURATION>`: Total monitoring duration
- `--export <FILE>`: Export metrics to file

**`monitor connections`** - Connection pool statistics

- `--pool <NAME>`: Monitor specific connection pool
- `--watch`: Continuous monitoring

**`monitor cache`** - Cache statistics

- `--cache <NAME>`: Monitor specific cache (redis, memory)
- `--detailed`: Show detailed cache statistics

**`monitor shards`** - Shard status

- `--shard <ID>`: Monitor specific shard
- `--topology`: Show shard topology

**`monitor watch`** - Real-time monitoring

- `--interval <DURATION>`: Update interval (default: 1s)
- `--metrics <LIST>`: Metrics to display (comma-separated)

#### Output Example

```
Database Health Status
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Status:              ✓ Healthy
Uptime:              5d 12h 34m
Active Connections:  45 / 100
Query Throughput:    1,234 queries/sec
Avg Query Latency:   12.5ms
Cache Hit Rate:      94.2%
Shard Status:        All shards healthy (8/8)
```

### `query` - Ad-Hoc Query Execution

Execute SQL queries directly from the command line.

#### Features

- **Interactive Mode**: SQL REPL with history and auto-completion
- **File Execution**: Execute queries from SQL files
- **Parameterized Queries**: Support for query parameters
- **Result Formatting**: Multiple output formats (table, JSON, CSV)
- **Transaction Support**: Execute queries within transactions
- **Query Timing**: Display query execution time

#### Usage

```bash
# Execute single query
universal-db-cli query "SELECT * FROM users WHERE id = 1"

# Execute query from file
universal-db-cli query --file query.sql

# Interactive mode (SQL REPL)
universal-db-cli query --interactive

# Parameterized query
universal-db-cli query "SELECT * FROM users WHERE id = ?" --params 1

# Output as JSON
universal-db-cli query "SELECT * FROM users" --output json

# Execute within transaction
universal-db-cli query --file queries.sql --transaction

# Show query execution plan
universal-db-cli query "SELECT * FROM users" --explain
```

#### Options

- `--file <FILE>`: Execute queries from file
- `--interactive, -i`: Start interactive SQL REPL
- `--params <VALUES>`: Query parameters (comma-separated)
- `--output <FORMAT>`: Output format (table, json, csv, yaml)
- `--transaction`: Execute within transaction
- `--explain`: Show query execution plan
- `--timing`: Display query execution time
- `--limit <N>`: Limit result rows

### `security` - Security and Access Control Management

Manage RBAC roles, permissions, and security policies.

#### Features

- **Role Management**: Create, update, delete roles
- **Permission Management**: Assign and revoke permissions
- **User Management**: Manage user accounts and credentials
- **Policy Management**: Define and enforce security policies
- **Audit Log Review**: View and analyze audit logs
- **Compliance Reports**: Generate compliance reports

#### Usage

```bash
# Create role
universal-db-cli security role create --name admin --permissions read,write,delete

# Assign role to user
universal-db-cli security role assign --user john --role admin

# List roles
universal-db-cli security role list

# Create user
universal-db-cli security user create --username john --email john@example.com

# Grant permission
universal-db-cli security permission grant --user john --resource users --action read

# Revoke permission
universal-db-cli security permission revoke --user john --resource users --action delete

# View audit logs
universal-db-cli security audit logs --user john --from "2024-01-01" --to "2024-01-31"

# Generate compliance report
universal-db-cli security compliance report --standard gdpr --output report.pdf
```

#### Subcommands

**`security role`** - Role management

- `create`: Create new role
- `delete`: Delete role
- `list`: List all roles
- `assign`: Assign role to user
- `unassign`: Remove role from user

**`security user`** - User management

- `create`: Create new user
- `delete`: Delete user
- `list`: List all users
- `update`: Update user details

**`security permission`** - Permission management

- `grant`: Grant permission
- `revoke`: Revoke permission
- `list`: List permissions

**`security audit`** - Audit log management

- `logs`: View audit logs
- `export`: Export audit logs

**`security compliance`** - Compliance management

- `report`: Generate compliance report
- `validate`: Validate compliance status

### `cache` - Cache Management

Manage caching layer, statistics, and operations.

#### Features

- **Clear Cache**: Clear all or specific cache entries
- **Cache Statistics**: View hit rates, eviction stats, memory usage
- **Cache Warming**: Preload frequently accessed data
- **Invalidation**: Invalidate cache entries by pattern
- **Configuration**: Update cache configuration dynamically

#### Usage

```bash
# Show cache statistics
universal-db-cli cache stats

# Clear all cache
universal-db-cli cache clear --all

# Clear specific cache entries
universal-db-cli cache clear --pattern "users:*"

# Warm cache with frequently accessed data
universal-db-cli cache warm --queries queries.sql

# Invalidate cache entries
universal-db-cli cache invalidate --pattern "users:*"

# Update cache configuration
universal-db-cli cache config --max-size 1GB --ttl 3600s
```

#### Subcommands

**`cache stats`** - Cache statistics

- `--cache <NAME>`: Show stats for specific cache
- `--detailed`: Show detailed statistics

**`cache clear`** - Clear cache

- `--all`: Clear all cache entries
- `--pattern <PATTERN>`: Clear entries matching pattern
- `--cache <NAME>`: Clear specific cache

**`cache warm`** - Cache warming

- `--queries <FILE>`: SQL file with queries to warm
- `--tables <TABLES>`: Warm specific tables

**`cache invalidate`** - Invalidate cache

- `--pattern <PATTERN>`: Invalidate entries matching pattern
- `--all`: Invalidate all entries

**`cache config`** - Cache configuration

- `--max-size <SIZE>`: Maximum cache size
- `--ttl <DURATION>`: Default TTL for cache entries
- `--eviction-policy <POLICY>`: Eviction policy (lru, lfu, ttl)

### `shard` - Sharding Management

Manage database sharding, rebalancing, and shard operations.

#### Features

- **Add Shard**: Add new shard to cluster
- **Remove Shard**: Remove shard from cluster
- **Rebalance**: Rebalance data across shards
- **Shard Status**: View shard health and distribution
- **Shard Routing**: Test query routing logic
- **Migration**: Migrate data between shards

#### Usage

```bash
# Add new shard
universal-db-cli shard add --host shard3.example.com --port 5432

# Remove shard
universal-db-cli shard remove --shard-id shard-3

# Rebalance shards
universal-db-cli shard rebalance

# Show shard status
universal-db-cli shard status

# Test query routing
universal-db-cli shard route --query "SELECT * FROM users WHERE id = 123"

# Migrate data between shards
universal-db-cli shard migrate --from shard-1 --to shard-2 --key-range "1000-2000"
```

#### Subcommands

**`shard add`** - Add new shard

- `--host <HOST>`: Shard host
- `--port <PORT>`: Shard port
- `--weight <WEIGHT>`: Shard weight for routing

**`shard remove`** - Remove shard

- `--shard-id <ID>`: Shard ID to remove
- `--migrate-to <ID>`: Migrate data to this shard

**`shard rebalance`** - Rebalance shards

- `--strategy <STRATEGY>`: Rebalancing strategy
- `--dry-run`: Preview rebalancing without applying

**`shard status`** - Shard status

- `--shard-id <ID>`: Show status for specific shard
- `--detailed`: Show detailed shard information

**`shard route`** - Test query routing

- `--query <SQL>`: SQL query to test
- `--explain`: Show routing decision details

**`shard migrate`** - Migrate data

- `--from <ID>`: Source shard
- `--to <ID>`: Destination shard
- `--key-range <RANGE>`: Key range to migrate

## Configuration

### Configuration File Support

The CLI supports multiple configuration file formats:

- **YAML**: `config.yaml` (recommended)
- **TOML**: `config.toml`
- **JSON**: `config.json`

### Configuration File Example (YAML)

```yaml
database:
  type: postgres
  host: localhost
  port: 5432
  username: myuser
  password: ${DB_PASSWORD}  # Environment variable
  database: mydb
  pool:
    max_connections: 100
    min_connections: 10
    connection_timeout: 30s

security:
  encryption:
    enabled: true
    algorithm: aes-256-gcm
    key_file: /path/to/key.pem
  rbac:
    enabled: true
    default_role: readonly
  audit:
    enabled: true
    log_file: /var/log/db-audit.log

caching:
  enabled: true
  backend: redis
  redis:
    host: localhost
    port: 6379
  ttl: 3600s
  max_size: 1GB

sharding:
  enabled: true
  strategy: consistent-hash
  shards:
    - id: shard-1
      host: shard1.example.com
      port: 5432
      weight: 1
    - id: shard-2
      host: shard2.example.com
      port: 5432
      weight: 1

logging:
  level: info
  format: json
  output: stdout
```

### Environment Variables

Configuration values can be overridden using environment variables:

```bash
export DB_HOST=localhost
export DB_PORT=5432
export DB_USERNAME=myuser
export DB_PASSWORD=secret
export DB_NAME=mydb
export DB_POOL_MAX_CONNECTIONS=100
export CACHE_ENABLED=true
export CACHE_BACKEND=redis
export SHARDING_ENABLED=true
```

### Command-Line Overrides

Configuration can be overridden via command-line flags:

```bash
universal-db-cli query "SELECT * FROM users" \
  --config config.yaml \
  --database-host localhost \
  --database-port 5432 \
  --cache-enabled false
```

### Configuration Priority

Configuration values are resolved in the following order (highest to lowest priority):

1. Command-line flags
2. Environment variables
3. Configuration file
4. Default values

## Output Formats

### Human-Readable Format (Default)

Formatted tables with colors and borders for terminal display:

```
┌────┬──────────┬─────────────────────┐
│ ID │ Name     │ Email               │
├────┼──────────┼─────────────────────┤
│ 1  │ John Doe │ john@example.com    │
│ 2  │ Jane Doe │ jane@example.com    │
└────┴──────────┴─────────────────────┘
```

### JSON Format

Machine-readable JSON output:

```json
{
  "status": "success",
  "data": [
    {
      "id": 1,
      "name": "John Doe",
      "email": "john@example.com"
    },
    {
      "id": 2,
      "name": "Jane Doe",
      "email": "jane@example.com"
    }
  ],
  "metadata": {
    "rows": 2,
    "execution_time_ms": 12.5
  }
}
```

### YAML Format

YAML output for configuration and structured data:

```yaml
status: success
data:
  - id: 1
    name: John Doe
    email: john@example.com
  - id: 2
    name: Jane Doe
    email: jane@example.com
metadata:
  rows: 2
  execution_time_ms: 12.5
```

### CSV Format

CSV output for data export:

```csv
id,name,email
1,John Doe,john@example.com
2,Jane Doe,jane@example.com
```

## Testing Strategy

### Command Integration Tests

Test complete command execution flows:

```rust
#[test]
fn test_init_command_interactive() {
    // Test interactive initialization
}

#[test]
fn test_migrate_up_command() {
    // Test migration application
}

#[test]
fn test_backup_create_command() {
    // Test backup creation
}

#[test]
fn test_query_execution() {
    // Test query execution
}
```

### Configuration Parsing Tests

Test configuration file parsing and validation:

```rust
#[test]
fn test_yaml_config_parsing() {
    // Test YAML configuration parsing
}

#[test]
fn test_environment_variable_override() {
    // Test environment variable overrides
}

#[test]
fn test_command_line_override() {
    // Test command-line flag overrides
}
```

### Mock Database Tests

Test CLI commands with mock database connections:

```rust
#[test]
fn test_health_check_with_mock_db() {
    // Test health check with mock database
}

#[test]
fn test_query_execution_with_mock_db() {
    // Test query execution with mock database
}
```

### Output Format Tests

Test different output formats:

```rust
#[test]
fn test_json_output_format() {
    // Test JSON output formatting
}

#[test]
fn test_yaml_output_format() {
    // Test YAML output formatting
}

#[test]
fn test_table_output_format() {
    // Test human-readable table formatting
}
```

### Error Handling Tests

Test error scenarios and error messages:

```rust
#[test]
fn test_connection_failure_error() {
    // Test connection failure handling
}

#[test]
fn test_invalid_query_error() {
    // Test invalid query error handling
}

#[test]
fn test_permission_denied_error() {
    // Test permission denied error handling
}
```

## Installation

### From Source

```bash
# Clone repository
git clone https://github.com/yourusername/universal-db-abstraction-layer.git
cd universal-db-abstraction-layer

# Build CLI
cargo build --release --package universal-db-cli

# Install globally
cargo install --path cli
```

### From Crates.io

```bash
cargo install universal-db-cli
```

### Binary Releases

Download pre-built binaries from the [releases page](https://github.com/yourusername/universal-db-abstraction-layer/releases).

## Usage Examples

### Basic Workflow

```bash
# 1. Initialize database configuration
universal-db-cli init

# 2. Run migrations
universal-db-cli migrate up

# 3. Check database health
universal-db-cli monitor health

# 4. Execute query
universal-db-cli query "SELECT * FROM users LIMIT 10"

# 5. Create backup
universal-db-cli backup create --output backup.sql.gz --compress gzip
```

### Advanced Workflow

```bash
# Configure multi-shard database
universal-db-cli init --enable-sharding

# Add shards
universal-db-cli shard add --host shard1.example.com --port 5432
universal-db-cli shard add --host shard2.example.com --port 5432

# Configure RBAC
universal-db-cli security role create --name admin --permissions all
universal-db-cli security user create --username admin --role admin

# Enable caching
universal-db-cli cache config --max-size 2GB --ttl 3600s

# Monitor in real-time
universal-db-cli monitor watch --interval 5s
```

## Dependencies

- **clap**: Command-line argument parsing
- **tokio**: Async runtime
- **config**: Configuration file management
- **dotenv**: Environment variable loading
- **serde**: Serialization/deserialization
- **serde_json**: JSON support
- **serde_yaml**: YAML support
- **toml**: TOML support
- **colored**: Colored terminal output
- **comfy-table**: Table formatting
- **indicatif**: Progress bars and spinners
- **dialoguer**: Interactive prompts

## Contributing

Contributions are welcome! Please see the [Contributing Guide](../CONTRIBUTING.md) for details.

## License

Dual-licensed under MIT OR Apache-2.0. See [LICENSE-MIT](../LICENSE-MIT) and [LICENSE-APACHE](../LICENSE-APACHE) for details.