# Multi-Language FFI Bindings

[![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](../LICENSE-MIT)
[![Rust Version](https://img.shields.io/badge/rust-1.70%2B-orange.svg)](https://www.rust-lang.org)

Foreign Function Interface (FFI) bindings enabling the Universal Database Abstraction Layer to be used from C, Python, Java, Go, JavaScript/WebAssembly, and other languages.

## Purpose

This crate provides comprehensive multi-language bindings that allow developers to use the Universal Database Abstraction Layer from virtually any programming language. The FFI layer is designed with memory safety, performance, and idiomatic language integration as core principles.

**Key Goals:**
- **Universal Access**: Enable usage from C, Python, Java, Go, JavaScript, and more
- **Memory Safety**: Guarantee memory safety across language boundaries
- **Zero-Copy**: Minimize data copying between languages where possible
- **Idiomatic APIs**: Provide language-specific wrappers that feel native
- **Error Transparency**: Propagate errors appropriately for each language
- **Performance**: Minimal overhead compared to native Rust usage

## Architecture Overview

### Layered Design

The FFI bindings follow a layered architecture:

```
┌─────────────────────────────────────────────────────────┐
│  Language-Specific Wrappers (Python, Java, Go, JS)     │
│  - Idiomatic APIs                                       │
│  - Language-native error handling                       │
│  - Memory management integration                        │
└─────────────────────────────────────────────────────────┘
                          ▼
┌─────────────────────────────────────────────────────────┐
│  C-Compatible API Layer                                 │
│  - Opaque handles                                       │
│  - C-compatible types                                   │
│  - Error codes                                          │
│  - Explicit memory management                           │
└─────────────────────────────────────────────────────────┘
                          ▼
┌─────────────────────────────────────────────────────────┐
│  Core Rust Implementation                               │
│  - universal-db-core                                    │
│  - universal-db-security                                │
│  - universal-db-cache, etc.                             │
└─────────────────────────────────────────────────────────┘
```

### Core Principles

1. **C-Compatible Foundation**: All FFI starts with a C-compatible API that serves as the foundation for all other language bindings.

2. **Language-Specific Wrappers**: Each target language has idiomatic wrappers that provide a natural developer experience.

3. **Memory Safety Guarantees**: Strict ownership tracking, null pointer validation, and panic catching ensure memory safety across boundaries.

4. **Error Handling Across Boundaries**: Errors are translated appropriately for each language (error codes for C, exceptions for Python/Java, error values for Go).

## Planned Directory Structure

```
ffi-bindings/
├── src/
│   ├── lib.rs              # FFI module entry point and common utilities
│   ├── c_api.rs            # C-compatible API using safer-ffi
│   ├── python_api.rs       # Python bindings using PyO3
│   ├── java_api.rs         # Java JNI bindings
│   ├── go_api.rs           # Go cgo-compatible bindings
│   ├── wasm_api.rs         # WebAssembly bindings
│   ├── error.rs            # FFI error handling and conversion
│   ├── types.rs            # FFI-safe type definitions
│   └── utils.rs            # Common FFI utilities
├── bindings/
│   ├── c/
│   │   ├── universal_db.h  # Generated C header file
│   │   └── examples/       # C usage examples
│   ├── python/
│   │   ├── universal_db/   # Python package
│   │   │   ├── __init__.py
│   │   │   ├── database.py
│   │   │   ├── security.py
│   │   │   └── types.py
│   │   ├── setup.py        # Python package setup
│   │   ├── pyproject.toml  # Modern Python packaging
│   │   └── examples/       # Python usage examples
│   ├── java/
│   │   ├── src/main/java/com/universaldb/
│   │   │   ├── Database.java
│   │   │   ├── Connection.java
│   │   │   ├── Transaction.java
│   │   │   └── Security.java
│   │   ├── pom.xml         # Maven configuration
│   │   ├── build.gradle    # Gradle configuration
│   │   └── examples/       # Java usage examples
│   ├── go/
│   │   ├── universaldb/
│   │   │   ├── database.go
│   │   │   ├── connection.go
│   │   │   ├── transaction.go
│   │   │   └── security.go
│   │   ├── go.mod          # Go module definition
│   │   └── examples/       # Go usage examples
│   └── javascript/
│       ├── src/
│       │   ├── index.ts    # TypeScript entry point
│       │   ├── database.ts
│       │   └── types.ts
│       ├── package.json    # npm package configuration
│       ├── tsconfig.json   # TypeScript configuration
│       └── examples/       # JavaScript/TypeScript examples
├── tests/
│   ├── c_tests/            # C API tests
│   ├── python_tests/       # Python binding tests
│   ├── java_tests/         # Java binding tests
│   ├── go_tests/           # Go binding tests
│   └── wasm_tests/         # WebAssembly tests
├── build.rs                # Build script for cbindgen
├── cbindgen.toml           # cbindgen configuration
└── Cargo.toml              # Crate configuration
```

## C API

The C API serves as the foundation for all other language bindings. It provides a stable, C-compatible interface that can be called from any language with C FFI support.

### Opaque Handles

All Rust types are exposed as opaque pointers to prevent direct memory access:

```c
// Opaque handle types
typedef struct UniversalDB UniversalDB;
typedef struct UniversalDBConnection UniversalDBConnection;
typedef struct UniversalDBTransaction UniversalDBTransaction;
typedef struct UniversalDBResultSet UniversalDBResultSet;
```

### C-Compatible Types

All function parameters and return values use C-compatible types:

```c
// Primitive types: int32_t, uint64_t, bool, char*, etc.
// Structs with C-compatible layout
typedef struct {
    const char* host;
    uint16_t port;
    const char* database;
    const char* username;
    const char* password;
} UniversalDBConfig;
```

### Error Handling

Functions return error codes with detailed error messages available through separate functions:

```c
// Error codes
typedef enum {
    UNIVERSAL_DB_OK = 0,
    UNIVERSAL_DB_ERROR_CONNECTION = 1,
    UNIVERSAL_DB_ERROR_QUERY = 2,
    UNIVERSAL_DB_ERROR_TRANSACTION = 3,
    UNIVERSAL_DB_ERROR_INVALID_PARAM = 4,
    UNIVERSAL_DB_ERROR_OUT_OF_MEMORY = 5,
    // ... more error codes
} UniversalDBErrorCode;

// Get last error message
const char* universal_db_last_error_message(void);
```

### Memory Management

Clear ownership semantics with explicit init/free functions:

```c
// Initialize database connection
UniversalDBErrorCode universal_db_init(
    const UniversalDBConfig* config,
    UniversalDB** db_out
);

// Free database connection
void universal_db_free(UniversalDB* db);

// Query execution
UniversalDBErrorCode universal_db_query(
    UniversalDB* db,
    const char* sql,
    UniversalDBResultSet** result_out
);

// Free result set
void universal_db_result_free(UniversalDBResultSet* result);
```

### Thread Safety

All C API functions are thread-safe unless explicitly documented otherwise. Connection pooling is handled internally with proper synchronization.

### Header Generation

C headers are automatically generated using `cbindgen` during the build process:

```toml
# cbindgen.toml
language = "C"
include_guard = "UNIVERSAL_DB_H"
autogen_warning = "/* Warning: This file is auto-generated. Do not edit manually. */"
```

## Python Bindings

Python bindings provide a Pythonic interface using PyO3, enabling seamless integration with Python applications.

### PyO3 Integration

Native Python extension module built with PyO3:

```python
# Compiled as a native extension
import universal_db

# Create database connection
db = universal_db.Database(
    host="localhost",
    port=5432,
    database="mydb",
    username="user",
    password="pass"
)
```

### Pythonic API

Idiomatic Python interface with classes, methods, and properties:

```python
# Context manager support
with db.transaction() as txn:
    txn.execute("INSERT INTO users (name) VALUES (?)", ["Alice"])
    txn.commit()

# Iterator support for result sets
for row in db.query("SELECT * FROM users"):
    print(row['name'])

# Property access
print(db.connection_count)
print(db.is_connected)
```

### Type Hints

Full type annotation support for IDE integration and type checking:

```python
from typing import List, Dict, Any, Optional
from universal_db import Database, Transaction, ResultSet

def get_users(db: Database) -> List[Dict[str, Any]]:
    result: ResultSet = db.query("SELECT * FROM users")
    return list(result)
```

### Async Support

Python async/await integration for asynchronous operations:

```python
import asyncio
from universal_db import AsyncDatabase

async def main():
    db = await AsyncDatabase.connect(
        host="localhost",
        database="mydb"
    )
    
    async with db.transaction() as txn:
        await txn.execute("INSERT INTO users (name) VALUES (?)", ["Bob"])
        await txn.commit()
    
    async for row in db.query("SELECT * FROM users"):
        print(row['name'])

asyncio.run(main())
```

### Error Handling

Python exceptions for errors with detailed error information:

```python
from universal_db import (
    DatabaseError,
    ConnectionError,
    QueryError,
    TransactionError
)

try:
    db.query("INVALID SQL")
except QueryError as e:
    print(f"Query failed: {e}")
    print(f"Error code: {e.code}")
    print(f"SQL state: {e.sql_state}")
```

### Documentation

Comprehensive docstrings for all public APIs:

```python
class Database:
    """
    Main database connection class.
    
    Provides methods for executing queries, managing transactions,
    and configuring database behavior.
    
    Args:
        host: Database host address
        port: Database port number
        database: Database name
        username: Authentication username
        password: Authentication password
        
    Example:
        >>> db = Database(host="localhost", database="mydb")
        >>> result = db.query("SELECT * FROM users")
        >>> for row in result:
        ...     print(row['name'])
    """
```

## Java Bindings

Java bindings provide an object-oriented API using JNI (Java Native Interface).

### JNI Interface

Native methods bridge Java and Rust:

```java
public class Database implements AutoCloseable {
    private long nativeHandle;
    
    private native long nativeInit(String host, int port, String database);
    private native void nativeFree(long handle);
    private native ResultSet nativeQuery(long handle, String sql);
    
    static {
        System.loadLibrary("universal_db_jni");
    }
}
```

### Java Classes

Object-oriented Java API with familiar patterns:

```java
// Create database connection
Database db = new Database.Builder()
    .host("localhost")
    .port(5432)
    .database("mydb")
    .username("user")
    .password("pass")
    .build();

// Execute query
ResultSet results = db.query("SELECT * FROM users");
while (results.next()) {
    String name = results.getString("name");
    System.out.println(name);
}
```

### Exception Handling

Java exceptions for errors:

```java
try {
    db.query("INVALID SQL");
} catch (QueryException e) {
    System.err.println("Query failed: " + e.getMessage());
    System.err.println("Error code: " + e.getErrorCode());
}
```

### Resource Management

AutoCloseable for automatic cleanup:

```java
// Try-with-resources
try (Database db = new Database.Builder()
        .host("localhost")
        .database("mydb")
        .build()) {
    
    try (Transaction txn = db.beginTransaction()) {
        txn.execute("INSERT INTO users (name) VALUES (?)", "Alice");
        txn.commit();
    }
}
// Database and transaction automatically closed
```

### Maven/Gradle

Build configuration for easy integration:

```xml
<!-- Maven pom.xml -->
<dependency>
    <groupId>com.universaldb</groupId>
    <artifactId>universal-db-java</artifactId>
    <version>0.1.0</version>
</dependency>
```

```groovy
// Gradle build.gradle
dependencies {
    implementation 'com.universaldb:universal-db-java:0.1.0'
}
```

## Go Bindings

Go bindings provide an idiomatic Go interface using cgo.

### cgo Compatibility

Go bindings use cgo to call C API:

```go
package universaldb

/*
#cgo LDFLAGS: -luniversal_db
#include "universal_db.h"
*/
import "C"
import "unsafe"

type Database struct {
    handle *C.UniversalDB
}
```

### Go Idioms

Idiomatic Go interface following Go conventions:

```go
// Create database connection
db, err := universaldb.New(&universaldb.Config{
    Host:     "localhost",
    Port:     5432,
    Database: "mydb",
    Username: "user",
    Password: "pass",
})
if err != nil {
    log.Fatal(err)
}
defer db.Close()

// Execute query
rows, err := db.Query("SELECT * FROM users")
if err != nil {
    log.Fatal(err)
}
defer rows.Close()

for rows.Next() {
    var name string
    if err := rows.Scan(&name); err != nil {
        log.Fatal(err)
    }
    fmt.Println(name)
}
```

### Error Handling

Go error values with detailed error information:

```go
if err := db.Execute("INVALID SQL"); err != nil {
    if queryErr, ok := err.(*universaldb.QueryError); ok {
        fmt.Printf("Query failed: %s\n", queryErr.Message)
        fmt.Printf("Error code: %d\n", queryErr.Code)
    }
}
```

### Goroutine Safety

Thread-safe API for concurrent usage:

```go
// Safe to use from multiple goroutines
var wg sync.WaitGroup
for i := 0; i < 10; i++ {
    wg.Add(1)
    go func(id int) {
        defer wg.Done()
        db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %d", id))
    }(i)
}
wg.Wait()
```

### Go Modules

Go module configuration for dependency management:

```go
// go.mod
module github.com/myproject/app

go 1.21

require github.com/universaldb/universal-db-go v0.1.0
```

## WebAssembly Bindings

WebAssembly bindings enable usage in web browsers and Node.js.

### wasm-bindgen

JavaScript/TypeScript bindings using wasm-bindgen:

```typescript
import { Database, Query } from 'universal-db';

// Create database connection
const db = await Database.connect({
    host: 'localhost',
    port: 5432,
    database: 'mydb',
    username: 'user',
    password: 'pass'
});

// Execute query
const results = await db.query('SELECT * FROM users');
for (const row of results) {
    console.log(row.name);
}
```

### Browser Compatibility

Run in modern web browsers with WebAssembly support:

```html
<!DOCTYPE html>
<html>
<head>
    <script type="module">
        import init, { Database } from './universal_db.js';
        
        async function main() {
            await init();
            const db = await Database.connect({
                host: 'localhost',
                database: 'mydb'
            });
            // Use database...
        }
        
        main();
    </script>
</head>
<body></body>
</html>
```

### Node.js Support

Use in Node.js applications:

```javascript
// Node.js
const { Database } = require('universal-db');

async function main() {
    const db = await Database.connect({
        host: 'localhost',
        database: 'mydb'
    });
    
    const results = await db.query('SELECT * FROM users');
    console.log(results);
}

main();
```

### TypeScript Definitions

Full TypeScript type definitions for type safety:

```typescript
interface DatabaseConfig {
    host: string;
    port?: number;
    database: string;
    username?: string;
    password?: string;
}

interface ResultRow {
    [key: string]: any;
}

class Database {
    static connect(config: DatabaseConfig): Promise<Database>;
    query(sql: string, params?: any[]): Promise<ResultRow[]>;
    execute(sql: string, params?: any[]): Promise<number>;
    close(): Promise<void>;
}
```

## Memory Safety

Memory safety is paramount when crossing language boundaries. The FFI layer implements multiple safety mechanisms.

### Ownership Tracking

Clear ownership semantics across FFI boundary:

- **Rust owns data**: Rust allocates and frees memory, foreign code receives borrowed references
- **Foreign code owns data**: Foreign code allocates, Rust receives pointers but doesn't free
- **Explicit transfer**: Ownership transfer is explicit and documented

```rust
// Rust owns the database handle
#[no_mangle]
pub extern "C" fn universal_db_init(
    config: *const CConfig,
    db_out: *mut *mut CDatabase
) -> ErrorCode {
    // Rust allocates and owns the database
    let db = Box::new(Database::new(config));
    *db_out = Box::into_raw(db);
    ErrorCode::Ok
}

#[no_mangle]
pub extern "C" fn universal_db_free(db: *mut CDatabase) {
    // Rust frees the database
    if !db.is_null() {
        unsafe { Box::from_raw(db) };
    }
}
```

### Null Pointer Checks

Validate all pointers from foreign code:

```rust
#[no_mangle]
pub extern "C" fn universal_db_query(
    db: *mut CDatabase,
    sql: *const c_char,
    result_out: *mut *mut CResultSet
) -> ErrorCode {
    // Validate all pointers
    if db.is_null() || sql.is_null() || result_out.is_null() {
        return ErrorCode::InvalidParam;
    }
    
    // Safe to proceed
    // ...
}
```

### Panic Handling

Catch panics at FFI boundary to prevent unwinding into foreign code:

```rust
use std::panic::{catch_unwind, AssertUnwindSafe};

#[no_mangle]
pub extern "C" fn universal_db_query(
    db: *mut CDatabase,
    sql: *const c_char,
    result_out: *mut *mut CResultSet
) -> ErrorCode {
    let result = catch_unwind(AssertUnwindSafe(|| {
        // Actual implementation
        query_impl(db, sql, result_out)
    }));
    
    match result {
        Ok(code) => code,
        Err(_) => {
            set_last_error("Internal panic occurred");
            ErrorCode::InternalError
        }
    }
}
```

### Resource Cleanup

Ensure proper cleanup even on errors:

```rust
// RAII guard for cleanup
struct ResultSetGuard(*mut CResultSet);

impl Drop for ResultSetGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { universal_db_result_free(self.0) };
        }
    }
}

// Use guard to ensure cleanup
fn query_with_cleanup(db: *mut CDatabase, sql: &str) -> Result<(), Error> {
    let mut result = std::ptr::null_mut();
    let code = universal_db_query(db, sql.as_ptr(), &mut result);
    let _guard = ResultSetGuard(result); // Cleanup on drop
    
    if code != ErrorCode::Ok {
        return Err(Error::from_code(code));
    }
    
    // Process result...
    Ok(())
}
```

## Testing Strategy

Comprehensive testing ensures reliability across all language bindings.

### FFI API Tests

Test C API directly:

```rust
#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_database_init_and_free() {
        let config = CConfig {
            host: c_str("localhost"),
            port: 5432,
            database: c_str("test"),
            // ...
        };
        
        let mut db = std::ptr::null_mut();
        let code = universal_db_init(&config, &mut db);
        assert_eq!(code, ErrorCode::Ok);
        assert!(!db.is_null());
        
        universal_db_free(db);
    }
    
    #[test]
    fn test_null_pointer_handling() {
        let code = universal_db_query(
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut()
        );
        assert_eq!(code, ErrorCode::InvalidParam);
    }
}
```

### Language-Specific Integration Tests

Test each language binding:

```python
# Python tests
import unittest
from universal_db import Database, QueryError

class TestPythonBindings(unittest.TestCase):
    def test_connection(self):
        db = Database(host="localhost", database="test")
        self.assertTrue(db.is_connected)
    
    def test_query_error(self):
        db = Database(host="localhost", database="test")
        with self.assertRaises(QueryError):
            db.query("INVALID SQL")
```

```java
// Java tests
import org.junit.Test;
import static org.junit.Assert.*;

public class DatabaseTest {
    @Test
    public void testConnection() {
        try (Database db = new Database.Builder()
                .host("localhost")
                .database("test")
                .build()) {
            assertTrue(db.isConnected());
        }
    }
}
```

```go
// Go tests
func TestConnection(t *testing.T) {
    db, err := universaldb.New(&universaldb.Config{
        Host:     "localhost",
        Database: "test",
    })
    if err != nil {
        t.Fatal(err)
    }
    defer db.Close()
    
    if !db.IsConnected() {
        t.Error("Expected database to be connected")
    }
}
```

### Memory Leak Tests

Detect memory leaks using Valgrind and language-specific tools:

```bash
# Valgrind for C API
valgrind --leak-check=full ./c_test_binary

# Python memory profiling
python -m memory_profiler python_test.py

# Go race detector
go test -race ./...
```

### Cross-Language Compatibility Tests

Test interoperability between languages:

```python
# Python creates data
db = Database(host="localhost", database="test")
db.execute("INSERT INTO users (name) VALUES (?)", ["Alice"])
```

```java
// Java reads data
Database db = new Database.Builder()
    .host("localhost")
    .database("test")
    .build();
ResultSet results = db.query("SELECT * FROM users");
// Verify Alice exists
```

## Examples

Each language binding includes comprehensive examples demonstrating usage.

### C Examples

```c
// examples/c/basic_usage.c
#include "universal_db.h"
#include <stdio.h>

int main() {
    UniversalDBConfig config = {
        .host = "localhost",
        .port = 5432,
        .database = "mydb",
        .username = "user",
        .password = "pass"
    };
    
    UniversalDB* db = NULL;
    if (universal_db_init(&config, &db) != UNIVERSAL_DB_OK) {
        fprintf(stderr, "Failed to connect: %s\n", 
                universal_db_last_error_message());
        return 1;
    }
    
    UniversalDBResultSet* results = NULL;
    if (universal_db_query(db, "SELECT * FROM users", &results) == UNIVERSAL_DB_OK) {
        // Process results...
        universal_db_result_free(results);
    }
    
    universal_db_free(db);
    return 0;
}
```

### Python Examples

```python
# examples/python/basic_usage.py
from universal_db import Database

def main():
    # Connect to database
    db = Database(
        host="localhost",
        port=5432,
        database="mydb",
        username="user",
        password="pass"
    )
    
    # Execute query
    results = db.query("SELECT * FROM users")
    for row in results:
        print(f"User: {row['name']}, Email: {row['email']}")
    
    # Transaction example
    with db.transaction() as txn:
        txn.execute("INSERT INTO users (name, email) VALUES (?, ?)",
                   ["Alice", "alice@example.com"])
        txn.commit()

if __name__ == "__main__":
    main()
```

### Java Examples

```java
// examples/java/BasicUsage.java
import com.universaldb.Database;
import com.universaldb.ResultSet;
import com.universaldb.Transaction;

public class BasicUsage {
    public static void main(String[] args) {
        try (Database db = new Database.Builder()
                .host("localhost")
                .port(5432)
                .database("mydb")
                .username("user")
                .password("pass")
                .build()) {
            
            // Execute query
            ResultSet results = db.query("SELECT * FROM users");
            while (results.next()) {
                String name = results.getString("name");
                String email = results.getString("email");
                System.out.println("User: " + name + ", Email: " + email);
            }
            
            // Transaction example
            try (Transaction txn = db.beginTransaction()) {
                txn.execute("INSERT INTO users (name, email) VALUES (?, ?)",
                           "Alice", "alice@example.com");
                txn.commit();
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}
```

### Go Examples

```go
// examples/go/basic_usage.go
package main

import (
    "fmt"
    "log"
    "github.com/universaldb/universal-db-go"
)

func main() {
    // Connect to database
    db, err := universaldb.New(&universaldb.Config{
        Host:     "localhost",
        Port:     5432,
        Database: "mydb",
        Username: "user",
        Password: "pass",
    })
    if err != nil {
        log.Fatal(err)
    }
    defer db.Close()
    
    // Execute query
    rows, err := db.Query("SELECT * FROM users")
    if err != nil {
        log.Fatal(err)
    }
    defer rows.Close()
    
    for rows.Next() {
        var name, email string
        if err := rows.Scan(&name, &email); err != nil {
            log.Fatal(err)
        }
        fmt.Printf("User: %s, Email: %s\n", name, email)
    }
    
    // Transaction example
    txn, err := db.Begin()
    if err != nil {
        log.Fatal(err)
    }
    defer txn.Rollback()
    
    if err := txn.Execute("INSERT INTO users (name, email) VALUES (?, ?)",
                         "Alice", "alice@example.com"); err != nil {
        log.Fatal(err)
    }
    
    if err := txn.Commit(); err != nil {
        log.Fatal(err)
    }
}
```

### JavaScript/TypeScript Examples

```typescript
// examples/javascript/basic_usage.ts
import { Database } from 'universal-db';

async function main() {
    // Connect to database
    const db = await Database.connect({
        host: 'localhost',
        port: 5432,
        database: 'mydb',
        username: 'user',
        password: 'pass'
    });
    
    try {
        // Execute query
        const results = await db.query('SELECT * FROM users');
        for (const row of results) {
            console.log(`User: ${row.name}, Email: ${row.email}`);
        }
        
        // Transaction example
        const txn = await db.beginTransaction();
        try {
            await txn.execute(
                'INSERT INTO users (name, email) VALUES (?, ?)',
                ['Alice', 'alice@example.com']
            );
            await txn.commit();
        } catch (err) {
            await txn.rollback();
            throw err;
        }
    } finally {
        await db.close();
    }
}

main().catch(console.error);
```

## Building and Installation

### Building FFI Bindings

```bash
# Build all FFI bindings
cargo build --release --features all-bindings

# Build specific language bindings
cargo build --release --features c-bindings
cargo build --release --features python-bindings
cargo build --release --features java-bindings
cargo build --release --features go-bindings
cargo build --release --features wasm-bindings
```

### Installing Language Packages

```bash
# Python
cd bindings/python
pip install .

# Java (Maven)
cd bindings/java
mvn install

# Go
go get github.com/universaldb/universal-db-go

# JavaScript/TypeScript
cd bindings/javascript
npm install
npm run build
```

## Performance Considerations

- **Zero-Copy**: Minimize data copying between languages where possible
- **Batching**: Batch operations to reduce FFI overhead
- **Connection Pooling**: Reuse connections across FFI calls
- **Async Operations**: Use async APIs to avoid blocking foreign threads

## Security Considerations

- **Input Validation**: Validate all inputs from foreign code
- **Memory Safety**: Strict ownership tracking and null checks
- **Error Handling**: Never panic across FFI boundary
- **Credential Protection**: Secure handling of sensitive data

## Contributing

Contributions to FFI bindings are welcome! Please see the main [CONTRIBUTING.md](../CONTRIBUTING.md) for guidelines.

When adding new language bindings:
1. Follow the established patterns for memory safety
2. Provide comprehensive examples
3. Include thorough tests
4. Document all public APIs
5. Ensure cross-platform compatibility

## License

This crate is licensed under either of:

- MIT License ([LICENSE-MIT](../LICENSE-MIT))
- Apache License, Version 2.0 ([LICENSE-APACHE](../LICENSE-APACHE))

at your option.

## Related Documentation

- [Core Database Abstraction](../core/README.md)
- [Security Module](../security/README.md)
- [Architecture Documentation](../docs/architecture.md)
- [API Reference](../docs/api/)