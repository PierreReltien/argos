# Argos - Cybersecurity Scanning Platform
# Clean Architecture Implementation

# Project structure
src/
├── argos/
│   ├── __init__.py
│   ├── domain/           # Business logic and entities
│   │   ├── __init__.py
│   │   ├── entities/     # Domain entities
│   │   ├── value_objects/ # Value objects
│   │   ├── repositories/  # Repository interfaces
│   │   └── services/      # Domain services
│   ├── application/       # Use cases and application logic
│   │   ├── __init__.py
│   │   ├── use_cases/    # Application use cases
│   │   ├── interfaces/   # Application interfaces
│   │   └── dto/          # Data Transfer Objects
│   ├── infrastructure/   # External concerns
│   │   ├── __init__.py
│   │   ├── database/     # Database implementations
│   │   ├── scanners/     # Scanner implementations
│   │   ├── external/     # External API clients
│   │   └── config/       # Configuration
│   └── presentation/     # API and CLI
│       ├── __init__.py
│       ├── api/          # REST API
│       ├── cli/          # Command line interface
│       └── schemas/      # API schemas
├── tests/                # Test suite
├── docker/              # Docker configurations
├── docs/                # Documentation
└── scripts/             # Utility scripts

# Key principles:
# 1. Dependencies point inward (toward domain)
# 2. Domain layer has no external dependencies
# 3. Use dependency injection for loose coupling
# 4. Separate concerns clearly
# 5. Testable and maintainable code
