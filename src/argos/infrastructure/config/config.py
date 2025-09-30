"""
Configuration management for Argos.

This module handles configuration loading, validation, and management
for the Argos scanning platform.
"""

import os
import json
from typing import Dict, Any, Optional, List
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class DatabaseConfig:
    """Database configuration."""
    host: str = "localhost"
    port: int = 5432
    database: str = "argos"
    username: str = "argos"
    password: str = "argos"
    pool_size: int = 10
    max_overflow: int = 20


@dataclass
class ScannerConfig:
    """Scanner configuration."""
    timeout: int = 30
    max_concurrent_scans: int = 5
    retry_attempts: int = 3
    retry_delay: int = 5
    
    # DNS Scanner config
    dns_timeout: int = 10
    dns_resolver: str = "8.8.8.8"
    
    # SSL/TLS Scanner config
    ssl_timeout: int = 10
    ssl_verify_certificates: bool = True
    
    # Port Scanner config
    port_timeout: int = 30
    port_scan_delay: int = 1
    max_ports_per_scan: int = 1000
    
    # Web Scanner config
    web_timeout: int = 10
    web_max_redirects: int = 5
    web_user_agent: str = "Argos-Scanner/1.0"


@dataclass
class ScoringConfig:
    """Scoring configuration."""
    dns_weight: float = 0.20
    ssl_tls_weight: float = 0.30
    ports_weight: float = 0.30
    web_weight: float = 0.20
    
    # Severity penalties
    critical_penalty: int = 30
    high_penalty: int = 20
    medium_penalty: int = 10
    low_penalty: int = 5
    info_penalty: int = 1
    
    # Risk thresholds
    critical_threshold: int = 30
    high_threshold: int = 50
    medium_threshold: int = 70
    low_threshold: int = 85


@dataclass
class LoggingConfig:
    """Logging configuration."""
    level: str = "INFO"
    format: str = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    file_path: Optional[str] = None
    max_file_size: int = 10485760  # 10MB
    backup_count: int = 5


@dataclass
class RateLimitConfig:
    """Rate limiting configuration."""
    enabled: bool = True
    max_requests_per_minute: int = 60
    max_requests_per_hour: int = 1000
    max_requests_per_day: int = 10000
    
    # Per-IP limits
    max_requests_per_ip_per_minute: int = 10
    max_requests_per_ip_per_hour: int = 100
    max_requests_per_ip_per_day: int = 500


@dataclass
class SecurityConfig:
    """Security configuration."""
    allowed_domains: List[str] = field(default_factory=list)
    blocked_domains: List[str] = field(default_factory=list)
    allowed_ip_ranges: List[str] = field(default_factory=list)
    blocked_ip_ranges: List[str] = field(default_factory=list)
    
    # Scan restrictions
    max_scan_duration: int = 300  # 5 minutes
    max_findings_per_scan: int = 1000
    
    # API security
    api_key_required: bool = False
    api_key_header: str = "X-API-Key"


@dataclass
class ArgosConfig:
    """Main configuration class for Argos."""
    database: DatabaseConfig = field(default_factory=DatabaseConfig)
    scanner: ScannerConfig = field(default_factory=ScannerConfig)
    scoring: ScoringConfig = field(default_factory=ScoringConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    rate_limit: RateLimitConfig = field(default_factory=RateLimitConfig)
    security: SecurityConfig = field(default_factory=SecurityConfig)
    
    # General settings
    debug: bool = False
    environment: str = "development"
    version: str = "1.0.0"


class ConfigManager:
    """Configuration manager for Argos."""
    
    def __init__(self, config_file: Optional[str] = None):
        self.config_file = config_file or self._get_default_config_file()
        self.config = self._load_config()
    
    def _get_default_config_file(self) -> str:
        """Get default configuration file path."""
        # Check for config file in order of preference
        config_paths = [
            os.getenv("ARGOS_CONFIG_FILE"),
            "config/argos.json",
            "argos.json",
            "config.json"
        ]
        
        for path in config_paths:
            if path and os.path.exists(path):
                return path
        
        # Return default path for creation
        return "config/argos.json"
    
    def _load_config(self) -> ArgosConfig:
        """Load configuration from file or environment variables."""
        config_data = {}
        
        # Load from file if it exists
        if os.path.exists(self.config_file):
            try:
                with open(self.config_file, 'r') as f:
                    config_data = json.load(f)
            except Exception as e:
                print(f"Warning: Could not load config file {self.config_file}: {e}")
        
        # Override with environment variables
        config_data = self._load_from_environment(config_data)
        
        # Create configuration object
        return self._create_config_object(config_data)
    
    def _load_from_environment(self, config_data: Dict[str, Any]) -> Dict[str, Any]:
        """Load configuration from environment variables."""
        env_mappings = {
            # Database
            "ARGOS_DB_HOST": ("database", "host"),
            "ARGOS_DB_PORT": ("database", "port"),
            "ARGOS_DB_NAME": ("database", "database"),
            "ARGOS_DB_USER": ("database", "username"),
            "ARGOS_DB_PASSWORD": ("database", "password"),
            
            # Scanner
            "ARGOS_SCANNER_TIMEOUT": ("scanner", "timeout"),
            "ARGOS_SCANNER_MAX_CONCURRENT": ("scanner", "max_concurrent_scans"),
            
            # Scoring
            "ARGOS_SCORING_DNS_WEIGHT": ("scoring", "dns_weight"),
            "ARGOS_SCORING_SSL_WEIGHT": ("scoring", "ssl_tls_weight"),
            "ARGOS_SCORING_PORTS_WEIGHT": ("scoring", "ports_weight"),
            "ARGOS_SCORING_WEB_WEIGHT": ("scoring", "web_weight"),
            
            # General
            "ARGOS_DEBUG": ("debug",),
            "ARGOS_ENVIRONMENT": ("environment",),
        }
        
        for env_var, config_path in env_mappings.items():
            value = os.getenv(env_var)
            if value is not None:
                self._set_nested_value(config_data, config_path, value)
        
        return config_data
    
    def _set_nested_value(self, config_data: Dict[str, Any], path: tuple, value: Any) -> None:
        """Set nested configuration value."""
        current = config_data
        
        # Navigate to the parent of the target key
        for key in path[:-1]:
            if key not in current:
                current[key] = {}
            current = current[key]
        
        # Set the final value
        final_key = path[-1]
        
        # Convert value based on expected type
        if final_key in ["port", "timeout", "max_concurrent_scans", "retry_attempts", "retry_delay"]:
            current[final_key] = int(value)
        elif final_key in ["dns_weight", "ssl_tls_weight", "ports_weight", "web_weight"]:
            current[final_key] = float(value)
        elif final_key in ["debug"]:
            current[final_key] = value.lower() in ("true", "1", "yes", "on")
        else:
            current[final_key] = value
    
    def _create_config_object(self, config_data: Dict[str, Any]) -> ArgosConfig:
        """Create configuration object from data."""
        try:
            # Create nested config objects
            database_config = DatabaseConfig(**config_data.get("database", {}))
            scanner_config = ScannerConfig(**config_data.get("scanner", {}))
            scoring_config = ScoringConfig(**config_data.get("scoring", {}))
            logging_config = LoggingConfig(**config_data.get("logging", {}))
            rate_limit_config = RateLimitConfig(**config_data.get("rate_limit", {}))
            security_config = SecurityConfig(**config_data.get("security", {}))
            
            # Create main config object
            return ArgosConfig(
                database=database_config,
                scanner=scanner_config,
                scoring=scoring_config,
                logging=logging_config,
                rate_limit=rate_limit_config,
                security=security_config,
                debug=config_data.get("debug", False),
                environment=config_data.get("environment", "development"),
                version=config_data.get("version", "1.0.0")
            )
            
        except Exception as e:
            print(f"Warning: Error creating config object: {e}")
            return ArgosConfig()
    
    def save_config(self, config: ArgosConfig) -> None:
        """Save configuration to file."""
        try:
            # Ensure config directory exists
            config_dir = os.path.dirname(self.config_file)
            if config_dir and not os.path.exists(config_dir):
                os.makedirs(config_dir)
            
            # Convert config to dictionary
            config_dict = self._config_to_dict(config)
            
            # Save to file
            with open(self.config_file, 'w') as f:
                json.dump(config_dict, f, indent=2)
                
        except Exception as e:
            print(f"Error saving config: {e}")
    
    def _config_to_dict(self, config: ArgosConfig) -> Dict[str, Any]:
        """Convert configuration object to dictionary."""
        return {
            "database": {
                "host": config.database.host,
                "port": config.database.port,
                "database": config.database.database,
                "username": config.database.username,
                "password": config.database.password,
                "pool_size": config.database.pool_size,
                "max_overflow": config.database.max_overflow
            },
            "scanner": {
                "timeout": config.scanner.timeout,
                "max_concurrent_scans": config.scanner.max_concurrent_scans,
                "retry_attempts": config.scanner.retry_attempts,
                "retry_delay": config.scanner.retry_delay,
                "dns_timeout": config.scanner.dns_timeout,
                "dns_resolver": config.scanner.dns_resolver,
                "ssl_timeout": config.scanner.ssl_timeout,
                "ssl_verify_certificates": config.scanner.ssl_verify_certificates,
                "port_timeout": config.scanner.port_timeout,
                "port_scan_delay": config.scanner.port_scan_delay,
                "max_ports_per_scan": config.scanner.max_ports_per_scan,
                "web_timeout": config.scanner.web_timeout,
                "web_max_redirects": config.scanner.web_max_redirects,
                "web_user_agent": config.scanner.web_user_agent
            },
            "scoring": {
                "dns_weight": config.scoring.dns_weight,
                "ssl_tls_weight": config.scoring.ssl_tls_weight,
                "ports_weight": config.scoring.ports_weight,
                "web_weight": config.scoring.web_weight,
                "critical_penalty": config.scoring.critical_penalty,
                "high_penalty": config.scoring.high_penalty,
                "medium_penalty": config.scoring.medium_penalty,
                "low_penalty": config.scoring.low_penalty,
                "info_penalty": config.scoring.info_penalty,
                "critical_threshold": config.scoring.critical_threshold,
                "high_threshold": config.scoring.high_threshold,
                "medium_threshold": config.scoring.medium_threshold,
                "low_threshold": config.scoring.low_threshold
            },
            "logging": {
                "level": config.logging.level,
                "format": config.logging.format,
                "file_path": config.logging.file_path,
                "max_file_size": config.logging.max_file_size,
                "backup_count": config.logging.backup_count
            },
            "rate_limit": {
                "enabled": config.rate_limit.enabled,
                "max_requests_per_minute": config.rate_limit.max_requests_per_minute,
                "max_requests_per_hour": config.rate_limit.max_requests_per_hour,
                "max_requests_per_day": config.rate_limit.max_requests_per_day,
                "max_requests_per_ip_per_minute": config.rate_limit.max_requests_per_ip_per_minute,
                "max_requests_per_ip_per_hour": config.rate_limit.max_requests_per_ip_per_hour,
                "max_requests_per_ip_per_day": config.rate_limit.max_requests_per_ip_per_day
            },
            "security": {
                "allowed_domains": config.security.allowed_domains,
                "blocked_domains": config.security.blocked_domains,
                "allowed_ip_ranges": config.security.allowed_ip_ranges,
                "blocked_ip_ranges": config.security.blocked_ip_ranges,
                "max_scan_duration": config.security.max_scan_duration,
                "max_findings_per_scan": config.security.max_findings_per_scan,
                "api_key_required": config.security.api_key_required,
                "api_key_header": config.security.api_key_header
            },
            "debug": config.debug,
            "environment": config.environment,
            "version": config.version
        }
    
    def get_config(self) -> ArgosConfig:
        """Get current configuration."""
        return self.config
    
    def reload_config(self) -> None:
        """Reload configuration from file."""
        self.config = self._load_config()
    
    def validate_config(self) -> List[str]:
        """Validate configuration and return list of errors."""
        errors = []
        
        # Validate database config
        if not self.config.database.host:
            errors.append("Database host is required")
        
        if not 1 <= self.config.database.port <= 65535:
            errors.append("Database port must be between 1 and 65535")
        
        # Validate scanner config
        if self.config.scanner.timeout <= 0:
            errors.append("Scanner timeout must be positive")
        
        if self.config.scanner.max_concurrent_scans <= 0:
            errors.append("Max concurrent scans must be positive")
        
        # Validate scoring config
        total_weight = (
            self.config.scoring.dns_weight +
            self.config.scoring.ssl_tls_weight +
            self.config.scoring.ports_weight +
            self.config.scoring.web_weight
        )
        
        if not 0.99 <= total_weight <= 1.01:  # Allow small floating point errors
            errors.append("Scoring weights must sum to 1.0")
        
        # Validate thresholds
        thresholds = [
            self.config.scoring.critical_threshold,
            self.config.scoring.high_threshold,
            self.config.scoring.medium_threshold,
            self.config.scoring.low_threshold
        ]
        
        if not all(0 <= t <= 100 for t in thresholds):
            errors.append("All scoring thresholds must be between 0 and 100")
        
        if not thresholds == sorted(thresholds):
            errors.append("Scoring thresholds must be in ascending order")
        
        return errors


# Global configuration instance
config_manager = ConfigManager()
config = config_manager.get_config()
