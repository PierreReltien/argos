"""
Value objects for the Argos domain.

Value objects are immutable objects that represent concepts in the domain
and are defined by their attributes rather than their identity.
"""

from dataclasses import dataclass
from typing import List, Optional
from enum import Enum


class Protocol(Enum):
    """Network protocols."""
    HTTP = "http"
    HTTPS = "https"
    FTP = "ftp"
    SSH = "ssh"
    SMTP = "smtp"
    DNS = "dns"
    LDAP = "ldap"
    MYSQL = "mysql"
    POSTGRESQL = "postgresql"
    REDIS = "redis"
    MONGODB = "mongodb"


@dataclass(frozen=True)
class IPAddress:
    """Represents an IP address."""
    value: str
    
    def __post_init__(self):
        """Validate IP address format."""
        if not self.value:
            raise ValueError("IP address cannot be empty")
        
        # Basic validation - could be enhanced with proper IP validation
        parts = self.value.split('.')
        if len(parts) != 4:
            raise ValueError("Invalid IP address format")
        
        for part in parts:
            if not part.isdigit() or not 0 <= int(part) <= 255:
                raise ValueError("Invalid IP address format")


@dataclass(frozen=True)
class DomainName:
    """Represents a domain name."""
    value: str
    
    def __post_init__(self):
        """Validate domain name format."""
        if not self.value:
            raise ValueError("Domain name cannot be empty")
        
        # Basic validation - could be enhanced with proper domain validation
        if not self.value.replace('.', '').replace('-', '').isalnum():
            raise ValueError("Invalid domain name format")
        
        if len(self.value) > 253:
            raise ValueError("Domain name too long")


@dataclass(frozen=True)
class Port:
    """Represents a network port."""
    number: int
    protocol: Optional[Protocol] = None
    
    def __post_init__(self):
        """Validate port number."""
        if not 1 <= self.number <= 65535:
            raise ValueError("Port number must be between 1 and 65535")


@dataclass(frozen=True)
class SecurityScore:
    """Represents a security score with validation."""
    value: int
    
    def __post_init__(self):
        """Validate score value."""
        if not 0 <= self.value <= 100:
            raise ValueError("Security score must be between 0 and 100")
    
    @property
    def grade(self) -> str:
        """Get the letter grade for the score."""
        if self.value >= 90:
            return "A"
        elif self.value >= 80:
            return "B"
        elif self.value >= 70:
            return "C"
        elif self.value >= 60:
            return "D"
        else:
            return "F"
    
    @property
    def is_critical(self) -> bool:
        """Check if the score indicates critical security issues."""
        return self.value < 50


@dataclass(frozen=True)
class DNSEntry:
    """Represents a DNS record."""
    record_type: str  # A, AAAA, MX, TXT, CNAME, etc.
    name: str
    value: str
    ttl: int = 300
    
    def __post_init__(self):
        """Validate DNS entry."""
        if not self.record_type:
            raise ValueError("Record type cannot be empty")
        
        if not self.name:
            raise ValueError("DNS name cannot be empty")
        
        if not self.value:
            raise ValueError("DNS value cannot be empty")
        
        if self.ttl < 0:
            raise ValueError("TTL cannot be negative")


@dataclass(frozen=True)
class SSLInfo:
    """Represents SSL/TLS certificate information."""
    issuer: str
    subject: str
    valid_from: str
    valid_to: str
    serial_number: str
    fingerprint: str
    key_size: int
    signature_algorithm: str
    
    def __post_init__(self):
        """Validate SSL information."""
        if not self.issuer:
            raise ValueError("Issuer cannot be empty")
        
        if not self.subject:
            raise ValueError("Subject cannot be empty")
        
        if self.key_size < 0:
            raise ValueError("Key size cannot be negative")


@dataclass(frozen=True)
class ServiceInfo:
    """Represents information about a network service."""
    port: Port
    service_name: str
    version: Optional[str] = None
    banner: Optional[str] = None
    state: str = "open"
    
    def __post_init__(self):
        """Validate service information."""
        if not self.service_name:
            raise ValueError("Service name cannot be empty")
        
        if self.state not in ["open", "closed", "filtered"]:
            raise ValueError("Invalid service state")


@dataclass(frozen=True)
class HTTPHeader:
    """Represents an HTTP security header."""
    name: str
    value: str
    present: bool = True
    
    def __post_init__(self):
        """Validate HTTP header."""
        if not self.name:
            raise ValueError("Header name cannot be empty")
        
        # Convert to lowercase for consistency
        object.__setattr__(self, 'name', self.name.lower())
