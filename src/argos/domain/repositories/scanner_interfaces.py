"""
Scanner interfaces for the Argos domain.

These interfaces define the contracts for different types of security scanners
without specifying implementation details.
"""

from abc import ABC, abstractmethod
from typing import Dict, Any, List
from ..entities.scan_entities import ScanTarget, ScanResult
from ..value_objects.security_objects import DNSEntry, SSLInfo, ServiceInfo, HTTPHeader


class ScannerInterface(ABC):
    """Base interface for all security scanners."""
    
    @abstractmethod
    async def scan(self, target: ScanTarget) -> ScanResult:
        """Perform the security scan."""
        pass
    
    @abstractmethod
    def get_scanner_info(self) -> Dict[str, Any]:
        """Get information about the scanner."""
        pass
    
    @abstractmethod
    def validate_target(self, target: ScanTarget) -> bool:
        """Validate if the target is suitable for this scanner."""
        pass


class DNSScannerInterface(ScannerInterface):
    """Interface for DNS security scanning."""
    
    @abstractmethod
    async def get_dns_records(self, domain: str) -> List[DNSEntry]:
        """Get DNS records for a domain."""
        pass
    
    @abstractmethod
    async def check_spf_record(self, domain: str) -> Dict[str, Any]:
        """Check SPF record configuration."""
        pass
    
    @abstractmethod
    async def check_dkim_record(self, domain: str) -> Dict[str, Any]:
        """Check DKIM record configuration."""
        pass
    
    @abstractmethod
    async def check_dmarc_record(self, domain: str) -> Dict[str, Any]:
        """Check DMARC record configuration."""
        pass
    
    @abstractmethod
    async def discover_subdomains(self, domain: str) -> List[str]:
        """Discover subdomains for a domain."""
        pass


class SSLTLSscannerInterface(ScannerInterface):
    """Interface for SSL/TLS security scanning."""
    
    @abstractmethod
    async def get_certificate_info(self, domain: str, port: int = 443) -> SSLInfo:
        """Get SSL certificate information."""
        pass
    
    @abstractmethod
    async def check_certificate_validity(self, domain: str) -> Dict[str, Any]:
        """Check certificate validity and expiration."""
        pass
    
    @abstractmethod
    async def test_tls_protocols(self, domain: str) -> Dict[str, bool]:
        """Test supported TLS protocols."""
        pass
    
    @abstractmethod
    async def test_cipher_suites(self, domain: str) -> List[str]:
        """Test supported cipher suites."""
        pass
    
    @abstractmethod
    async def check_hsts_configuration(self, domain: str) -> Dict[str, Any]:
        """Check HSTS configuration."""
        pass


class PortScannerInterface(ScannerInterface):
    """Interface for port and service scanning."""
    
    @abstractmethod
    async def scan_ports(self, target: str, ports: List[int] = None) -> List[ServiceInfo]:
        """Scan ports on a target."""
        pass
    
    @abstractmethod
    async def identify_services(self, target: str, ports: List[int]) -> List[ServiceInfo]:
        """Identify services running on ports."""
        pass
    
    @abstractmethod
    async def check_service_vulnerabilities(self, service: ServiceInfo) -> List[Dict[str, Any]]:
        """Check for known vulnerabilities in services."""
        pass
    
    @abstractmethod
    async def scan_top_ports(self, target: str) -> List[ServiceInfo]:
        """Scan top 1000 most common ports."""
        pass


class WebScannerInterface(ScannerInterface):
    """Interface for web application security scanning."""
    
    @abstractmethod
    async def check_security_headers(self, url: str) -> List[HTTPHeader]:
        """Check HTTP security headers."""
        pass
    
    @abstractmethod
    async def scan_for_vulnerabilities(self, url: str) -> List[Dict[str, Any]]:
        """Scan for common web vulnerabilities."""
        pass
    
    @abstractmethod
    async def check_cms_version(self, url: str) -> Dict[str, Any]:
        """Check CMS version and known issues."""
        pass
    
    @abstractmethod
    async def test_http_methods(self, url: str) -> List[str]:
        """Test allowed HTTP methods."""
        pass
    
    @abstractmethod
    async def check_sensitive_files(self, url: str) -> List[str]:
        """Check for sensitive files and directories."""
        pass


class ScannerOrchestratorInterface(ABC):
    """Interface for orchestrating multiple scanners."""
    
    @abstractmethod
    async def run_full_scan(self, target: ScanTarget) -> Dict[str, ScanResult]:
        """Run all available scanners on a target."""
        pass
    
    @abstractmethod
    async def run_selective_scan(self, target: ScanTarget, scan_types: List[str]) -> Dict[str, ScanResult]:
        """Run selected scanners on a target."""
        pass
    
    @abstractmethod
    async def get_scanner_status(self) -> Dict[str, bool]:
        """Get status of all available scanners."""
        pass
    
    @abstractmethod
    async def validate_scanner_dependencies(self) -> Dict[str, bool]:
        """Validate that all scanner dependencies are available."""
        pass
