"""
Application interfaces for the Argos application layer.

These interfaces define the contracts for application services
that can be implemented by the infrastructure layer.
"""

from abc import ABC, abstractmethod
from typing import Dict, Any, List, Optional
from ..dto.scan_dtos import ScanRequestDTO, ScanResponseDTO, ScanStatusDTO


class ScanServiceInterface(ABC):
    """Interface for scan service operations."""
    
    @abstractmethod
    async def execute_scan(self, request: ScanRequestDTO) -> ScanResponseDTO:
        """Execute a security scan."""
        pass
    
    @abstractmethod
    async def get_scan_status(self, session_id: str) -> ScanStatusDTO:
        """Get the status of a scan."""
        pass
    
    @abstractmethod
    async def cancel_scan(self, session_id: str) -> bool:
        """Cancel a running scan."""
        pass


class NotificationServiceInterface(ABC):
    """Interface for notification services."""
    
    @abstractmethod
    async def send_scan_completed_notification(
        self, 
        session_id: str, 
        score: int, 
        callback_url: Optional[str] = None
    ) -> None:
        """Send notification when scan is completed."""
        pass
    
    @abstractmethod
    async def send_scan_failed_notification(
        self, 
        session_id: str, 
        error_message: str,
        callback_url: Optional[str] = None
    ) -> None:
        """Send notification when scan fails."""
        pass
    
    @abstractmethod
    async def send_critical_finding_alert(
        self, 
        session_id: str, 
        finding_title: str,
        callback_url: Optional[str] = None
    ) -> None:
        """Send alert for critical security findings."""
        pass


class CacheServiceInterface(ABC):
    """Interface for caching services."""
    
    @abstractmethod
    async def get_cached_result(self, key: str) -> Optional[Any]:
        """Get cached result by key."""
        pass
    
    @abstractmethod
    async def set_cached_result(self, key: str, value: Any, ttl: int = 3600) -> None:
        """Set cached result with TTL."""
        pass
    
    @abstractmethod
    async def invalidate_cache(self, pattern: str) -> None:
        """Invalidate cache entries matching pattern."""
        pass


class RateLimitServiceInterface(ABC):
    """Interface for rate limiting services."""
    
    @abstractmethod
    async def check_rate_limit(self, identifier: str, limit_type: str) -> bool:
        """Check if request is within rate limit."""
        pass
    
    @abstractmethod
    async def increment_rate_limit(self, identifier: str, limit_type: str) -> None:
        """Increment rate limit counter."""
        pass
    
    @abstractmethod
    async def get_rate_limit_status(self, identifier: str) -> Dict[str, Any]:
        """Get current rate limit status."""
        pass


class LoggingServiceInterface(ABC):
    """Interface for logging services."""
    
    @abstractmethod
    async def log_scan_event(
        self, 
        event_type: str, 
        session_id: str, 
        details: Dict[str, Any]
    ) -> None:
        """Log scan-related events."""
        pass
    
    @abstractmethod
    async def log_security_event(
        self, 
        event_type: str, 
        severity: str, 
        details: Dict[str, Any]
    ) -> None:
        """Log security-related events."""
        pass
    
    @abstractmethod
    async def log_performance_metric(
        self, 
        metric_name: str, 
        value: float, 
        tags: Dict[str, str]
    ) -> None:
        """Log performance metrics."""
        pass


class ConfigurationServiceInterface(ABC):
    """Interface for configuration services."""
    
    @abstractmethod
    async def get_scan_configuration(self, scan_type: str) -> Dict[str, Any]:
        """Get configuration for a specific scan type."""
        pass
    
    @abstractmethod
    async def get_scoring_weights(self) -> Dict[str, float]:
        """Get scoring weights configuration."""
        pass
    
    @abstractmethod
    async def get_rate_limits(self) -> Dict[str, int]:
        """Get rate limiting configuration."""
        pass
    
    @abstractmethod
    async def update_configuration(self, config_type: str, config: Dict[str, Any]) -> None:
        """Update configuration."""
        pass


class ValidationServiceInterface(ABC):
    """Interface for validation services."""
    
    @abstractmethod
    async def validate_scan_request(self, request: ScanRequestDTO) -> List[str]:
        """Validate scan request and return list of errors."""
        pass
    
    @abstractmethod
    async def validate_domain(self, domain: str) -> bool:
        """Validate domain name format."""
        pass
    
    @abstractmethod
    async def validate_ip_address(self, ip: str) -> bool:
        """Validate IP address format."""
        pass
    
    @abstractmethod
    async def validate_scan_configuration(self, config: Dict[str, Any]) -> List[str]:
        """Validate scan configuration."""
        pass
