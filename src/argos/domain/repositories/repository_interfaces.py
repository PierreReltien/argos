"""
Repository interfaces for the Argos domain.

These interfaces define the contracts for data access operations
without specifying implementation details.
"""

from abc import ABC, abstractmethod
from typing import List, Optional, Dict, Any
from uuid import UUID
from ..entities.scan_entities import ScanSession, ScanResult, SecurityFinding


class ScanSessionRepository(ABC):
    """Repository interface for scan session operations."""
    
    @abstractmethod
    async def save(self, session: ScanSession) -> None:
        """Save a scan session."""
        pass
    
    @abstractmethod
    async def get_by_id(self, session_id: UUID) -> Optional[ScanSession]:
        """Get a scan session by ID."""
        pass
    
    @abstractmethod
    async def get_by_target(self, domain: str) -> List[ScanSession]:
        """Get scan sessions by target domain."""
        pass
    
    @abstractmethod
    async def get_recent_sessions(self, limit: int = 10) -> List[ScanSession]:
        """Get recent scan sessions."""
        pass
    
    @abstractmethod
    async def delete(self, session_id: UUID) -> None:
        """Delete a scan session."""
        pass
    
    @abstractmethod
    async def update_status(self, session_id: UUID, status: str) -> None:
        """Update scan session status."""
        pass


class ScanResultRepository(ABC):
    """Repository interface for scan result operations."""
    
    @abstractmethod
    async def save(self, result: ScanResult) -> None:
        """Save a scan result."""
        pass
    
    @abstractmethod
    async def get_by_session_id(self, session_id: UUID) -> List[ScanResult]:
        """Get scan results by session ID."""
        pass
    
    @abstractmethod
    async def get_by_scan_type(self, scan_type: str) -> List[ScanResult]:
        """Get scan results by scan type."""
        pass
    
    @abstractmethod
    async def get_historical_data(self, domain: str, days: int = 30) -> List[ScanResult]:
        """Get historical scan data for a domain."""
        pass


class SecurityFindingRepository(ABC):
    """Repository interface for security finding operations."""
    
    @abstractmethod
    async def save(self, finding: SecurityFinding) -> None:
        """Save a security finding."""
        pass
    
    @abstractmethod
    async def get_by_session_id(self, session_id: UUID) -> List[SecurityFinding]:
        """Get security findings by session ID."""
        pass
    
    @abstractmethod
    async def get_by_severity(self, severity: str) -> List[SecurityFinding]:
        """Get security findings by severity level."""
        pass
    
    @abstractmethod
    async def get_critical_findings(self, domain: str) -> List[SecurityFinding]:
        """Get critical findings for a domain."""
        pass
    
    @abstractmethod
    async def get_trending_issues(self, days: int = 7) -> List[Dict[str, Any]]:
        """Get trending security issues across all scans."""
        pass


class ConfigurationRepository(ABC):
    """Repository interface for configuration operations."""
    
    @abstractmethod
    async def get_scan_configuration(self, scan_type: str) -> Dict[str, Any]:
        """Get configuration for a specific scan type."""
        pass
    
    @abstractmethod
    async def update_scan_configuration(self, scan_type: str, config: Dict[str, Any]) -> None:
        """Update configuration for a specific scan type."""
        pass
    
    @abstractmethod
    async def get_scoring_weights(self) -> Dict[str, float]:
        """Get scoring weights configuration."""
        pass
    
    @abstractmethod
    async def get_rate_limits(self) -> Dict[str, int]:
        """Get rate limiting configuration."""
        pass


class AuditLogRepository(ABC):
    """Repository interface for audit logging operations."""
    
    @abstractmethod
    async def log_scan_start(self, session_id: UUID, target: str, scan_types: List[str]) -> None:
        """Log scan start event."""
        pass
    
    @abstractmethod
    async def log_scan_complete(self, session_id: UUID, duration: float, score: int) -> None:
        """Log scan completion event."""
        pass
    
    @abstractmethod
    async def log_scan_error(self, session_id: UUID, error_message: str) -> None:
        """Log scan error event."""
        pass
    
    @abstractmethod
    async def get_audit_logs(self, session_id: UUID) -> List[Dict[str, Any]]:
        """Get audit logs for a session."""
        pass
