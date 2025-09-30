"""
Domain entities for Argos scanning platform.

This module contains the core business entities that represent the domain concepts
of the cybersecurity scanning platform.
"""

from datetime import datetime
from enum import Enum
from typing import Dict, List, Optional, Any
from uuid import UUID, uuid4
from dataclasses import dataclass, field


class ScanStatus(Enum):
    """Status of a scan operation."""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ScanType(Enum):
    """Types of security scans."""
    DNS = "dns"
    SSL_TLS = "ssl_tls"
    PORTS = "ports"
    WEB = "web"
    FULL = "full"  # All scans combined


class SeverityLevel(Enum):
    """Severity levels for security findings."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class ScanTarget:
    """Represents a target to be scanned."""
    domain: str
    ip_address: Optional[str] = None
    scan_types: List[ScanType] = field(default_factory=lambda: [ScanType.FULL])
    
    def __post_init__(self):
        """Validate the scan target."""
        if not self.domain and not self.ip_address:
            raise ValueError("Either domain or IP address must be provided")
        
        if self.domain and not self.domain.strip():
            raise ValueError("Domain cannot be empty")


@dataclass
class SecurityFinding:
    """Represents a security finding from a scan."""
    id: UUID = field(default_factory=uuid4)
    title: str = ""
    description: str = ""
    severity: SeverityLevel = SeverityLevel.INFO
    category: str = ""
    recommendation: str = ""
    technical_details: Dict[str, Any] = field(default_factory=dict)
    cve_references: List[str] = field(default_factory=list)
    
    def __post_init__(self):
        """Validate the security finding."""
        if not self.title.strip():
            raise ValueError("Title cannot be empty")
        
        if not self.description.strip():
            raise ValueError("Description cannot be empty")


@dataclass
class ScanResult:
    """Represents the result of a specific scan type."""
    scan_type: ScanType
    status: ScanStatus
    score: int  # 0-100
    findings: List[SecurityFinding] = field(default_factory=list)
    technical_data: Dict[str, Any] = field(default_factory=dict)
    scan_duration: float = 0.0  # in seconds
    timestamp: datetime = field(default_factory=datetime.utcnow)
    
    def __post_init__(self):
        """Validate the scan result."""
        if not 0 <= self.score <= 100:
            raise ValueError("Score must be between 0 and 100")
        
        if self.scan_duration < 0:
            raise ValueError("Scan duration cannot be negative")


@dataclass
class ScanSession:
    """Represents a complete scanning session."""
    id: UUID = field(default_factory=uuid4)
    target: ScanTarget
    status: ScanStatus = ScanStatus.PENDING
    results: Dict[ScanType, ScanResult] = field(default_factory=dict)
    overall_score: int = 0
    top_findings: List[SecurityFinding] = field(default_factory=list)
    created_at: datetime = field(default_factory=datetime.utcnow)
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    error_message: Optional[str] = None
    
    def add_result(self, result: ScanResult) -> None:
        """Add a scan result to the session."""
        self.results[result.scan_type] = result
        
        # Update overall score based on weighted average
        self._calculate_overall_score()
        
        # Update top findings
        self._update_top_findings()
    
    def _calculate_overall_score(self) -> None:
        """Calculate the overall security score."""
        if not self.results:
            self.overall_score = 0
            return
        
        # Weighted scoring as per requirements
        weights = {
            ScanType.DNS: 0.20,
            ScanType.SSL_TLS: 0.30,
            ScanType.PORTS: 0.30,
            ScanType.WEB: 0.20
        }
        
        weighted_sum = 0.0
        total_weight = 0.0
        
        for scan_type, result in self.results.items():
            if scan_type in weights and result.status == ScanStatus.COMPLETED:
                weighted_sum += result.score * weights[scan_type]
                total_weight += weights[scan_type]
        
        if total_weight > 0:
            self.overall_score = int(weighted_sum / total_weight)
        else:
            self.overall_score = 0
    
    def _update_top_findings(self) -> None:
        """Update the top 5 critical findings."""
        all_findings = []
        for result in self.results.values():
            all_findings.extend(result.findings)
        
        # Sort by severity (critical first) and then by score impact
        severity_order = {
            SeverityLevel.CRITICAL: 5,
            SeverityLevel.HIGH: 4,
            SeverityLevel.MEDIUM: 3,
            SeverityLevel.LOW: 2,
            SeverityLevel.INFO: 1
        }
        
        all_findings.sort(
            key=lambda f: (severity_order[f.severity], f.title),
            reverse=True
        )
        
        self.top_findings = all_findings[:5]
    
    def start_scan(self) -> None:
        """Mark the scan as started."""
        self.status = ScanStatus.RUNNING
        self.started_at = datetime.utcnow()
    
    def complete_scan(self) -> None:
        """Mark the scan as completed."""
        self.status = ScanStatus.COMPLETED
        self.completed_at = datetime.utcnow()
    
    def fail_scan(self, error_message: str) -> None:
        """Mark the scan as failed."""
        self.status = ScanStatus.FAILED
        self.error_message = error_message
        self.completed_at = datetime.utcnow()
    
    @property
    def duration(self) -> Optional[float]:
        """Get the total scan duration in seconds."""
        if self.started_at and self.completed_at:
            return (self.completed_at - self.started_at).total_seconds()
        return None
