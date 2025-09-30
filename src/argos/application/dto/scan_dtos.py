"""
Data Transfer Objects (DTOs) for the Argos application layer.

DTOs are used to transfer data between different layers of the application
and to external systems like the .NET backend.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Any
from uuid import UUID
from enum import Enum


class ScanRequestStatus(Enum):
    """Status of a scan request."""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class ScanRequestDTO:
    """DTO for scan requests from external systems."""
    target_domain: str
    target_ip: Optional[str] = None
    scan_types: List[str] = field(default_factory=lambda: ["full"])
    priority: int = 1  # 1=low, 2=medium, 3=high
    callback_url: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ScanResponseDTO:
    """DTO for scan responses to external systems."""
    session_id: str
    status: ScanRequestStatus
    overall_score: int
    scan_duration: float
    created_at: datetime
    completed_at: Optional[datetime] = None
    error_message: Optional[str] = None
    results: Dict[str, 'ScanResultDTO'] = field(default_factory=dict)
    top_findings: List['SecurityFindingDTO'] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)


@dataclass
class ScanResultDTO:
    """DTO for individual scan results."""
    scan_type: str
    status: ScanRequestStatus
    score: int
    scan_duration: float
    timestamp: datetime
    findings: List['SecurityFindingDTO'] = field(default_factory=list)
    technical_data: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SecurityFindingDTO:
    """DTO for security findings."""
    id: str
    title: str
    description: str
    severity: str
    category: str
    recommendation: str
    technical_details: Dict[str, Any] = field(default_factory=dict)
    cve_references: List[str] = field(default_factory=list)


@dataclass
class ScanStatusDTO:
    """DTO for scan status queries."""
    session_id: str
    status: ScanRequestStatus
    progress_percentage: int
    current_scan_type: Optional[str] = None
    estimated_completion: Optional[datetime] = None
    error_message: Optional[str] = None


@dataclass
class HistoricalScanDTO:
    """DTO for historical scan data."""
    session_id: str
    target_domain: str
    scan_date: datetime
    overall_score: int
    scan_duration: float
    findings_count: int
    critical_findings_count: int


@dataclass
class ScanConfigurationDTO:
    """DTO for scan configuration."""
    scan_type: str
    enabled: bool
    timeout_seconds: int
    max_concurrent_scans: int
    custom_parameters: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ScannerStatusDTO:
    """DTO for scanner status information."""
    scanner_name: str
    status: str  # "healthy", "degraded", "unavailable"
    last_check: datetime
    version: str
    dependencies_status: Dict[str, bool] = field(default_factory=dict)


@dataclass
class ScanSummaryDTO:
    """DTO for scan summary information."""
    total_scans: int
    successful_scans: int
    failed_scans: int
    average_score: float
    average_duration: float
    most_common_issues: List[Dict[str, Any]] = field(default_factory=list)
    scan_trends: Dict[str, Any] = field(default_factory=dict)


# JSON serialization helpers
def dto_to_dict(dto) -> Dict[str, Any]:
    """Convert DTO to dictionary for JSON serialization."""
    result = {}
    for key, value in dto.__dict__.items():
        if isinstance(value, datetime):
            result[key] = value.isoformat()
        elif isinstance(value, Enum):
            result[key] = value.value
        elif isinstance(value, list):
            result[key] = [dto_to_dict(item) if hasattr(item, '__dict__') else item for item in value]
        elif isinstance(value, dict):
            result[key] = {k: dto_to_dict(v) if hasattr(v, '__dict__') else v for k, v in value.items()}
        elif hasattr(value, '__dict__'):
            result[key] = dto_to_dict(value)
        else:
            result[key] = value
    return result


def dict_to_dto(data: Dict[str, Any], dto_class) -> Any:
    """Convert dictionary to DTO."""
    # This is a simplified implementation
    # In a real application, you might want to use a more sophisticated mapping library
    return dto_class(**data)
