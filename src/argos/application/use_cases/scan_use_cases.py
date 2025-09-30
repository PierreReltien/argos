"""
Use cases for the Argos application layer.

Use cases contain the application-specific business rules and orchestrate
the interaction between the domain layer and infrastructure layer.
"""

from abc import ABC, abstractmethod
from typing import List, Optional, Dict, Any
from uuid import UUID
from ..dto.scan_dtos import (
    ScanRequestDTO, ScanResponseDTO, ScanStatusDTO, 
    HistoricalScanDTO, ScanSummaryDTO, ScannerStatusDTO
)
from ...domain.entities.scan_entities import ScanSession, ScanTarget, ScanType
from ...domain.repositories.repository_interfaces import (
    ScanSessionRepository, ScanResultRepository, 
    SecurityFindingRepository, ConfigurationRepository
)
from ...domain.repositories.scanner_interfaces import ScannerOrchestratorInterface


class ScanUseCase(ABC):
    """Base interface for scan-related use cases."""
    
    def __init__(
        self,
        session_repository: ScanSessionRepository,
        result_repository: ScanResultRepository,
        finding_repository: SecurityFindingRepository,
        scanner_orchestrator: ScannerOrchestratorInterface
    ):
        self.session_repository = session_repository
        self.result_repository = result_repository
        self.finding_repository = finding_repository
        self.scanner_orchestrator = scanner_orchestrator


class ExecuteScanUseCase(ScanUseCase):
    """Use case for executing security scans."""
    
    async def execute(self, request: ScanRequestDTO) -> ScanResponseDTO:
        """Execute a security scan based on the request."""
        # Validate request
        if not request.target_domain and not request.target_ip:
            raise ValueError("Either target_domain or target_ip must be provided")
        
        # Create scan target
        target = ScanTarget(
            domain=request.target_domain,
            ip_address=request.target_ip,
            scan_types=[ScanType(t) for t in request.scan_types]
        )
        
        # Create scan session
        session = ScanSession(target=target)
        await self.session_repository.save(session)
        
        try:
            # Start scan
            session.start_scan()
            await self.session_repository.save(session)
            
            # Execute scans
            scan_results = await self.scanner_orchestrator.run_selective_scan(
                target, request.scan_types
            )
            
            # Save results
            for scan_type, result in scan_results.items():
                session.add_result(result)
                await self.result_repository.save(result)
                
                # Save findings
                for finding in result.findings:
                    await self.finding_repository.save(finding)
            
            # Complete scan
            session.complete_scan()
            await self.session_repository.save(session)
            
            # Convert to response DTO
            return self._convert_to_response_dto(session)
            
        except Exception as e:
            # Handle scan failure
            session.fail_scan(str(e))
            await self.session_repository.save(session)
            raise
    
    def _convert_to_response_dto(self, session: ScanSession) -> ScanResponseDTO:
        """Convert scan session to response DTO."""
        return ScanResponseDTO(
            session_id=str(session.id),
            status=session.status,
            overall_score=session.overall_score,
            scan_duration=session.duration or 0.0,
            created_at=session.created_at,
            completed_at=session.completed_at,
            results={
                scan_type.value: self._convert_result_to_dto(result)
                for scan_type, result in session.results.items()
            },
            top_findings=[
                self._convert_finding_to_dto(finding)
                for finding in session.top_findings
            ]
        )
    
    def _convert_result_to_dto(self, result) -> 'ScanResultDTO':
        """Convert scan result to DTO."""
        from ..dto.scan_dtos import ScanResultDTO
        return ScanResultDTO(
            scan_type=result.scan_type.value,
            status=result.status,
            score=result.score,
            scan_duration=result.scan_duration,
            timestamp=result.timestamp,
            findings=[
                self._convert_finding_to_dto(finding)
                for finding in result.findings
            ],
            technical_data=result.technical_data
        )
    
    def _convert_finding_to_dto(self, finding) -> 'SecurityFindingDTO':
        """Convert security finding to DTO."""
        from ..dto.scan_dtos import SecurityFindingDTO
        return SecurityFindingDTO(
            id=str(finding.id),
            title=finding.title,
            description=finding.description,
            severity=finding.severity.value,
            category=finding.category,
            recommendation=finding.recommendation,
            technical_details=finding.technical_details,
            cve_references=finding.cve_references
        )


class GetScanStatusUseCase(ScanUseCase):
    """Use case for getting scan status."""
    
    async def execute(self, session_id: str) -> ScanStatusDTO:
        """Get the status of a scan session."""
        session = await self.session_repository.get_by_id(UUID(session_id))
        
        if not session:
            raise ValueError(f"Scan session {session_id} not found")
        
        # Calculate progress
        total_scans = len(session.target.scan_types)
        completed_scans = len(session.results)
        progress = int((completed_scans / total_scans) * 100) if total_scans > 0 else 0
        
        # Estimate completion time
        estimated_completion = None
        if session.status.value == "running" and session.started_at:
            avg_duration = 30  # seconds per scan (could be calculated from historical data)
            remaining_scans = total_scans - completed_scans
            estimated_completion = session.started_at.replace(
                second=session.started_at.second + (remaining_scans * avg_duration)
            )
        
        return ScanStatusDTO(
            session_id=str(session.id),
            status=session.status,
            progress_percentage=progress,
            current_scan_type=session.target.scan_types[completed_scans].value if completed_scans < total_scans else None,
            estimated_completion=estimated_completion,
            error_message=session.error_message
        )


class GetHistoricalScansUseCase(ScanUseCase):
    """Use case for getting historical scan data."""
    
    async def execute(self, domain: str, days: int = 30) -> List[HistoricalScanDTO]:
        """Get historical scan data for a domain."""
        sessions = await self.session_repository.get_by_target(domain)
        
        # Filter by date range
        from datetime import datetime, timedelta
        cutoff_date = datetime.utcnow() - timedelta(days=days)
        
        historical_data = []
        for session in sessions:
            if session.created_at >= cutoff_date:
                critical_count = sum(
                    1 for finding in session.top_findings
                    if finding.severity.value == "critical"
                )
                
                historical_data.append(HistoricalScanDTO(
                    session_id=str(session.id),
                    target_domain=session.target.domain,
                    scan_date=session.created_at,
                    overall_score=session.overall_score,
                    scan_duration=session.duration or 0.0,
                    findings_count=sum(len(result.findings) for result in session.results.values()),
                    critical_findings_count=critical_count
                ))
        
        # Sort by date (most recent first)
        historical_data.sort(key=lambda x: x.scan_date, reverse=True)
        
        return historical_data


class GetScanSummaryUseCase(ScanUseCase):
    """Use case for getting scan summary statistics."""
    
    async def execute(self, domain: Optional[str] = None) -> ScanSummaryDTO:
        """Get scan summary statistics."""
        if domain:
            sessions = await self.session_repository.get_by_target(domain)
        else:
            sessions = await self.session_repository.get_recent_sessions(limit=1000)
        
        if not sessions:
            return ScanSummaryDTO(
                total_scans=0,
                successful_scans=0,
                failed_scans=0,
                average_score=0.0,
                average_duration=0.0
            )
        
        successful_scans = sum(1 for s in sessions if s.status.value == "completed")
        failed_scans = sum(1 for s in sessions if s.status.value == "failed")
        
        total_score = sum(s.overall_score for s in sessions if s.overall_score > 0)
        avg_score = total_score / len(sessions) if sessions else 0.0
        
        total_duration = sum(s.duration or 0 for s in sessions if s.duration)
        avg_duration = total_duration / len(sessions) if sessions else 0.0
        
        # Find most common issues
        all_findings = []
        for session in sessions:
            for result in session.results.values():
                all_findings.extend(result.findings)
        
        issue_counts = {}
        for finding in all_findings:
            issue_counts[finding.category] = issue_counts.get(finding.category, 0) + 1
        
        most_common_issues = [
            {"category": category, "count": count}
            for category, count in sorted(issue_counts.items(), key=lambda x: x[1], reverse=True)[:5]
        ]
        
        return ScanSummaryDTO(
            total_scans=len(sessions),
            successful_scans=successful_scans,
            failed_scans=failed_scans,
            average_score=avg_score,
            average_duration=avg_duration,
            most_common_issues=most_common_issues
        )


class GetScannerStatusUseCase:
    """Use case for getting scanner status information."""
    
    def __init__(self, scanner_orchestrator: ScannerOrchestratorInterface):
        self.scanner_orchestrator = scanner_orchestrator
    
    async def execute(self) -> List[ScannerStatusDTO]:
        """Get status of all scanners."""
        scanner_status = await self.scanner_orchestrator.get_scanner_status()
        dependencies_status = await self.scanner_orchestrator.validate_scanner_dependencies()
        
        status_list = []
        for scanner_name, is_healthy in scanner_status.items():
            status_list.append(ScannerStatusDTO(
                scanner_name=scanner_name,
                status="healthy" if is_healthy else "unavailable",
                last_check=datetime.utcnow(),
                version="1.0.0",  # Could be retrieved from scanner implementations
                dependencies_status=dependencies_status.get(scanner_name, {})
            ))
        
        return status_list
