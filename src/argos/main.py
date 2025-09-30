"""
Main entry point for Argos Python Scanner API.

This module provides the main API interface that can be called by the .NET backend
to perform security scans.
"""

import asyncio
import json
import sys
from typing import Dict, Any, Optional
from datetime import datetime
import logging

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Import our modules
from src.argos.domain.entities.scan_entities import ScanTarget, ScanType
from src.argos.application.use_cases.scan_use_cases import ExecuteScanUseCase
from src.argos.infrastructure.scanners.scanner_orchestrator import ScannerOrchestrator
from src.argos.infrastructure.config.config import config


class ArgosScannerAPI:
    """Main API class for Argos scanner."""
    
    def __init__(self):
        self.scanner_orchestrator = ScannerOrchestrator()
        self.execute_scan_use_case = ExecuteScanUseCase(
            session_repository=None,  # Will be implemented in infrastructure
            result_repository=None,   # Will be implemented in infrastructure
            finding_repository=None,  # Will be implemented in infrastructure
            scanner_orchestrator=self.scanner_orchestrator
        )
    
    async def scan_domain(self, domain: str, scan_types: Optional[list] = None) -> Dict[str, Any]:
        """Scan a domain for security issues."""
        try:
            logger.info(f"Starting scan for domain: {domain}")
            
            # Default to full scan if no types specified
            if scan_types is None:
                scan_types = ["dns", "ssl_tls", "ports", "web"]
            
            # Create scan target
            target = ScanTarget(
                domain=domain,
                scan_types=[ScanType(t) for t in scan_types]
            )
            
            # Execute scan
            results = await self.scanner_orchestrator.run_selective_scan(target, scan_types)
            
            # Calculate overall score
            from src.argos.infrastructure.scanners.scoring_engine import AdvancedScoringEngine
            scoring_engine = AdvancedScoringEngine()
            overall_score = scoring_engine.calculate_overall_score(results)
            
            # Generate response
            response = {
                "success": True,
                "domain": domain,
                "scan_types": scan_types,
                "overall_score": overall_score.value,
                "scan_timestamp": datetime.utcnow().isoformat(),
                "results": {}
            }
            
            # Add individual scan results
            for scan_type, result in results.items():
                response["results"][scan_type] = {
                    "status": result.status.value,
                    "score": result.score,
                    "scan_duration": result.scan_duration,
                    "findings_count": len(result.findings),
                    "findings": [
                        {
                            "title": finding.title,
                            "description": finding.description,
                            "severity": finding.severity.value,
                            "category": finding.category,
                            "recommendation": finding.recommendation
                        }
                        for finding in result.findings
                    ],
                    "technical_data": result.technical_data
                }
            
            logger.info(f"Scan completed for domain: {domain}, score: {overall_score.value}")
            return response
            
        except Exception as e:
            logger.error(f"Scan failed for domain {domain}: {str(e)}")
            return {
                "success": False,
                "domain": domain,
                "error": str(e),
                "scan_timestamp": datetime.utcnow().isoformat()
            }
    
    async def get_scanner_status(self) -> Dict[str, Any]:
        """Get status of all scanners."""
        try:
            status = await self.scanner_orchestrator.get_scanner_status()
            dependencies = await self.scanner_orchestrator.validate_scanner_dependencies()
            health = await self.scanner_orchestrator.run_health_check()
            
            return {
                "success": True,
                "scanner_status": status,
                "dependencies": dependencies,
                "health_check": health,
                "timestamp": datetime.utcnow().isoformat()
            }
            
        except Exception as e:
            logger.error(f"Failed to get scanner status: {str(e)}")
            return {
                "success": False,
                "error": str(e),
                "timestamp": datetime.utcnow().isoformat()
            }
    
    async def test_scanner(self, scanner_name: str, test_domain: str = "example.com") -> Dict[str, Any]:
        """Test a specific scanner."""
        try:
            success = await self.scanner_orchestrator.test_scanner(scanner_name, test_domain)
            
            return {
                "success": True,
                "scanner": scanner_name,
                "test_domain": test_domain,
                "test_result": success,
                "timestamp": datetime.utcnow().isoformat()
            }
            
        except Exception as e:
            logger.error(f"Scanner test failed for {scanner_name}: {str(e)}")
            return {
                "success": False,
                "scanner": scanner_name,
                "error": str(e),
                "timestamp": datetime.utcnow().isoformat()
            }


async def main():
    """Main function for command-line usage."""
    if len(sys.argv) < 2:
        print("Usage: python -m src.argos.main <command> [args...]")
        print("Commands:")
        print("  scan <domain> [scan_types...]  - Scan a domain")
        print("  status                         - Get scanner status")
        print("  test <scanner_name>           - Test a scanner")
        sys.exit(1)
    
    command = sys.argv[1]
    api = ArgosScannerAPI()
    
    if command == "scan":
        if len(sys.argv) < 3:
            print("Error: Domain is required for scan command")
            sys.exit(1)
        
        domain = sys.argv[2]
        scan_types = sys.argv[3:] if len(sys.argv) > 3 else None
        
        result = await api.scan_domain(domain, scan_types)
        print(json.dumps(result, indent=2))
    
    elif command == "status":
        result = await api.get_scanner_status()
        print(json.dumps(result, indent=2))
    
    elif command == "test":
        if len(sys.argv) < 3:
            print("Error: Scanner name is required for test command")
            sys.exit(1)
        
        scanner_name = sys.argv[2]
        result = await api.test_scanner(scanner_name)
        print(json.dumps(result, indent=2))
    
    else:
        print(f"Error: Unknown command '{command}'")
        sys.exit(1)


if __name__ == "__main__":
    asyncio.run(main())
