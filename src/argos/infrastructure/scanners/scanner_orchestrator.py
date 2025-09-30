"""
Scanner Orchestrator implementation for Argos.

This module orchestrates multiple security scanners and manages
the execution of different scan types.
"""

import asyncio
from typing import Dict, List, Any, Optional
from datetime import datetime

from ...domain.entities.scan_entities import ScanTarget, ScanResult, ScanType
from ...domain.repositories.scanner_interfaces import ScannerOrchestratorInterface
from .dns_scanner import DNSScanner
from .ssl_tls_scanner import SSLTLSscanner
from .port_scanner import PortScanner
from .web_scanner import WebScanner


class ScannerOrchestrator(ScannerOrchestratorInterface):
    """Orchestrator for managing multiple security scanners."""
    
    def __init__(self):
        self.scanners = {
            'dns': DNSScanner(),
            'ssl_tls': SSLTLSscanner(),
            'ports': PortScanner(),
            'web': WebScanner()
        }
        
        # Scanner dependencies
        self.scanner_dependencies = {
            'dns': ['dnspython'],
            'ssl_tls': ['ssl', 'socket', 'aiohttp'],
            'ports': ['nmap', 'socket'],
            'web': ['aiohttp', 're']
        }
    
    async def run_full_scan(self, target: ScanTarget) -> Dict[str, ScanResult]:
        """Run all available scanners on a target."""
        scan_types = ['dns', 'ssl_tls', 'ports', 'web']
        return await self.run_selective_scan(target, scan_types)
    
    async def run_selective_scan(self, target: ScanTarget, scan_types: List[str]) -> Dict[str, ScanResult]:
        """Run selected scanners on a target."""
        results = {}
        
        # Validate target for each scanner
        for scan_type in scan_types:
            if scan_type not in self.scanners:
                continue
            
            scanner = self.scanners[scan_type]
            if not scanner.validate_target(target):
                continue
        
        # Run scans concurrently
        tasks = []
        for scan_type in scan_types:
            if scan_type in self.scanners:
                scanner = self.scanners[scan_type]
                if scanner.validate_target(target):
                    task = asyncio.create_task(self._run_scanner(scanner, target, scan_type))
                    tasks.append((scan_type, task))
        
        # Wait for all scans to complete
        for scan_type, task in tasks:
            try:
                result = await task
                results[scan_type] = result
            except Exception as e:
                # Create failed result
                results[scan_type] = ScanResult(
                    scan_type=ScanType(scan_type),
                    status=ScanResult.ScanStatus.FAILED,
                    score=0,
                    findings=[],
                    technical_data={'error': str(e)},
                    scan_duration=0.0
                )
        
        return results
    
    async def get_scanner_status(self) -> Dict[str, bool]:
        """Get status of all available scanners."""
        status = {}
        
        for scanner_name, scanner in self.scanners.items():
            try:
                # Test scanner by getting its info
                info = scanner.get_scanner_info()
                status[scanner_name] = True
            except Exception:
                status[scanner_name] = False
        
        return status
    
    async def validate_scanner_dependencies(self) -> Dict[str, bool]:
        """Validate that all scanner dependencies are available."""
        dependencies_status = {}
        
        for scanner_name, dependencies in self.scanner_dependencies.items():
            scanner_deps = {}
            for dep in dependencies:
                try:
                    __import__(dep)
                    scanner_deps[dep] = True
                except ImportError:
                    scanner_deps[dep] = False
            
            dependencies_status[scanner_name] = scanner_deps
        
        return dependencies_status
    
    async def _run_scanner(self, scanner, target: ScanTarget, scan_type: str) -> ScanResult:
        """Run a single scanner on a target."""
        try:
            start_time = datetime.utcnow()
            result = await scanner.scan(target)
            
            # Log scan completion
            duration = (datetime.utcnow() - start_time).total_seconds()
            print(f"Scanner {scan_type} completed in {duration:.2f} seconds")
            
            return result
            
        except Exception as e:
            # Create failed result
            return ScanResult(
                scan_type=ScanType(scan_type),
                status=ScanResult.ScanStatus.FAILED,
                score=0,
                findings=[],
                technical_data={'error': str(e)},
                scan_duration=0.0
            )
    
    def get_available_scanners(self) -> List[str]:
        """Get list of available scanner types."""
        return list(self.scanners.keys())
    
    def get_scanner_info(self, scanner_name: str) -> Optional[Dict[str, Any]]:
        """Get information about a specific scanner."""
        if scanner_name in self.scanners:
            return self.scanners[scanner_name].get_scanner_info()
        return None
    
    async def test_scanner(self, scanner_name: str, test_target: str) -> bool:
        """Test a specific scanner with a test target."""
        if scanner_name not in self.scanners:
            return False
        
        try:
            scanner = self.scanners[scanner_name]
            target = ScanTarget(domain=test_target)
            
            if not scanner.validate_target(target):
                return False
            
            # Run a quick test scan
            result = await scanner.scan(target)
            return result.status == ScanResult.ScanStatus.COMPLETED
            
        except Exception:
            return False
    
    async def get_scanner_performance_metrics(self) -> Dict[str, Any]:
        """Get performance metrics for all scanners."""
        metrics = {}
        
        for scanner_name, scanner in self.scanners.items():
            try:
                info = scanner.get_scanner_info()
                metrics[scanner_name] = {
                    'name': info.get('name', scanner_name),
                    'version': info.get('version', 'unknown'),
                    'capabilities': info.get('capabilities', []),
                    'status': 'healthy'
                }
            except Exception as e:
                metrics[scanner_name] = {
                    'name': scanner_name,
                    'version': 'unknown',
                    'capabilities': [],
                    'status': 'unhealthy',
                    'error': str(e)
                }
        
        return metrics
    
    async def run_health_check(self) -> Dict[str, Any]:
        """Run health check on all scanners."""
        health_status = {
            'overall_status': 'healthy',
            'scanners': {},
            'dependencies': {},
            'timestamp': datetime.utcnow().isoformat()
        }
        
        # Check scanner status
        scanner_status = await self.get_scanner_status()
        health_status['scanners'] = scanner_status
        
        # Check dependencies
        dependencies_status = await self.validate_scanner_dependencies()
        health_status['dependencies'] = dependencies_status
        
        # Determine overall status
        unhealthy_scanners = [name for name, status in scanner_status.items() if not status]
        if unhealthy_scanners:
            health_status['overall_status'] = 'degraded'
            health_status['unhealthy_scanners'] = unhealthy_scanners
        
        return health_status
