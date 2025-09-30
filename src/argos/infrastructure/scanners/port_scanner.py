"""
Port Scanner implementation for Argos.

This module implements port and service scanning using nmap
for network security assessment.
"""

import asyncio
import nmap
import socket
from typing import List, Dict, Any, Optional
from datetime import datetime

from ...domain.entities.scan_entities import ScanTarget, ScanResult, SecurityFinding, ScanType, ScanStatus, SeverityLevel
from ...domain.value_objects.security_objects import ServiceInfo, Port, Protocol
from ...domain.repositories.scanner_interfaces import PortScannerInterface


class PortScanner(PortScannerInterface):
    """Port and service scanner implementation using nmap."""
    
    def __init__(self, timeout: int = 30):
        self.timeout = timeout
        self.nm = nmap.PortScanner()
        
        # Common ports to scan
        self.top_ports = [
            21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 993, 995,
            1723, 3306, 3389, 5432, 5900, 8080, 8443, 8888, 9200, 27017
        ]
        
        # Port to service mapping
        self.port_services = {
            21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns',
            80: 'http', 110: 'pop3', 111: 'rpcbind', 135: 'msrpc',
            139: 'netbios-ssn', 143: 'imap', 443: 'https', 993: 'imaps',
            995: 'pop3s', 1723: 'pptp', 3306: 'mysql', 3389: 'rdp',
            5432: 'postgresql', 5900: 'vnc', 8080: 'http-proxy',
            8443: 'https-alt', 8888: 'http-alt', 9200: 'elasticsearch',
            27017: 'mongodb'
        }
    
    async def scan(self, target: ScanTarget) -> ScanResult:
        """Perform port security scan."""
        start_time = datetime.utcnow()
        findings = []
        technical_data = {}
        
        try:
            # Determine target IP
            target_ip = target.ip_address
            if not target_ip and target.domain:
                target_ip = await self._resolve_domain(target.domain)
            
            if not target_ip:
                raise ValueError("Could not resolve target IP address")
            
            # Scan top ports
            open_ports = await self.scan_top_ports(target_ip)
            technical_data['open_ports'] = [
                {
                    'port': port.number,
                    'protocol': port.protocol.value if port.protocol else 'tcp',
                    'service': service.service_name,
                    'version': service.version,
                    'banner': service.banner,
                    'state': service.state
                }
                for port, service in open_ports
            ]
            
            # Identify services
            services = await self.identify_services(target_ip, [port.number for port, _ in open_ports])
            technical_data['services'] = [
                {
                    'port': service.port.number,
                    'service_name': service.service_name,
                    'version': service.version,
                    'banner': service.banner,
                    'state': service.state
                }
                for service in services
            ]
            
            # Check for vulnerabilities
            vulnerabilities = []
            for service in services:
                vulns = await self.check_service_vulnerabilities(service)
                vulnerabilities.extend(vulns)
            
            technical_data['vulnerabilities'] = vulnerabilities
            
            # Generate findings
            findings.extend(self._analyze_open_ports(open_ports, target_ip))
            findings.extend(self._analyze_services(services, target_ip))
            findings.extend(self._analyze_vulnerabilities(vulnerabilities, target_ip))
            
            # Calculate score based on findings
            score = self._calculate_port_score(findings)
            
            scan_duration = (datetime.utcnow() - start_time).total_seconds()
            
            return ScanResult(
                scan_type=ScanType.PORTS,
                status=ScanStatus.COMPLETED,
                score=score,
                findings=findings,
                technical_data=technical_data,
                scan_duration=scan_duration
            )
            
        except Exception as e:
            scan_duration = (datetime.utcnow() - start_time).total_seconds()
            
            return ScanResult(
                scan_type=ScanType.PORTS,
                status=ScanStatus.FAILED,
                score=0,
                findings=[SecurityFinding(
                    title="Port Scan Failed",
                    description=f"Port scan failed with error: {str(e)}",
                    severity=SeverityLevel.HIGH,
                    category="ports",
                    recommendation="Check network connectivity and target availability"
                )],
                technical_data={'error': str(e)},
                scan_duration=scan_duration
            )
    
    async def scan_ports(self, target: str, ports: List[int] = None) -> List[ServiceInfo]:
        """Scan specific ports on a target."""
        if ports is None:
            ports = self.top_ports
        
        try:
            # Run nmap scan
            scan_result = await asyncio.get_event_loop().run_in_executor(
                None, self._run_nmap_scan, target, ports
            )
            
            services = []
            for port_num in ports:
                if str(port_num) in scan_result['scan'][target]['tcp']:
                    port_info = scan_result['scan'][target]['tcp'][str(port_num)]
                    
                    if port_info['state'] == 'open':
                        service_name = port_info.get('name', 'unknown')
                        version = port_info.get('version', '')
                        banner = port_info.get('product', '')
                        
                        port = Port(number=port_num)
                        service = ServiceInfo(
                            port=port,
                            service_name=service_name,
                            version=version,
                            banner=banner,
                            state='open'
                        )
                        services.append(service)
            
            return services
            
        except Exception as e:
            raise Exception(f"Port scan failed: {str(e)}")
    
    async def identify_services(self, target: str, ports: List[int]) -> List[ServiceInfo]:
        """Identify services running on ports."""
        try:
            # Run service detection scan
            scan_result = await asyncio.get_event_loop().run_in_executor(
                None, self._run_service_scan, target, ports
            )
            
            services = []
            for port_num in ports:
                if str(port_num) in scan_result['scan'][target]['tcp']:
                    port_info = scan_result['scan'][target]['tcp'][str(port_num)]
                    
                    if port_info['state'] == 'open':
                        service_name = port_info.get('name', 'unknown')
                        version = port_info.get('version', '')
                        banner = port_info.get('product', '')
                        
                        port = Port(number=port_num)
                        service = ServiceInfo(
                            port=port,
                            service_name=service_name,
                            version=version,
                            banner=banner,
                            state='open'
                        )
                        services.append(service)
            
            return services
            
        except Exception as e:
            raise Exception(f"Service identification failed: {str(e)}")
    
    async def check_service_vulnerabilities(self, service: ServiceInfo) -> List[Dict[str, Any]]:
        """Check for known vulnerabilities in services."""
        vulnerabilities = []
        
        # Check for common vulnerable services
        vulnerable_services = {
            'ftp': ['anonymous access', 'weak authentication'],
            'telnet': ['unencrypted communication', 'weak authentication'],
            'http': ['unencrypted communication', 'default credentials'],
            'mysql': ['weak authentication', 'default credentials'],
            'postgresql': ['weak authentication', 'default credentials'],
            'mongodb': ['no authentication', 'default configuration'],
            'elasticsearch': ['no authentication', 'exposed API'],
            'vnc': ['weak authentication', 'unencrypted communication']
        }
        
        service_name = service.service_name.lower()
        if service_name in vulnerable_services:
            for vuln in vulnerable_services[service_name]:
                vulnerabilities.append({
                    'service': service_name,
                    'port': service.port.number,
                    'vulnerability': vuln,
                    'severity': 'medium',
                    'description': f"{service_name} service may have {vuln} issues"
                })
        
        # Check for version-specific vulnerabilities
        if service.version:
            vulnerabilities.extend(self._check_version_vulnerabilities(service))
        
        return vulnerabilities
    
    async def scan_top_ports(self, target: str) -> List[tuple]:
        """Scan top 1000 most common ports."""
        try:
            # Scan top 1000 ports
            scan_result = await asyncio.get_event_loop().run_in_executor(
                None, self._run_top_ports_scan, target
            )
            
            open_ports = []
            if target in scan_result['scan']:
                for port_num, port_info in scan_result['scan'][target]['tcp'].items():
                    if port_info['state'] == 'open':
                        port = Port(number=int(port_num))
                        service_name = port_info.get('name', 'unknown')
                        version = port_info.get('version', '')
                        banner = port_info.get('product', '')
                        
                        service = ServiceInfo(
                            port=port,
                            service_name=service_name,
                            version=version,
                            banner=banner,
                            state='open'
                        )
                        open_ports.append((port, service))
            
            return open_ports
            
        except Exception as e:
            raise Exception(f"Top ports scan failed: {str(e)}")
    
    def get_scanner_info(self) -> Dict[str, Any]:
        """Get information about the port scanner."""
        return {
            'name': 'Port Scanner',
            'version': '1.0.0',
            'description': 'Port and service scanner using nmap',
            'capabilities': ['port_scan', 'service_detection', 'vulnerability_check']
        }
    
    def validate_target(self, target: ScanTarget) -> bool:
        """Validate if the target is suitable for port scanning."""
        return bool(target.ip_address or target.domain)
    
    async def _resolve_domain(self, domain: str) -> str:
        """Resolve domain name to IP address."""
        try:
            ip = await asyncio.get_event_loop().run_in_executor(
                None, socket.gethostbyname, domain
            )
            return ip
        except Exception:
            return None
    
    def _run_nmap_scan(self, target: str, ports: List[int]) -> Dict[str, Any]:
        """Run nmap port scan."""
        port_list = ','.join(map(str, ports))
        return self.nm.scan(target, port_list, arguments='-sS -T4')
    
    def _run_service_scan(self, target: str, ports: List[int]) -> Dict[str, Any]:
        """Run nmap service detection scan."""
        port_list = ','.join(map(str, ports))
        return self.nm.scan(target, port_list, arguments='-sV -sS -T4')
    
    def _run_top_ports_scan(self, target: str) -> Dict[str, Any]:
        """Run nmap top ports scan."""
        return self.nm.scan(target, arguments='--top-ports 1000 -sS -T4')
    
    def _check_version_vulnerabilities(self, service: ServiceInfo) -> List[Dict[str, Any]]:
        """Check for version-specific vulnerabilities."""
        vulnerabilities = []
        
        # This is a simplified implementation
        # In a real application, you would integrate with vulnerability databases
        service_name = service.service_name.lower()
        version = service.version.lower()
        
        # Example vulnerability checks
        if service_name == 'apache' and '2.2' in version:
            vulnerabilities.append({
                'service': service_name,
                'port': service.port.number,
                'vulnerability': 'Apache 2.2 End of Life',
                'severity': 'high',
                'description': 'Apache 2.2 is end of life and may have unpatched vulnerabilities'
            })
        
        if service_name == 'nginx' and '1.0' in version:
            vulnerabilities.append({
                'service': service_name,
                'port': service.port.number,
                'vulnerability': 'Nginx 1.0 Outdated',
                'severity': 'medium',
                'description': 'Nginx 1.0 is outdated and may have security issues'
            })
        
        return vulnerabilities
    
    def _analyze_open_ports(self, open_ports: List[tuple], target: str) -> List[SecurityFinding]:
        """Analyze open ports and generate findings."""
        findings = []
        
        if len(open_ports) > 20:
            findings.append(SecurityFinding(
                title="High Number of Open Ports",
                description=f"Found {len(open_ports)} open ports, which may increase attack surface",
                severity=SeverityLevel.MEDIUM,
                category="ports",
                recommendation="Review open ports and close unnecessary services",
                technical_details={'open_ports_count': len(open_ports)}
            ))
        
        # Check for dangerous ports
        dangerous_ports = {
            21: 'FTP (unencrypted)',
            23: 'Telnet (unencrypted)',
            135: 'RPC (Windows)',
            139: 'NetBIOS',
            445: 'SMB (Windows)',
            1433: 'SQL Server',
            3389: 'RDP (Windows)',
            5900: 'VNC (unencrypted)'
        }
        
        for port, service in open_ports:
            if port.number in dangerous_ports:
                findings.append(SecurityFinding(
                    title=f"Dangerous Port Open: {port.number}",
                    description=f"Port {port.number} ({dangerous_ports[port.number]}) is open",
                    severity=SeverityLevel.HIGH,
                    category="ports",
                    recommendation=f"Secure or close port {port.number}",
                    technical_details={
                        'port': port.number,
                        'service': service.service_name,
                        'description': dangerous_ports[port.number]
                    }
                ))
        
        return findings
    
    def _analyze_services(self, services: List[ServiceInfo], target: str) -> List[SecurityFinding]:
        """Analyze services and generate findings."""
        findings = []
        
        # Check for unencrypted services
        unencrypted_services = ['ftp', 'telnet', 'http', 'pop3', 'imap', 'smtp']
        
        for service in services:
            if service.service_name.lower() in unencrypted_services:
                findings.append(SecurityFinding(
                    title=f"Unencrypted Service: {service.service_name}",
                    description=f"Service {service.service_name} on port {service.port.number} uses unencrypted communication",
                    severity=SeverityLevel.MEDIUM,
                    category="ports",
                    recommendation=f"Use encrypted version of {service.service_name} (e.g., SFTP, HTTPS)",
                    technical_details={
                        'service': service.service_name,
                        'port': service.port.number,
                        'version': service.version
                    }
                ))
        
        return findings
    
    def _analyze_vulnerabilities(self, vulnerabilities: List[Dict[str, Any]], target: str) -> List[SecurityFinding]:
        """Analyze vulnerabilities and generate findings."""
        findings = []
        
        for vuln in vulnerabilities:
            severity = SeverityLevel.MEDIUM
            if vuln['severity'] == 'high':
                severity = SeverityLevel.HIGH
            elif vuln['severity'] == 'critical':
                severity = SeverityLevel.CRITICAL
            elif vuln['severity'] == 'low':
                severity = SeverityLevel.LOW
            
            findings.append(SecurityFinding(
                title=f"Service Vulnerability: {vuln['vulnerability']}",
                description=vuln['description'],
                severity=severity,
                category="ports",
                recommendation=f"Update {vuln['service']} service and apply security patches",
                technical_details=vuln
            ))
        
        return findings
    
    def _calculate_port_score(self, findings: List[SecurityFinding]) -> int:
        """Calculate port security score based on findings."""
        if not findings:
            return 100
        
        penalty = 0
        for finding in findings:
            if finding.severity == SeverityLevel.CRITICAL:
                penalty += 30
            elif finding.severity == SeverityLevel.HIGH:
                penalty += 20
            elif finding.severity == SeverityLevel.MEDIUM:
                penalty += 10
            elif finding.severity == SeverityLevel.LOW:
                penalty += 5
            else:
                penalty += 1
        
        return max(0, 100 - penalty)
