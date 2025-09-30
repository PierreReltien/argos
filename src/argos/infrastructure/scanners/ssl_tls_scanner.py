"""
SSL/TLS Scanner implementation for Argos.

This module implements SSL/TLS security scanning including certificate validation,
protocol testing, cipher suite analysis, and HSTS configuration checks.
"""

import asyncio
import ssl
import socket
from typing import List, Dict, Any, Optional, Tuple
from datetime import datetime, timedelta
import re

from ...domain.entities.scan_entities import ScanTarget, ScanResult, SecurityFinding, ScanType, ScanStatus, SeverityLevel
from ...domain.value_objects.security_objects import SSLInfo
from ...domain.repositories.scanner_interfaces import SSLTLSscannerInterface


class SSLTLSscanner(SSLTLSscannerInterface):
    """SSL/TLS security scanner implementation."""
    
    def __init__(self, timeout: int = 10):
        self.timeout = timeout
        self.tls_versions = {
            'SSLv2': ssl.PROTOCOL_SSLv2,
            'SSLv3': ssl.PROTOCOL_SSLv3,
            'TLSv1': ssl.PROTOCOL_TLSv1,
            'TLSv1.1': ssl.PROTOCOL_TLSv1_1,
            'TLSv1.2': ssl.PROTOCOL_TLSv1_2,
            'TLSv1.3': ssl.PROTOCOL_TLSv1_3
        }
    
    async def scan(self, target: ScanTarget) -> ScanResult:
        """Perform SSL/TLS security scan."""
        start_time = datetime.utcnow()
        findings = []
        technical_data = {}
        
        try:
            domain = target.domain
            port = 443
            
            # Get certificate information
            cert_info = await self.get_certificate_info(domain, port)
            technical_data['certificate'] = {
                'issuer': cert_info.issuer,
                'subject': cert_info.subject,
                'valid_from': cert_info.valid_from,
                'valid_to': cert_info.valid_to,
                'serial_number': cert_info.serial_number,
                'fingerprint': cert_info.fingerprint,
                'key_size': cert_info.key_size,
                'signature_algorithm': cert_info.signature_algorithm
            }
            
            # Check certificate validity
            validity_result = await self.check_certificate_validity(domain)
            technical_data['validity'] = validity_result
            findings.extend(self._analyze_certificate_validity(validity_result, domain))
            
            # Test TLS protocols
            protocols_result = await self.test_tls_protocols(domain)
            technical_data['protocols'] = protocols_result
            findings.extend(self._analyze_protocols(protocols_result, domain))
            
            # Test cipher suites
            ciphers_result = await self.test_cipher_suites(domain)
            technical_data['ciphers'] = ciphers_result
            findings.extend(self._analyze_ciphers(ciphers_result, domain))
            
            # Check HSTS configuration
            hsts_result = await self.check_hsts_configuration(domain)
            technical_data['hsts'] = hsts_result
            findings.extend(self._analyze_hsts(hsts_result, domain))
            
            # Calculate score based on findings
            score = self._calculate_ssl_score(findings)
            
            scan_duration = (datetime.utcnow() - start_time).total_seconds()
            
            return ScanResult(
                scan_type=ScanType.SSL_TLS,
                status=ScanStatus.COMPLETED,
                score=score,
                findings=findings,
                technical_data=technical_data,
                scan_duration=scan_duration
            )
            
        except Exception as e:
            scan_duration = (datetime.utcnow() - start_time).total_seconds()
            
            return ScanResult(
                scan_type=ScanType.SSL_TLS,
                status=ScanStatus.FAILED,
                score=0,
                findings=[SecurityFinding(
                    title="SSL/TLS Scan Failed",
                    description=f"SSL/TLS scan failed with error: {str(e)}",
                    severity=SeverityLevel.HIGH,
                    category="ssl_tls",
                    recommendation="Check SSL/TLS configuration and certificate validity"
                )],
                technical_data={'error': str(e)},
                scan_duration=scan_duration
            )
    
    async def get_certificate_info(self, domain: str, port: int = 443) -> SSLInfo:
        """Get SSL certificate information."""
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((domain, port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    cert_der = ssock.getpeercert(binary_form=True)
                    
                    # Get certificate details
                    issuer = dict(x[0] for x in cert['issuer'])
                    subject = dict(x[0] for x in cert['subject'])
                    
                    return SSLInfo(
                        issuer=issuer.get('organizationName', 'Unknown'),
                        subject=subject.get('commonName', domain),
                        valid_from=cert['notBefore'],
                        valid_to=cert['notAfter'],
                        serial_number=str(cert['serialNumber']),
                        fingerprint=cert.get('fingerprint', 'Unknown'),
                        key_size=cert.get('keySize', 0),
                        signature_algorithm=cert.get('signatureAlgorithm', 'Unknown')
                    )
                    
        except Exception as e:
            raise Exception(f"Failed to get certificate info: {str(e)}")
    
    async def check_certificate_validity(self, domain: str) -> Dict[str, Any]:
        """Check certificate validity and expiration."""
        try:
            cert_info = await self.get_certificate_info(domain)
            
            # Parse dates
            valid_from = datetime.strptime(cert_info.valid_from, '%b %d %H:%M:%S %Y %Z')
            valid_to = datetime.strptime(cert_info.valid_to, '%b %d %H:%M:%S %Y %Z')
            now = datetime.utcnow()
            
            # Calculate days until expiration
            days_until_expiry = (valid_to - now).days
            
            # Check if certificate is expired
            is_expired = now > valid_to
            
            # Check if certificate is valid yet
            is_valid_yet = now >= valid_from
            
            # Check if certificate expires soon (within 30 days)
            expires_soon = days_until_expiry <= 30 and days_until_expiry > 0
            
            return {
                'valid_from': cert_info.valid_from,
                'valid_to': cert_info.valid_to,
                'is_expired': is_expired,
                'is_valid_yet': is_valid_yet,
                'expires_soon': expires_soon,
                'days_until_expiry': days_until_expiry,
                'issuer': cert_info.issuer,
                'subject': cert_info.subject,
                'key_size': cert_info.key_size
            }
            
        except Exception as e:
            return {
                'error': str(e),
                'is_expired': True,
                'is_valid_yet': False,
                'expires_soon': False,
                'days_until_expiry': -1
            }
    
    async def test_tls_protocols(self, domain: str) -> Dict[str, bool]:
        """Test supported TLS protocols."""
        protocols_result = {}
        
        for protocol_name, protocol_constant in self.tls_versions.items():
            try:
                # Skip SSLv2 and SSLv3 as they are deprecated
                if protocol_name in ['SSLv2', 'SSLv3']:
                    protocols_result[protocol_name] = False
                    continue
                
                context = ssl.SSLContext(protocol_constant)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                
                with socket.create_connection((domain, 443), timeout=self.timeout) as sock:
                    with context.wrap_socket(sock, server_hostname=domain) as ssock:
                        protocols_result[protocol_name] = True
                        
            except Exception:
                protocols_result[protocol_name] = False
        
        return protocols_result
    
    async def test_cipher_suites(self, domain: str) -> List[str]:
        """Test supported cipher suites."""
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((domain, 443), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cipher = ssock.cipher()
                    if cipher:
                        return [f"{cipher[0]} - {cipher[1]} - {cipher[2]}"]
                    else:
                        return []
                        
        except Exception:
            return []
    
    async def check_hsts_configuration(self, domain: str) -> Dict[str, Any]:
        """Check HSTS configuration."""
        try:
            import aiohttp
            
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=self.timeout)) as session:
                async with session.get(f"https://{domain}") as response:
                    hsts_header = response.headers.get('Strict-Transport-Security', '')
                    
                    if hsts_header:
                        # Parse HSTS header
                        max_age_match = re.search(r'max-age=(\d+)', hsts_header)
                        include_subdomains = 'includeSubDomains' in hsts_header
                        preload = 'preload' in hsts_header
                        
                        max_age = int(max_age_match.group(1)) if max_age_match else 0
                        
                        return {
                            'present': True,
                            'header': hsts_header,
                            'max_age': max_age,
                            'include_subdomains': include_subdomains,
                            'preload': preload,
                            'is_secure': max_age >= 31536000  # 1 year
                        }
                    else:
                        return {
                            'present': False,
                            'header': None,
                            'max_age': 0,
                            'include_subdomains': False,
                            'preload': False,
                            'is_secure': False
                        }
                        
        except Exception as e:
            return {
                'present': False,
                'error': str(e),
                'header': None,
                'max_age': 0,
                'include_subdomains': False,
                'preload': False,
                'is_secure': False
            }
    
    def get_scanner_info(self) -> Dict[str, Any]:
        """Get information about the SSL/TLS scanner."""
        return {
            'name': 'SSL/TLS Scanner',
            'version': '1.0.0',
            'description': 'SSL/TLS security scanner with certificate and protocol analysis',
            'capabilities': ['certificate', 'protocols', 'ciphers', 'hsts']
        }
    
    def validate_target(self, target: ScanTarget) -> bool:
        """Validate if the target is suitable for SSL/TLS scanning."""
        return bool(target.domain)
    
    def _analyze_certificate_validity(self, validity_result: Dict[str, Any], domain: str) -> List[SecurityFinding]:
        """Analyze certificate validity and generate findings."""
        findings = []
        
        if validity_result.get('is_expired'):
            findings.append(SecurityFinding(
                title="Expired SSL Certificate",
                description=f"SSL certificate for {domain} has expired",
                severity=SeverityLevel.CRITICAL,
                category="ssl_tls",
                recommendation="Renew SSL certificate immediately",
                technical_details=validity_result
            ))
        
        if validity_result.get('expires_soon'):
            days = validity_result.get('days_until_expiry', 0)
            findings.append(SecurityFinding(
                title="SSL Certificate Expiring Soon",
                description=f"SSL certificate for {domain} expires in {days} days",
                severity=SeverityLevel.MEDIUM,
                category="ssl_tls",
                recommendation="Renew SSL certificate before expiration",
                technical_details=validity_result
            ))
        
        key_size = validity_result.get('key_size', 0)
        if key_size > 0 and key_size < 2048:
            findings.append(SecurityFinding(
                title="Weak SSL Certificate Key",
                description=f"SSL certificate uses weak {key_size}-bit key",
                severity=SeverityLevel.HIGH,
                category="ssl_tls",
                recommendation="Use SSL certificate with at least 2048-bit key",
                technical_details=validity_result
            ))
        
        return findings
    
    def _analyze_protocols(self, protocols_result: Dict[str, bool], domain: str) -> List[SecurityFinding]:
        """Analyze TLS protocols and generate findings."""
        findings = []
        
        # Check for weak protocols
        weak_protocols = ['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1']
        supported_weak = [p for p in weak_protocols if protocols_result.get(p, False)]
        
        if supported_weak:
            findings.append(SecurityFinding(
                title="Weak TLS Protocols Supported",
                description=f"Server supports weak protocols: {', '.join(supported_weak)}",
                severity=SeverityLevel.HIGH,
                category="ssl_tls",
                recommendation="Disable weak TLS protocols (SSLv2, SSLv3, TLSv1, TLSv1.1)",
                technical_details={'supported_protocols': protocols_result}
            ))
        
        # Check for modern protocols
        modern_protocols = ['TLSv1.2', 'TLSv1.3']
        supported_modern = [p for p in modern_protocols if protocols_result.get(p, False)]
        
        if not supported_modern:
            findings.append(SecurityFinding(
                title="No Modern TLS Protocols",
                description="Server does not support modern TLS protocols (TLSv1.2, TLSv1.3)",
                severity=SeverityLevel.CRITICAL,
                category="ssl_tls",
                recommendation="Enable modern TLS protocols (TLSv1.2, TLSv1.3)",
                technical_details={'supported_protocols': protocols_result}
            ))
        
        return findings
    
    def _analyze_ciphers(self, ciphers_result: List[str], domain: str) -> List[SecurityFinding]:
        """Analyze cipher suites and generate findings."""
        findings = []
        
        if not ciphers_result:
            findings.append(SecurityFinding(
                title="No Cipher Information Available",
                description="Could not retrieve cipher suite information",
                severity=SeverityLevel.MEDIUM,
                category="ssl_tls",
                recommendation="Check SSL/TLS configuration and cipher suite settings",
                technical_details={'ciphers': ciphers_result}
            ))
        
        return findings
    
    def _analyze_hsts(self, hsts_result: Dict[str, Any], domain: str) -> List[SecurityFinding]:
        """Analyze HSTS configuration and generate findings."""
        findings = []
        
        if not hsts_result.get('present'):
            findings.append(SecurityFinding(
                title="Missing HSTS Header",
                description=f"No HSTS header found for {domain}",
                severity=SeverityLevel.MEDIUM,
                category="ssl_tls",
                recommendation="Implement HSTS header with appropriate max-age",
                technical_details=hsts_result
            ))
        else:
            max_age = hsts_result.get('max_age', 0)
            if max_age < 31536000:  # Less than 1 year
                findings.append(SecurityFinding(
                    title="Short HSTS Max-Age",
                    description=f"HSTS max-age is {max_age} seconds (less than 1 year)",
                    severity=SeverityLevel.LOW,
                    category="ssl_tls",
                    recommendation="Set HSTS max-age to at least 1 year (31536000 seconds)",
                    technical_details=hsts_result
                ))
            
            if not hsts_result.get('include_subdomains'):
                findings.append(SecurityFinding(
                    title="HSTS Missing includeSubDomains",
                    description="HSTS header does not include subdomains",
                    severity=SeverityLevel.LOW,
                    category="ssl_tls",
                    recommendation="Add includeSubDomains to HSTS header",
                    technical_details=hsts_result
                ))
        
        return findings
    
    def _calculate_ssl_score(self, findings: List[SecurityFinding]) -> int:
        """Calculate SSL/TLS security score based on findings."""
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
