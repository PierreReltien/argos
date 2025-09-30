"""
Web Scanner implementation for Argos.

This module implements web application security scanning including
HTTP headers analysis, vulnerability detection, and CMS version checking.
"""

import asyncio
import aiohttp
import re
from typing import List, Dict, Any, Optional
from datetime import datetime
from urllib.parse import urljoin, urlparse

from ...domain.entities.scan_entities import ScanTarget, ScanResult, SecurityFinding, ScanType, ScanStatus, SeverityLevel
from ...domain.value_objects.security_objects import HTTPHeader
from ...domain.repositories.scanner_interfaces import WebScannerInterface


class WebScanner(WebScannerInterface):
    """Web application security scanner implementation."""
    
    def __init__(self, timeout: int = 10):
        self.timeout = timeout
        
        # Security headers to check
        self.security_headers = [
            'strict-transport-security',
            'content-security-policy',
            'x-frame-options',
            'x-content-type-options',
            'x-xss-protection',
            'referrer-policy',
            'permissions-policy',
            'cross-origin-embedder-policy',
            'cross-origin-opener-policy',
            'cross-origin-resource-policy'
        ]
        
        # Sensitive files to check
        self.sensitive_files = [
            '/.env', '/.git/config', '/.htaccess', '/web.config',
            '/phpinfo.php', '/info.php', '/test.php', '/admin.php',
            '/wp-config.php', '/wp-admin/', '/administrator/',
            '/.svn/', '/.git/', '/backup/', '/backups/',
            '/config.php', '/database.sql', '/dump.sql'
        ]
        
        # CMS detection patterns
        self.cms_patterns = {
            'wordpress': [
                r'wp-content/themes/',
                r'wp-includes/',
                r'wp-admin/',
                r'generator.*wordpress'
            ],
            'drupal': [
                r'/sites/default/files/',
                r'/modules/',
                r'generator.*drupal'
            ],
            'joomla': [
                r'/media/',
                r'/administrator/',
                r'generator.*joomla'
            ],
            'magento': [
                r'/skin/',
                r'/js/',
                r'generator.*magento'
            ]
        }
    
    async def scan(self, target: ScanTarget) -> ScanResult:
        """Perform web security scan."""
        start_time = datetime.utcnow()
        findings = []
        technical_data = {}
        
        try:
            # Determine target URL
            if target.domain:
                url = f"https://{target.domain}"
            else:
                raise ValueError("Domain is required for web scanning")
            
            # Check if HTTPS is available, fallback to HTTP
            try:
                await self._check_url_availability(url)
            except Exception:
                url = f"http://{target.domain}"
                await self._check_url_availability(url)
            
            # Check security headers
            headers_result = await self.check_security_headers(url)
            technical_data['security_headers'] = [
                {
                    'name': header.name,
                    'value': header.value,
                    'present': header.present
                }
                for header in headers_result
            ]
            findings.extend(self._analyze_security_headers(headers_result, url))
            
            # Scan for vulnerabilities
            vulnerabilities = await self.scan_for_vulnerabilities(url)
            technical_data['vulnerabilities'] = vulnerabilities
            findings.extend(self._analyze_vulnerabilities(vulnerabilities, url))
            
            # Check CMS version
            cms_result = await self.check_cms_version(url)
            technical_data['cms'] = cms_result
            findings.extend(self._analyze_cms(cms_result, url))
            
            # Test HTTP methods
            methods_result = await self.test_http_methods(url)
            technical_data['http_methods'] = methods_result
            findings.extend(self._analyze_http_methods(methods_result, url))
            
            # Check sensitive files
            sensitive_files_result = await self.check_sensitive_files(url)
            technical_data['sensitive_files'] = sensitive_files_result
            findings.extend(self._analyze_sensitive_files(sensitive_files_result, url))
            
            # Calculate score based on findings
            score = self._calculate_web_score(findings)
            
            scan_duration = (datetime.utcnow() - start_time).total_seconds()
            
            return ScanResult(
                scan_type=ScanType.WEB,
                status=ScanStatus.COMPLETED,
                score=score,
                findings=findings,
                technical_data=technical_data,
                scan_duration=scan_duration
            )
            
        except Exception as e:
            scan_duration = (datetime.utcnow() - start_time).total_seconds()
            
            return ScanResult(
                scan_type=ScanType.WEB,
                status=ScanStatus.FAILED,
                score=0,
                findings=[SecurityFinding(
                    title="Web Scan Failed",
                    description=f"Web scan failed with error: {str(e)}",
                    severity=SeverityLevel.HIGH,
                    category="web",
                    recommendation="Check web server configuration and accessibility"
                )],
                technical_data={'error': str(e)},
                scan_duration=scan_duration
            )
    
    async def check_security_headers(self, url: str) -> List[HTTPHeader]:
        """Check HTTP security headers."""
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=self.timeout)) as session:
                async with session.get(url) as response:
                    headers = []
                    
                    for header_name in self.security_headers:
                        header_value = response.headers.get(header_name, '')
                        headers.append(HTTPHeader(
                            name=header_name,
                            value=header_value,
                            present=bool(header_value)
                        ))
                    
                    return headers
                    
        except Exception as e:
            raise Exception(f"Failed to check security headers: {str(e)}")
    
    async def scan_for_vulnerabilities(self, url: str) -> List[Dict[str, Any]]:
        """Scan for common web vulnerabilities."""
        vulnerabilities = []
        
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=self.timeout)) as session:
                # Check for SQL injection in URL parameters
                sql_payloads = ["'", "\"", "1' OR '1'='1", "1\" OR \"1\"=\"1"]
                parsed_url = urlparse(url)
                
                for payload in sql_payloads:
                    test_url = f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}?id={payload}"
                    try:
                        async with session.get(test_url) as response:
                            if response.status == 200:
                                content = await response.text()
                                if any(error in content.lower() for error in ['sql error', 'mysql error', 'syntax error']):
                                    vulnerabilities.append({
                                        'type': 'SQL Injection',
                                        'severity': 'high',
                                        'description': 'Potential SQL injection vulnerability detected',
                                        'url': test_url
                                    })
                                    break
                    except Exception:
                        continue
                
                # Check for XSS vulnerability
                xss_payloads = ["<script>alert('xss')</script>", "javascript:alert('xss')"]
                
                for payload in xss_payloads:
                    test_url = f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}?q={payload}"
                    try:
                        async with session.get(test_url) as response:
                            if response.status == 200:
                                content = await response.text()
                                if payload in content:
                                    vulnerabilities.append({
                                        'type': 'Cross-Site Scripting (XSS)',
                                        'severity': 'high',
                                        'description': 'Potential XSS vulnerability detected',
                                        'url': test_url
                                    })
                                    break
                    except Exception:
                        continue
                
                # Check for directory traversal
                traversal_payloads = ["../", "..\\", "../../../etc/passwd"]
                
                for payload in traversal_payloads:
                    test_url = f"{parsed_url.scheme}://{parsed_url.netloc}/file.php?path={payload}"
                    try:
                        async with session.get(test_url) as response:
                            if response.status == 200:
                                content = await response.text()
                                if 'root:' in content or 'bin:' in content:
                                    vulnerabilities.append({
                                        'type': 'Directory Traversal',
                                        'severity': 'high',
                                        'description': 'Potential directory traversal vulnerability detected',
                                        'url': test_url
                                    })
                                    break
                    except Exception:
                        continue
                
        except Exception as e:
            # Vulnerability scanning is optional, don't fail the entire scan
            vulnerabilities.append({
                'type': 'Scan Error',
                'severity': 'info',
                'description': f'Vulnerability scan failed: {str(e)}',
                'url': url
            })
        
        return vulnerabilities
    
    async def check_cms_version(self, url: str) -> Dict[str, Any]:
        """Check CMS version and known issues."""
        cms_info = {
            'detected': False,
            'cms_type': None,
            'version': None,
            'vulnerabilities': []
        }
        
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=self.timeout)) as session:
                async with session.get(url) as response:
                    content = await response.text()
                    headers = response.headers
                    
                    # Check generator header
                    generator = headers.get('X-Generator', '').lower()
                    
                    # Check for CMS patterns
                    for cms_type, patterns in self.cms_patterns.items():
                        for pattern in patterns:
                            if re.search(pattern, content, re.IGNORECASE) or re.search(pattern, generator):
                                cms_info['detected'] = True
                                cms_info['cms_type'] = cms_type
                                
                                # Try to extract version
                                version_pattern = rf'{cms_type}[^0-9]*([0-9]+\.[0-9]+(?:\.[0-9]+)?)'
                                version_match = re.search(version_pattern, content, re.IGNORECASE)
                                if version_match:
                                    cms_info['version'] = version_match.group(1)
                                
                                break
                        
                        if cms_info['detected']:
                            break
                    
                    # Check for known vulnerabilities based on CMS type and version
                    if cms_info['detected'] and cms_info['version']:
                        cms_info['vulnerabilities'] = self._check_cms_vulnerabilities(
                            cms_info['cms_type'], cms_info['version']
                        )
                    
        except Exception as e:
            cms_info['error'] = str(e)
        
        return cms_info
    
    async def test_http_methods(self, url: str) -> List[str]:
        """Test allowed HTTP methods."""
        allowed_methods = []
        
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=self.timeout)) as session:
                methods_to_test = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS', 'TRACE']
                
                for method in methods_to_test:
                    try:
                        async with session.request(method, url) as response:
                            if response.status not in [405, 501]:  # Method not allowed / Not implemented
                                allowed_methods.append(method)
                    except Exception:
                        continue
                        
        except Exception as e:
            # Method testing is optional
            pass
        
        return allowed_methods
    
    async def check_sensitive_files(self, url: str) -> List[str]:
        """Check for sensitive files and directories."""
        found_files = []
        
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=self.timeout)) as session:
                for file_path in self.sensitive_files:
                    test_url = urljoin(url, file_path)
                    try:
                        async with session.get(test_url) as response:
                            if response.status == 200:
                                found_files.append(file_path)
                    except Exception:
                        continue
                        
        except Exception as e:
            # File checking is optional
            pass
        
        return found_files
    
    def get_scanner_info(self) -> Dict[str, Any]:
        """Get information about the web scanner."""
        return {
            'name': 'Web Scanner',
            'version': '1.0.0',
            'description': 'Web application security scanner with headers and vulnerability analysis',
            'capabilities': ['security_headers', 'vulnerability_scan', 'cms_detection', 'http_methods']
        }
    
    def validate_target(self, target: ScanTarget) -> bool:
        """Validate if the target is suitable for web scanning."""
        return bool(target.domain)
    
    async def _check_url_availability(self, url: str) -> None:
        """Check if URL is accessible."""
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=self.timeout)) as session:
            async with session.get(url) as response:
                if response.status >= 400:
                    raise Exception(f"URL returned status {response.status}")
    
    def _check_cms_vulnerabilities(self, cms_type: str, version: str) -> List[Dict[str, Any]]:
        """Check for known CMS vulnerabilities."""
        vulnerabilities = []
        
        # This is a simplified implementation
        # In a real application, you would integrate with vulnerability databases
        
        if cms_type == 'wordpress':
            if version.startswith('4.'):
                vulnerabilities.append({
                    'type': 'WordPress 4.x Vulnerabilities',
                    'severity': 'medium',
                    'description': 'WordPress 4.x may have known security vulnerabilities'
                })
        
        elif cms_type == 'drupal':
            if version.startswith('7.'):
                vulnerabilities.append({
                    'type': 'Drupal 7.x Vulnerabilities',
                    'severity': 'medium',
                    'description': 'Drupal 7.x may have known security vulnerabilities'
                })
        
        return vulnerabilities
    
    def _analyze_security_headers(self, headers: List[HTTPHeader], url: str) -> List[SecurityFinding]:
        """Analyze security headers and generate findings."""
        findings = []
        
        # Check for missing critical headers
        critical_headers = {
            'strict-transport-security': 'HSTS',
            'content-security-policy': 'CSP',
            'x-frame-options': 'X-Frame-Options',
            'x-content-type-options': 'X-Content-Type-Options'
        }
        
        present_headers = {h.name: h for h in headers if h.present}
        
        for header_name, display_name in critical_headers.items():
            if header_name not in present_headers:
                findings.append(SecurityFinding(
                    title=f"Missing Security Header: {display_name}",
                    description=f"Missing {display_name} security header",
                    severity=SeverityLevel.MEDIUM,
                    category="web",
                    recommendation=f"Implement {display_name} security header",
                    technical_details={'missing_header': header_name}
                ))
        
        # Check HSTS configuration
        if 'strict-transport-security' in present_headers:
            hsts_header = present_headers['strict-transport-security']
            if 'max-age' not in hsts_header.value:
                findings.append(SecurityFinding(
                    title="HSTS Missing Max-Age",
                    description="HSTS header missing max-age directive",
                    severity=SeverityLevel.LOW,
                    category="web",
                    recommendation="Add max-age directive to HSTS header",
                    technical_details={'hsts_header': hsts_header.value}
                ))
        
        return findings
    
    def _analyze_vulnerabilities(self, vulnerabilities: List[Dict[str, Any]], url: str) -> List[SecurityFinding]:
        """Analyze vulnerabilities and generate findings."""
        findings = []
        
        for vuln in vulnerabilities:
            if vuln['type'] == 'Scan Error':
                continue  # Skip scan errors
            
            severity = SeverityLevel.MEDIUM
            if vuln['severity'] == 'high':
                severity = SeverityLevel.HIGH
            elif vuln['severity'] == 'critical':
                severity = SeverityLevel.CRITICAL
            elif vuln['severity'] == 'low':
                severity = SeverityLevel.LOW
            
            findings.append(SecurityFinding(
                title=f"Web Vulnerability: {vuln['type']}",
                description=vuln['description'],
                severity=severity,
                category="web",
                recommendation=f"Fix {vuln['type']} vulnerability",
                technical_details=vuln
            ))
        
        return findings
    
    def _analyze_cms(self, cms_result: Dict[str, Any], url: str) -> List[SecurityFinding]:
        """Analyze CMS information and generate findings."""
        findings = []
        
        if cms_result['detected']:
            cms_type = cms_result['cms_type']
            version = cms_result.get('version', 'Unknown')
            
            findings.append(SecurityFinding(
                title=f"CMS Detected: {cms_type.title()}",
                description=f"Detected {cms_type} version {version}",
                severity=SeverityLevel.INFO,
                category="web",
                recommendation=f"Keep {cms_type} updated to latest version",
                technical_details=cms_result
            ))
            
            # Check for CMS vulnerabilities
            for vuln in cms_result.get('vulnerabilities', []):
                severity = SeverityLevel.MEDIUM
                if vuln['severity'] == 'high':
                    severity = SeverityLevel.HIGH
                
                findings.append(SecurityFinding(
                    title=f"CMS Vulnerability: {vuln['type']}",
                    description=vuln['description'],
                    severity=severity,
                    category="web",
                    recommendation=f"Update {cms_type} to fix vulnerabilities",
                    technical_details=vuln
                ))
        
        return findings
    
    def _analyze_http_methods(self, methods: List[str], url: str) -> List[SecurityFinding]:
        """Analyze HTTP methods and generate findings."""
        findings = []
        
        dangerous_methods = ['PUT', 'DELETE', 'PATCH', 'TRACE']
        allowed_dangerous = [m for m in methods if m in dangerous_methods]
        
        if allowed_dangerous:
            findings.append(SecurityFinding(
                title="Dangerous HTTP Methods Allowed",
                description=f"Dangerous HTTP methods allowed: {', '.join(allowed_dangerous)}",
                severity=SeverityLevel.MEDIUM,
                category="web",
                recommendation="Disable dangerous HTTP methods (PUT, DELETE, PATCH, TRACE)",
                technical_details={'allowed_methods': methods}
            ))
        
        return findings
    
    def _analyze_sensitive_files(self, files: List[str], url: str) -> List[SecurityFinding]:
        """Analyze sensitive files and generate findings."""
        findings = []
        
        if files:
            findings.append(SecurityFinding(
                title="Sensitive Files Exposed",
                description=f"Found {len(files)} sensitive files accessible",
                severity=SeverityLevel.HIGH,
                category="web",
                recommendation="Remove or secure sensitive files",
                technical_details={'exposed_files': files}
            ))
        
        return findings
    
    def _calculate_web_score(self, findings: List[SecurityFinding]) -> int:
        """Calculate web security score based on findings."""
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
