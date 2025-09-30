"""
DNS Scanner implementation for Argos.

This module implements DNS security scanning including SPF, DKIM, DMARC checks
and subdomain discovery.
"""

import asyncio
import dns.resolver
import dns.query
import dns.zone
from typing import List, Dict, Any, Optional
from datetime import datetime
import re

from ...domain.entities.scan_entities import ScanTarget, ScanResult, SecurityFinding, ScanType, ScanStatus, SeverityLevel
from ...domain.value_objects.security_objects import DNSEntry
from ...domain.repositories.scanner_interfaces import DNSScannerInterface


class DNSScanner(DNSScannerInterface):
    """DNS security scanner implementation."""
    
    def __init__(self, timeout: int = 10):
        self.timeout = timeout
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = timeout
        self.resolver.lifetime = timeout
    
    async def scan(self, target: ScanTarget) -> ScanResult:
        """Perform DNS security scan."""
        start_time = datetime.utcnow()
        findings = []
        technical_data = {}
        
        try:
            domain = target.domain
            
            # Get basic DNS records
            dns_records = await self.get_dns_records(domain)
            technical_data['dns_records'] = [
                {
                    'type': record.record_type,
                    'name': record.name,
                    'value': record.value,
                    'ttl': record.ttl
                }
                for record in dns_records
            ]
            
            # Check SPF record
            spf_result = await self.check_spf_record(domain)
            technical_data['spf'] = spf_result
            findings.extend(self._analyze_spf_result(spf_result, domain))
            
            # Check DKIM record
            dkim_result = await self.check_dkim_record(domain)
            technical_data['dkim'] = dkim_result
            findings.extend(self._analyze_dkim_result(dkim_result, domain))
            
            # Check DMARC record
            dmarc_result = await self.check_dmarc_record(domain)
            technical_data['dmarc'] = dmarc_result
            findings.extend(self._analyze_dmarc_result(dmarc_result, domain))
            
            # Discover subdomains (optional, can be resource intensive)
            try:
                subdomains = await self.discover_subdomains(domain)
                technical_data['subdomains'] = subdomains
                findings.extend(self._analyze_subdomains(subdomains, domain))
            except Exception as e:
                # Subdomain discovery is optional, don't fail the entire scan
                technical_data['subdomain_discovery_error'] = str(e)
            
            # Calculate score based on findings
            score = self._calculate_dns_score(findings)
            
            scan_duration = (datetime.utcnow() - start_time).total_seconds()
            
            return ScanResult(
                scan_type=ScanType.DNS,
                status=ScanStatus.COMPLETED,
                score=score,
                findings=findings,
                technical_data=technical_data,
                scan_duration=scan_duration
            )
            
        except Exception as e:
            scan_duration = (datetime.utcnow() - start_time).total_seconds()
            
            return ScanResult(
                scan_type=ScanType.DNS,
                status=ScanStatus.FAILED,
                score=0,
                findings=[SecurityFinding(
                    title="DNS Scan Failed",
                    description=f"DNS scan failed with error: {str(e)}",
                    severity=SeverityLevel.HIGH,
                    category="dns",
                    recommendation="Check domain configuration and DNS server availability"
                )],
                technical_data={'error': str(e)},
                scan_duration=scan_duration
            )
    
    async def get_dns_records(self, domain: str) -> List[DNSEntry]:
        """Get DNS records for a domain."""
        records = []
        record_types = ['A', 'AAAA', 'MX', 'TXT', 'CNAME', 'NS', 'SOA']
        
        for record_type in record_types:
            try:
                answers = await asyncio.get_event_loop().run_in_executor(
                    None, self.resolver.resolve, domain, record_type
                )
                
                for answer in answers:
                    records.append(DNSEntry(
                        record_type=record_type,
                        name=domain,
                        value=str(answer),
                        ttl=answers.rrset.ttl
                    ))
                    
            except Exception:
                # Record type not found, continue
                continue
        
        return records
    
    async def check_spf_record(self, domain: str) -> Dict[str, Any]:
        """Check SPF record configuration."""
        try:
            answers = await asyncio.get_event_loop().run_in_executor(
                None, self.resolver.resolve, domain, 'TXT'
            )
            
            spf_record = None
            for answer in answers:
                txt_value = str(answer).strip('"')
                if txt_value.startswith('v=spf1'):
                    spf_record = txt_value
                    break
            
            if not spf_record:
                return {
                    'present': False,
                    'record': None,
                    'mechanisms': [],
                    'qualifier': None
                }
            
            # Parse SPF record
            mechanisms = []
            qualifier = '+'
            
            parts = spf_record.split()
            for part in parts[1:]:  # Skip 'v=spf1'
                if part.startswith(('+', '-', '~', '?')):
                    qualifier = part[0]
                    mechanism = part[1:]
                else:
                    mechanism = part
                
                mechanisms.append({
                    'qualifier': qualifier,
                    'mechanism': mechanism
                })
            
            return {
                'present': True,
                'record': spf_record,
                'mechanisms': mechanisms,
                'qualifier': qualifier
            }
            
        except Exception as e:
            return {
                'present': False,
                'error': str(e),
                'record': None,
                'mechanisms': [],
                'qualifier': None
            }
    
    async def check_dkim_record(self, domain: str) -> Dict[str, Any]:
        """Check DKIM record configuration."""
        try:
            # Check common DKIM selectors
            selectors = ['default', 'mail', 'k1', 'selector1', 'selector2']
            dkim_records = []
            
            for selector in selectors:
                dkim_domain = f"{selector}._domainkey.{domain}"
                try:
                    answers = await asyncio.get_event_loop().run_in_executor(
                        None, self.resolver.resolve, dkim_domain, 'TXT'
                    )
                    
                    for answer in answers:
                        txt_value = str(answer).strip('"')
                        if txt_value.startswith('v=DKIM1'):
                            dkim_records.append({
                                'selector': selector,
                                'record': txt_value,
                                'domain': dkim_domain
                            })
                            break
                            
                except Exception:
                    continue
            
            return {
                'present': len(dkim_records) > 0,
                'records': dkim_records,
                'count': len(dkim_records)
            }
            
        except Exception as e:
            return {
                'present': False,
                'error': str(e),
                'records': [],
                'count': 0
            }
    
    async def check_dmarc_record(self, domain: str) -> Dict[str, Any]:
        """Check DMARC record configuration."""
        try:
            dmarc_domain = f"_dmarc.{domain}"
            answers = await asyncio.get_event_loop().run_in_executor(
                None, self.resolver.resolve, dmarc_domain, 'TXT'
            )
            
            dmarc_record = None
            for answer in answers:
                txt_value = str(answer).strip('"')
                if txt_value.startswith('v=DMARC1'):
                    dmarc_record = txt_value
                    break
            
            if not dmarc_record:
                return {
                    'present': False,
                    'record': None,
                    'policy': None,
                    'rua': None,
                    'ruf': None
                }
            
            # Parse DMARC record
            policy = None
            rua = None
            ruf = None
            
            parts = dmarc_record.split(';')
            for part in parts:
                part = part.strip()
                if part.startswith('p='):
                    policy = part[2:]
                elif part.startswith('rua='):
                    rua = part[4:]
                elif part.startswith('ruf='):
                    ruf = part[4:]
            
            return {
                'present': True,
                'record': dmarc_record,
                'policy': policy,
                'rua': rua,
                'ruf': ruf
            }
            
        except Exception as e:
            return {
                'present': False,
                'error': str(e),
                'record': None,
                'policy': None,
                'rua': None,
                'ruf': None
            }
    
    async def discover_subdomains(self, domain: str) -> List[str]:
        """Discover subdomains for a domain."""
        subdomains = []
        
        # Common subdomain patterns
        common_subdomains = [
            'www', 'mail', 'ftp', 'admin', 'api', 'app', 'blog', 'shop',
            'support', 'help', 'docs', 'test', 'dev', 'staging', 'prod',
            'cdn', 'static', 'assets', 'img', 'images', 'js', 'css'
        ]
        
        for subdomain in common_subdomains:
            full_domain = f"{subdomain}.{domain}"
            try:
                await asyncio.get_event_loop().run_in_executor(
                    None, self.resolver.resolve, full_domain, 'A'
                )
                subdomains.append(full_domain)
            except Exception:
                continue
        
        return subdomains
    
    def get_scanner_info(self) -> Dict[str, Any]:
        """Get information about the DNS scanner."""
        return {
            'name': 'DNS Scanner',
            'version': '1.0.0',
            'description': 'DNS security scanner with SPF/DKIM/DMARC checks',
            'capabilities': ['dns_records', 'spf', 'dkim', 'dmarc', 'subdomains']
        }
    
    def validate_target(self, target: ScanTarget) -> bool:
        """Validate if the target is suitable for DNS scanning."""
        return bool(target.domain)
    
    def _analyze_spf_result(self, spf_result: Dict[str, Any], domain: str) -> List[SecurityFinding]:
        """Analyze SPF result and generate findings."""
        findings = []
        
        if not spf_result['present']:
            findings.append(SecurityFinding(
                title="Missing SPF Record",
                description=f"No SPF record found for {domain}",
                severity=SeverityLevel.MEDIUM,
                category="dns",
                recommendation="Implement SPF record to prevent email spoofing",
                technical_details={'domain': domain}
            ))
        else:
            # Check for weak SPF policies
            mechanisms = spf_result.get('mechanisms', [])
            has_include = any('include:' in str(m) for m in mechanisms)
            has_all = any('all' in str(m) for m in mechanisms)
            
            if not has_all:
                findings.append(SecurityFinding(
                    title="SPF Record Missing 'all' Mechanism",
                    description="SPF record does not specify what to do with unmatched emails",
                    severity=SeverityLevel.LOW,
                    category="dns",
                    recommendation="Add 'all' mechanism to SPF record (e.g., 'v=spf1 include:_spf.google.com -all')",
                    technical_details={'spf_record': spf_result['record']}
                ))
        
        return findings
    
    def _analyze_dkim_result(self, dkim_result: Dict[str, Any], domain: str) -> List[SecurityFinding]:
        """Analyze DKIM result and generate findings."""
        findings = []
        
        if not dkim_result['present']:
            findings.append(SecurityFinding(
                title="Missing DKIM Record",
                description=f"No DKIM records found for {domain}",
                severity=SeverityLevel.MEDIUM,
                category="dns",
                recommendation="Configure DKIM signing for email authentication",
                technical_details={'domain': domain}
            ))
        
        return findings
    
    def _analyze_dmarc_result(self, dmarc_result: Dict[str, Any], domain: str) -> List[SecurityFinding]:
        """Analyze DMARC result and generate findings."""
        findings = []
        
        if not dmarc_result['present']:
            findings.append(SecurityFinding(
                title="Missing DMARC Record",
                description=f"No DMARC record found for {domain}",
                severity=SeverityLevel.HIGH,
                category="dns",
                recommendation="Implement DMARC policy to protect against phishing",
                technical_details={'domain': domain}
            ))
        else:
            policy = dmarc_result.get('policy')
            if policy == 'none':
                findings.append(SecurityFinding(
                    title="Weak DMARC Policy",
                    description="DMARC policy is set to 'none', providing no protection",
                    severity=SeverityLevel.MEDIUM,
                    category="dns",
                    recommendation="Consider setting DMARC policy to 'quarantine' or 'reject'",
                    technical_details={'dmarc_record': dmarc_result['record']}
                ))
        
        return findings
    
    def _analyze_subdomains(self, subdomains: List[str], domain: str) -> List[SecurityFinding]:
        """Analyze subdomains and generate findings."""
        findings = []
        
        if len(subdomains) > 20:
            findings.append(SecurityFinding(
                title="High Number of Subdomains",
                description=f"Found {len(subdomains)} subdomains, which may increase attack surface",
                severity=SeverityLevel.LOW,
                category="dns",
                recommendation="Review subdomains and remove unused ones",
                technical_details={'subdomains': subdomains}
            ))
        
        return findings
    
    def _calculate_dns_score(self, findings: List[SecurityFinding]) -> int:
        """Calculate DNS security score based on findings."""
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
