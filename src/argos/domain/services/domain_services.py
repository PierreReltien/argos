"""
Domain services for Argos.

Domain services contain business logic that doesn't naturally fit
into any single entity or value object.
"""

from typing import List, Dict, Any
from ..entities.scan_entities import ScanSession, ScanResult, SecurityFinding, SeverityLevel
from ..value_objects.security_objects import SecurityScore


class ScoringService:
    """Service for calculating security scores."""
    
    # Weight configuration as per requirements
    SCAN_WEIGHTS = {
        "dns": 0.20,
        "ssl_tls": 0.30,
        "ports": 0.30,
        "web": 0.20
    }
    
    @staticmethod
    def calculate_weighted_score(results: Dict[str, ScanResult]) -> SecurityScore:
        """Calculate weighted security score from scan results."""
        if not results:
            return SecurityScore(0)
        
        weighted_sum = 0.0
        total_weight = 0.0
        
        for scan_type, result in results.items():
            if scan_type in ScoringService.SCAN_WEIGHTS:
                weight = ScoringService.SCAN_WEIGHTS[scan_type]
                weighted_sum += result.score * weight
                total_weight += weight
        
        if total_weight > 0:
            final_score = int(weighted_sum / total_weight)
        else:
            final_score = 0
        
        return SecurityScore(final_score)
    
    @staticmethod
    def calculate_category_score(findings: List[SecurityFinding]) -> int:
        """Calculate score for a specific category based on findings."""
        if not findings:
            return 100  # Perfect score if no issues found
        
        # Calculate penalty based on severity
        penalty = 0
        for finding in findings:
            severity_penalty = {
                SeverityLevel.CRITICAL: 30,
                SeverityLevel.HIGH: 20,
                SeverityLevel.MEDIUM: 10,
                SeverityLevel.LOW: 5,
                SeverityLevel.INFO: 1
            }
            penalty += severity_penalty.get(finding.severity, 0)
        
        # Cap penalty at 100
        penalty = min(penalty, 100)
        
        return max(0, 100 - penalty)


class RecommendationService:
    """Service for generating security recommendations."""
    
    @staticmethod
    def generate_recommendations(findings: List[SecurityFinding]) -> List[str]:
        """Generate actionable recommendations based on findings."""
        recommendations = []
        
        # Group findings by category for better recommendations
        categories = {}
        for finding in findings:
            if finding.category not in categories:
                categories[finding.category] = []
            categories[finding.category].append(finding)
        
        # Generate category-specific recommendations
        for category, category_findings in categories.items():
            if category == "ssl_tls":
                recommendations.extend(
                    RecommendationService._ssl_recommendations(category_findings)
                )
            elif category == "dns":
                recommendations.extend(
                    RecommendationService._dns_recommendations(category_findings)
                )
            elif category == "ports":
                recommendations.extend(
                    RecommendationService._ports_recommendations(category_findings)
                )
            elif category == "web":
                recommendations.extend(
                    RecommendationService._web_recommendations(category_findings)
                )
        
        # Remove duplicates and limit to top 10
        unique_recommendations = list(dict.fromkeys(recommendations))
        return unique_recommendations[:10]
    
    @staticmethod
    def _ssl_recommendations(findings: List[SecurityFinding]) -> List[str]:
        """Generate SSL/TLS specific recommendations."""
        recommendations = []
        
        has_cert_issues = any("certificate" in f.title.lower() for f in findings)
        has_protocol_issues = any("protocol" in f.title.lower() for f in findings)
        has_cipher_issues = any("cipher" in f.title.lower() for f in findings)
        
        if has_cert_issues:
            recommendations.append(
                "Renew SSL certificate before expiration and ensure proper certificate chain"
            )
        
        if has_protocol_issues:
            recommendations.append(
                "Disable legacy TLS protocols (SSLv2, SSLv3, TLS 1.0, TLS 1.1)"
            )
        
        if has_cipher_issues:
            recommendations.append(
                "Configure strong cipher suites and disable weak encryption algorithms"
            )
        
        return recommendations
    
    @staticmethod
    def _dns_recommendations(findings: List[SecurityFinding]) -> List[str]:
        """Generate DNS specific recommendations."""
        recommendations = []
        
        has_spf_issues = any("spf" in f.title.lower() for f in findings)
        has_dkim_issues = any("dkim" in f.title.lower() for f in findings)
        has_dmarc_issues = any("dmarc" in f.title.lower() for f in findings)
        
        if has_spf_issues:
            recommendations.append(
                "Implement SPF record to prevent email spoofing"
            )
        
        if has_dkim_issues:
            recommendations.append(
                "Configure DKIM signing for email authentication"
            )
        
        if has_dmarc_issues:
            recommendations.append(
                "Set up DMARC policy to protect against phishing"
            )
        
        return recommendations
    
    @staticmethod
    def _ports_recommendations(findings: List[SecurityFinding]) -> List[str]:
        """Generate ports specific recommendations."""
        recommendations = []
        
        has_open_ports = any("open port" in f.title.lower() for f in findings)
        has_vulnerable_services = any("vulnerable" in f.title.lower() for f in findings)
        
        if has_open_ports:
            recommendations.append(
                "Close unnecessary open ports and restrict access to essential services only"
            )
        
        if has_vulnerable_services:
            recommendations.append(
                "Update vulnerable services to latest versions and apply security patches"
            )
        
        return recommendations
    
    @staticmethod
    def _web_recommendations(findings: List[SecurityFinding]) -> List[str]:
        """Generate web security specific recommendations."""
        recommendations = []
        
        has_header_issues = any("header" in f.title.lower() for f in findings)
        has_cms_issues = any("cms" in f.title.lower() for f in findings)
        
        if has_header_issues:
            recommendations.append(
                "Implement security headers (CSP, HSTS, X-Frame-Options, etc.)"
            )
        
        if has_cms_issues:
            recommendations.append(
                "Update CMS and plugins to latest versions and remove unused components"
            )
        
        return recommendations


class ValidationService:
    """Service for validating scan targets and configurations."""
    
    @staticmethod
    def validate_domain(domain: str) -> bool:
        """Validate domain name format."""
        if not domain or not domain.strip():
            return False
        
        # Basic domain validation
        domain = domain.strip().lower()
        
        # Check for valid characters
        if not all(c.isalnum() or c in '.-' for c in domain):
            return False
        
        # Check for valid structure
        parts = domain.split('.')
        if len(parts) < 2:
            return False
        
        # Check each part
        for part in parts:
            if not part or part.startswith('-') or part.endswith('-'):
                return False
        
        return True
    
    @staticmethod
    def validate_ip_address(ip: str) -> bool:
        """Validate IP address format."""
        if not ip or not ip.strip():
            return False
        
        parts = ip.strip().split('.')
        if len(parts) != 4:
            return False
        
        try:
            for part in parts:
                num = int(part)
                if not 0 <= num <= 255:
                    return False
        except ValueError:
            return False
        
        return True
    
    @staticmethod
    def validate_scan_configuration(config: Dict[str, Any]) -> List[str]:
        """Validate scan configuration and return list of errors."""
        errors = []
        
        # Check required fields
        if 'target' not in config:
            errors.append("Target is required")
        
        if 'scan_types' not in config:
            errors.append("Scan types are required")
        
        # Validate target
        if 'target' in config:
            target = config['target']
            if 'domain' in target and not ValidationService.validate_domain(target['domain']):
                errors.append("Invalid domain format")
            
            if 'ip_address' in target and not ValidationService.validate_ip_address(target['ip_address']):
                errors.append("Invalid IP address format")
        
        return errors
