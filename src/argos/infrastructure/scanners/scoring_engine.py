"""
Advanced Scoring System for Argos.

This module implements a sophisticated scoring system that calculates
security scores based on findings from different scan types with
configurable weights and risk assessment.
"""

from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass
from enum import Enum
import math

from ...domain.entities.scan_entities import SecurityFinding, SeverityLevel, ScanResult
from ...domain.value_objects.security_objects import SecurityScore


class RiskCategory(Enum):
    """Risk categories for security assessment."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class ScoringWeights:
    """Configuration for scoring weights."""
    dns_weight: float = 0.20
    ssl_tls_weight: float = 0.30
    ports_weight: float = 0.30
    web_weight: float = 0.20
    
    def __post_init__(self):
        """Validate weights sum to 1.0."""
        total = self.dns_weight + self.ssl_tls_weight + self.ports_weight + self.web_weight
        if not math.isclose(total, 1.0, rel_tol=1e-9):
            raise ValueError(f"Weights must sum to 1.0, got {total}")


@dataclass
class SeverityWeights:
    """Configuration for severity-based scoring."""
    critical_penalty: int = 30
    high_penalty: int = 20
    medium_penalty: int = 10
    low_penalty: int = 5
    info_penalty: int = 1


@dataclass
class RiskThresholds:
    """Risk assessment thresholds."""
    critical_threshold: int = 30
    high_threshold: int = 50
    medium_threshold: int = 70
    low_threshold: int = 85


class AdvancedScoringEngine:
    """Advanced scoring engine with configurable weights and risk assessment."""
    
    def __init__(
        self,
        scoring_weights: Optional[ScoringWeights] = None,
        severity_weights: Optional[SeverityWeights] = None,
        risk_thresholds: Optional[RiskThresholds] = None
    ):
        self.scoring_weights = scoring_weights or ScoringWeights()
        self.severity_weights = severity_weights or SeverityWeights()
        self.risk_thresholds = risk_thresholds or RiskThresholds()
    
    def calculate_overall_score(self, scan_results: Dict[str, ScanResult]) -> SecurityScore:
        """Calculate overall security score from scan results."""
        if not scan_results:
            return SecurityScore(0)
        
        weighted_scores = []
        total_weight = 0.0
        
        # Calculate weighted scores for each scan type
        for scan_type, result in scan_results.items():
            if result.status.value == "completed":
                weight = self._get_scan_weight(scan_type)
                if weight > 0:
                    weighted_scores.append(result.score * weight)
                    total_weight += weight
        
        if total_weight == 0:
            return SecurityScore(0)
        
        # Calculate weighted average
        overall_score = sum(weighted_scores) / total_weight
        return SecurityScore(int(overall_score))
    
    def calculate_category_score(self, findings: List[SecurityFinding]) -> int:
        """Calculate score for a specific category based on findings."""
        if not findings:
            return 100
        
        # Calculate penalty based on severity and count
        total_penalty = 0
        
        for finding in findings:
            penalty = self._get_severity_penalty(finding.severity)
            
            # Apply multiplier for multiple findings of same severity
            severity_count = sum(1 for f in findings if f.severity == finding.severity)
            if severity_count > 1:
                penalty *= min(severity_count * 0.1 + 1, 2.0)  # Cap at 2x multiplier
            
            total_penalty += penalty
        
        # Apply diminishing returns for excessive findings
        if len(findings) > 10:
            excess_penalty = (len(findings) - 10) * 0.5
            total_penalty += excess_penalty
        
        # Cap penalty at 100
        total_penalty = min(total_penalty, 100)
        
        return max(0, 100 - int(total_penalty))
    
    def assess_risk_level(self, score: int) -> RiskCategory:
        """Assess risk level based on security score."""
        if score <= self.risk_thresholds.critical_threshold:
            return RiskCategory.CRITICAL
        elif score <= self.risk_thresholds.high_threshold:
            return RiskCategory.HIGH
        elif score <= self.risk_thresholds.medium_threshold:
            return RiskCategory.MEDIUM
        elif score <= self.risk_thresholds.low_threshold:
            return RiskCategory.LOW
        else:
            return RiskCategory.INFO
    
    def calculate_trend_score(self, historical_scores: List[int]) -> Dict[str, Any]:
        """Calculate trend analysis from historical scores."""
        if len(historical_scores) < 2:
            return {
                'trend': 'insufficient_data',
                'change': 0,
                'direction': 'stable',
                'volatility': 0
            }
        
        # Calculate trend direction
        recent_scores = historical_scores[-5:] if len(historical_scores) >= 5 else historical_scores
        older_scores = historical_scores[:-5] if len(historical_scores) >= 5 else []
        
        if not older_scores:
            older_scores = historical_scores[:-len(recent_scores)]
        
        recent_avg = sum(recent_scores) / len(recent_scores)
        older_avg = sum(older_scores) / len(older_scores) if older_scores else recent_avg
        
        change = recent_avg - older_avg
        
        # Determine trend direction
        if abs(change) < 2:
            direction = 'stable'
        elif change > 0:
            direction = 'improving'
        else:
            direction = 'declining'
        
        # Calculate volatility (standard deviation)
        volatility = self._calculate_volatility(historical_scores)
        
        return {
            'trend': direction,
            'change': round(change, 2),
            'direction': direction,
            'volatility': round(volatility, 2),
            'recent_average': round(recent_avg, 2),
            'historical_average': round(older_avg, 2)
        }
    
    def generate_score_breakdown(self, scan_results: Dict[str, ScanResult]) -> Dict[str, Any]:
        """Generate detailed score breakdown."""
        breakdown = {
            'overall_score': 0,
            'category_scores': {},
            'weighted_contribution': {},
            'risk_level': 'unknown',
            'recommendations': []
        }
        
        if not scan_results:
            return breakdown
        
        # Calculate category scores
        for scan_type, result in scan_results.items():
            if result.status.value == "completed":
                breakdown['category_scores'][scan_type] = result.score
        
        # Calculate overall score
        overall_score = self.calculate_overall_score(scan_results)
        breakdown['overall_score'] = overall_score.value
        
        # Calculate weighted contributions
        for scan_type, result in scan_results.items():
            if result.status.value == "completed":
                weight = self._get_scan_weight(scan_type)
                contribution = result.score * weight
                breakdown['weighted_contribution'][scan_type] = {
                    'weight': weight,
                    'score': result.score,
                    'contribution': contribution
                }
        
        # Assess risk level
        risk_level = self.assess_risk_level(overall_score.value)
        breakdown['risk_level'] = risk_level.value
        
        # Generate recommendations
        breakdown['recommendations'] = self._generate_score_recommendations(scan_results, overall_score.value)
        
        return breakdown
    
    def calculate_compliance_score(self, findings: List[SecurityFinding], compliance_framework: str = "basic") -> Dict[str, Any]:
        """Calculate compliance score based on specific framework requirements."""
        compliance_requirements = self._get_compliance_requirements(compliance_framework)
        
        compliance_score = {
            'framework': compliance_framework,
            'overall_score': 0,
            'category_scores': {},
            'missing_requirements': [],
            'compliant_requirements': [],
            'recommendations': []
        }
        
        # Group findings by category
        findings_by_category = {}
        for finding in findings:
            category = finding.category
            if category not in findings_by_category:
                findings_by_category[category] = []
            findings_by_category[category].append(finding)
        
        # Check compliance for each category
        total_score = 0
        total_weight = 0
        
        for category, requirements in compliance_requirements.items():
            category_findings = findings_by_category.get(category, [])
            category_score = self._calculate_category_compliance_score(category_findings, requirements)
            
            compliance_score['category_scores'][category] = category_score
            total_score += category_score * requirements['weight']
            total_weight += requirements['weight']
            
            # Check for missing requirements
            missing = self._check_missing_requirements(category_findings, requirements)
            compliance_score['missing_requirements'].extend(missing)
        
        if total_weight > 0:
            compliance_score['overall_score'] = int(total_score / total_weight)
        
        # Generate compliance recommendations
        compliance_score['recommendations'] = self._generate_compliance_recommendations(
            compliance_score['missing_requirements']
        )
        
        return compliance_score
    
    def _get_scan_weight(self, scan_type: str) -> float:
        """Get weight for a specific scan type."""
        weights_map = {
            'dns': self.scoring_weights.dns_weight,
            'ssl_tls': self.scoring_weights.ssl_tls_weight,
            'ports': self.scoring_weights.ports_weight,
            'web': self.scoring_weights.web_weight
        }
        return weights_map.get(scan_type, 0.0)
    
    def _get_severity_penalty(self, severity: SeverityLevel) -> int:
        """Get penalty for a specific severity level."""
        penalty_map = {
            SeverityLevel.CRITICAL: self.severity_weights.critical_penalty,
            SeverityLevel.HIGH: self.severity_weights.high_penalty,
            SeverityLevel.MEDIUM: self.severity_weights.medium_penalty,
            SeverityLevel.LOW: self.severity_weights.low_penalty,
            SeverityLevel.INFO: self.severity_weights.info_penalty
        }
        return penalty_map.get(severity, 0)
    
    def _calculate_volatility(self, scores: List[int]) -> float:
        """Calculate volatility (standard deviation) of scores."""
        if len(scores) < 2:
            return 0.0
        
        mean = sum(scores) / len(scores)
        variance = sum((x - mean) ** 2 for x in scores) / len(scores)
        return math.sqrt(variance)
    
    def _generate_score_recommendations(self, scan_results: Dict[str, ScanResult], overall_score: int) -> List[str]:
        """Generate recommendations based on score analysis."""
        recommendations = []
        
        # Find lowest scoring categories
        category_scores = {}
        for scan_type, result in scan_results.items():
            if result.status.value == "completed":
                category_scores[scan_type] = result.score
        
        if category_scores:
            lowest_category = min(category_scores, key=category_scores.get)
            lowest_score = category_scores[lowest_category]
            
            if lowest_score < 50:
                recommendations.append(f"Priority: Improve {lowest_category} security (score: {lowest_score})")
            
            if overall_score < 70:
                recommendations.append("Overall security posture needs improvement")
            
            if overall_score < 50:
                recommendations.append("Critical security issues detected - immediate action required")
        
        return recommendations
    
    def _get_compliance_requirements(self, framework: str) -> Dict[str, Dict[str, Any]]:
        """Get compliance requirements for a specific framework."""
        frameworks = {
            "basic": {
                "ssl_tls": {
                    "weight": 0.4,
                    "requirements": ["valid_certificate", "modern_protocols", "hsts"]
                },
                "web": {
                    "weight": 0.3,
                    "requirements": ["security_headers", "no_sensitive_files"]
                },
                "dns": {
                    "weight": 0.2,
                    "requirements": ["spf_record", "dmarc_record"]
                },
                "ports": {
                    "weight": 0.1,
                    "requirements": ["no_dangerous_ports"]
                }
            },
            "pci_dss": {
                "ssl_tls": {
                    "weight": 0.5,
                    "requirements": ["valid_certificate", "modern_protocols", "hsts", "strong_ciphers"]
                },
                "web": {
                    "weight": 0.3,
                    "requirements": ["security_headers", "no_sensitive_files", "no_vulnerabilities"]
                },
                "ports": {
                    "weight": 0.2,
                    "requirements": ["no_dangerous_ports", "secure_services"]
                }
            }
        }
        
        return frameworks.get(framework, frameworks["basic"])
    
    def _calculate_category_compliance_score(self, findings: List[SecurityFinding], requirements: Dict[str, Any]) -> int:
        """Calculate compliance score for a specific category."""
        # This is a simplified implementation
        # In a real application, you would have more sophisticated compliance checking
        
        if not findings:
            return 100
        
        # Count critical and high severity findings
        critical_count = sum(1 for f in findings if f.severity == SeverityLevel.CRITICAL)
        high_count = sum(1 for f in findings if f.severity == SeverityLevel.HIGH)
        
        # Calculate penalty
        penalty = critical_count * 30 + high_count * 20
        
        return max(0, 100 - penalty)
    
    def _check_missing_requirements(self, findings: List[SecurityFinding], requirements: Dict[str, Any]) -> List[str]:
        """Check for missing compliance requirements."""
        missing = []
        
        # This is a simplified implementation
        # In a real application, you would have more sophisticated requirement checking
        
        required_checks = requirements.get('requirements', [])
        
        for requirement in required_checks:
            # Check if requirement is met based on findings
            if not self._is_requirement_met(requirement, findings):
                missing.append(requirement)
        
        return missing
    
    def _is_requirement_met(self, requirement: str, findings: List[SecurityFinding]) -> bool:
        """Check if a specific requirement is met."""
        # This is a simplified implementation
        # In a real application, you would have more sophisticated requirement checking
        
        requirement_map = {
            "valid_certificate": lambda f: not any("expired" in finding.title.lower() for finding in f),
            "modern_protocols": lambda f: not any("weak" in finding.title.lower() for finding in f),
            "hsts": lambda f: not any("missing" in finding.title.lower() and "hsts" in finding.title.lower() for finding in f),
            "security_headers": lambda f: not any("missing" in finding.title.lower() and "header" in finding.title.lower() for finding in f),
            "no_sensitive_files": lambda f: not any("sensitive" in finding.title.lower() for finding in f),
            "spf_record": lambda f: not any("missing" in finding.title.lower() and "spf" in finding.title.lower() for finding in f),
            "dmarc_record": lambda f: not any("missing" in finding.title.lower() and "dmarc" in finding.title.lower() for finding in f),
            "no_dangerous_ports": lambda f: not any("dangerous" in finding.title.lower() for finding in f)
        }
        
        check_function = requirement_map.get(requirement, lambda f: True)
        return check_function(findings)
    
    def _generate_compliance_recommendations(self, missing_requirements: List[str]) -> List[str]:
        """Generate recommendations for missing compliance requirements."""
        recommendations = []
        
        requirement_recommendations = {
            "valid_certificate": "Renew SSL certificate before expiration",
            "modern_protocols": "Disable legacy TLS protocols",
            "hsts": "Implement HSTS header with appropriate max-age",
            "security_headers": "Implement missing security headers",
            "no_sensitive_files": "Remove or secure sensitive files",
            "spf_record": "Implement SPF record for email authentication",
            "dmarc_record": "Implement DMARC policy",
            "no_dangerous_ports": "Close or secure dangerous ports"
        }
        
        for requirement in missing_requirements:
            if requirement in requirement_recommendations:
                recommendations.append(requirement_recommendations[requirement])
        
        return recommendations
