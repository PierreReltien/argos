-- Database initialization script for Argos
-- This script creates the necessary tables for the Argos scanning platform

-- Create database if it doesn't exist
CREATE DATABASE IF NOT EXISTS argos;

-- Use the argos database
\c argos;

-- Create scan_sessions table
CREATE TABLE IF NOT EXISTS scan_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_domain VARCHAR(255) NOT NULL,
    target_ip VARCHAR(45),
    scan_types TEXT[] NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'pending',
    overall_score INTEGER DEFAULT 0,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    started_at TIMESTAMP WITH TIME ZONE,
    completed_at TIMESTAMP WITH TIME ZONE,
    error_message TEXT,
    metadata JSONB
);

-- Create scan_results table
CREATE TABLE IF NOT EXISTS scan_results (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id UUID NOT NULL REFERENCES scan_sessions(id) ON DELETE CASCADE,
    scan_type VARCHAR(20) NOT NULL,
    status VARCHAR(20) NOT NULL,
    score INTEGER NOT NULL,
    scan_duration FLOAT NOT NULL DEFAULT 0.0,
    timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    technical_data JSONB,
    UNIQUE(session_id, scan_type)
);

-- Create security_findings table
CREATE TABLE IF NOT EXISTS security_findings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id UUID NOT NULL REFERENCES scan_sessions(id) ON DELETE CASCADE,
    scan_type VARCHAR(20) NOT NULL,
    title VARCHAR(500) NOT NULL,
    description TEXT NOT NULL,
    severity VARCHAR(20) NOT NULL,
    category VARCHAR(100) NOT NULL,
    recommendation TEXT,
    technical_details JSONB,
    cve_references TEXT[],
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Create audit_logs table
CREATE TABLE IF NOT EXISTS audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id UUID REFERENCES scan_sessions(id) ON DELETE CASCADE,
    event_type VARCHAR(50) NOT NULL,
    event_data JSONB,
    timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Create indexes for better performance
CREATE INDEX IF NOT EXISTS idx_scan_sessions_domain ON scan_sessions(target_domain);
CREATE INDEX IF NOT EXISTS idx_scan_sessions_status ON scan_sessions(status);
CREATE INDEX IF NOT EXISTS idx_scan_sessions_created_at ON scan_sessions(created_at);
CREATE INDEX IF NOT EXISTS idx_scan_results_session_id ON scan_results(session_id);
CREATE INDEX IF NOT EXISTS idx_scan_results_scan_type ON scan_results(scan_type);
CREATE INDEX IF NOT EXISTS idx_security_findings_session_id ON security_findings(session_id);
CREATE INDEX IF NOT EXISTS idx_security_findings_severity ON security_findings(severity);
CREATE INDEX IF NOT EXISTS idx_security_findings_category ON security_findings(category);
CREATE INDEX IF NOT EXISTS idx_audit_logs_session_id ON audit_logs(session_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_event_type ON audit_logs(event_type);

-- Create a view for scan summaries
CREATE OR REPLACE VIEW scan_summaries AS
SELECT 
    s.id,
    s.target_domain,
    s.target_ip,
    s.status,
    s.overall_score,
    s.created_at,
    s.completed_at,
    s.started_at,
    EXTRACT(EPOCH FROM (s.completed_at - s.started_at)) as duration_seconds,
    COUNT(DISTINCT r.id) as scan_types_completed,
    COUNT(DISTINCT f.id) as total_findings,
    COUNT(DISTINCT CASE WHEN f.severity = 'critical' THEN f.id END) as critical_findings,
    COUNT(DISTINCT CASE WHEN f.severity = 'high' THEN f.id END) as high_findings,
    COUNT(DISTINCT CASE WHEN f.severity = 'medium' THEN f.id END) as medium_findings,
    COUNT(DISTINCT CASE WHEN f.severity = 'low' THEN f.id END) as low_findings
FROM scan_sessions s
LEFT JOIN scan_results r ON s.id = r.session_id
LEFT JOIN security_findings f ON s.id = f.session_id
GROUP BY s.id, s.target_domain, s.target_ip, s.status, s.overall_score, 
         s.created_at, s.completed_at, s.started_at;

-- Create a function to get recent scan trends
CREATE OR REPLACE FUNCTION get_scan_trends(days INTEGER DEFAULT 30)
RETURNS TABLE (
    scan_date DATE,
    total_scans BIGINT,
    successful_scans BIGINT,
    failed_scans BIGINT,
    average_score NUMERIC
) AS $$
BEGIN
    RETURN QUERY
    SELECT 
        s.created_at::DATE as scan_date,
        COUNT(*) as total_scans,
        COUNT(CASE WHEN s.status = 'completed' THEN 1 END) as successful_scans,
        COUNT(CASE WHEN s.status = 'failed' THEN 1 END) as failed_scans,
        ROUND(AVG(s.overall_score), 2) as average_score
    FROM scan_sessions s
    WHERE s.created_at >= CURRENT_DATE - INTERVAL '1 day' * days
    GROUP BY s.created_at::DATE
    ORDER BY scan_date DESC;
END;
$$ LANGUAGE plpgsql;

-- Insert some sample data for testing
INSERT INTO scan_sessions (target_domain, scan_types, status, overall_score) 
VALUES ('example.com', ARRAY['dns', 'ssl_tls', 'ports', 'web'], 'completed', 85)
ON CONFLICT DO NOTHING;

-- Grant permissions to argos user
GRANT ALL PRIVILEGES ON DATABASE argos TO argos;
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO argos;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO argos;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO argos;
