-- ============================================
-- Sentinel-Gate: Database Schema Migration
-- Version: 1.0.0
-- Database: PostgreSQL 15+ (Supabase)
-- ============================================
-- This script creates all tables, indexes, functions,
-- triggers, and RLS policies for the Sentinel-Gate system.
-- ============================================

-- Enable required extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ============================================
-- CUSTOM TYPES (ENUMS)
-- ============================================

-- Organization status enum
DO $$ BEGIN
    CREATE TYPE org_status AS ENUM ('active', 'suspended', 'pending', 'deleted');
EXCEPTION
    WHEN duplicate_object THEN null;
END $$;

-- Security log action types
DO $$ BEGIN
    CREATE TYPE security_action_type AS ENUM (
        'EXECUTE_WORKFLOW',
        'UNAUTHORIZED_ATTEMPT',
        'RATE_LIMIT_HIT',
        'INVALID_SIGNATURE',
        'EXPIRED_TIMESTAMP',
        'INSUFFICIENT_CREDITS',
        'API_KEY_ROTATED',
        'CREDENTIAL_ACCESSED',
        'LOGIN_ATTEMPT',
        'LOGOUT'
    );
EXCEPTION
    WHEN duplicate_object THEN null;
END $$;

-- Log severity levels
DO $$ BEGIN
    CREATE TYPE log_severity AS ENUM ('DEBUG', 'INFO', 'WARN', 'ERROR', 'CRITICAL');
EXCEPTION
    WHEN duplicate_object THEN null;
END $$;

-- ============================================
-- TABLE: organizations
-- Core tenant/organization data
-- ============================================
CREATE TABLE IF NOT EXISTS organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Public tenant identifier (used in headers)
    tenant_id TEXT NOT NULL UNIQUE,
    
    -- Organization details
    name TEXT NOT NULL,
    email TEXT,
    
    -- Security: SHA-256 hash of API key (never store plain text)
    api_key_hash TEXT NOT NULL,
    
    -- Salt for additional security (optional but recommended)
    api_key_salt TEXT,
    
    -- Billing: Credits balance with non-negative constraint
    credits_balance INTEGER NOT NULL DEFAULT 0 
        CONSTRAINT credits_non_negative CHECK (credits_balance >= 0),
    
    -- Rate limiting: Requests per minute
    rate_limit_rpm INTEGER NOT NULL DEFAULT 60 
        CONSTRAINT rate_limit_positive CHECK (rate_limit_rpm > 0),
    
    -- Organization status
    status org_status NOT NULL DEFAULT 'pending',
    
    -- Webhook URL for notifications (optional)
    webhook_url TEXT,
    
    -- Metadata (JSON for flexibility)
    metadata JSONB DEFAULT '{}'::jsonb,
    
    -- Timestamps
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_activity_at TIMESTAMPTZ,
    
    -- Soft delete support
    deleted_at TIMESTAMPTZ
);

-- Indexes for organizations
CREATE INDEX IF NOT EXISTS idx_organizations_tenant_id ON organizations(tenant_id);
CREATE INDEX IF NOT EXISTS idx_organizations_status ON organizations(status) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_organizations_created_at ON organizations(created_at);
CREATE INDEX IF NOT EXISTS idx_organizations_api_key_hash ON organizations(api_key_hash);

-- ============================================
-- TABLE: tenant_credentials
-- Encrypted storage for tenant secrets
-- ============================================
CREATE TABLE IF NOT EXISTS tenant_credentials (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Foreign key to organizations
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    
    -- Credential identifier (e.g., "STRIPE_SECRET_KEY", "OPENAI_API_KEY")
    key_name TEXT NOT NULL,
    
    -- Encrypted value (AES-256-GCM encrypted, base64 encoded)
    -- Format: {iv}:{ciphertext}:{tag}
    encrypted_value TEXT NOT NULL,
    
    -- Flag to indicate if this is a secret (for audit purposes)
    is_secret BOOLEAN NOT NULL DEFAULT TRUE,
    
    -- Optional description
    description TEXT,
    
    -- Credential rotation tracking
    rotated_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    
    -- Timestamps
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    
    -- Unique constraint: one key name per organization
    CONSTRAINT unique_org_key UNIQUE (org_id, key_name)
);

-- Indexes for tenant_credentials
CREATE INDEX IF NOT EXISTS idx_credentials_org_id ON tenant_credentials(org_id);
CREATE INDEX IF NOT EXISTS idx_credentials_key_name ON tenant_credentials(key_name);
CREATE INDEX IF NOT EXISTS idx_credentials_expires ON tenant_credentials(expires_at) 
    WHERE expires_at IS NOT NULL;

-- ============================================
-- TABLE: security_logs
-- Comprehensive security audit logging
-- ============================================
CREATE TABLE IF NOT EXISTS security_logs (
    id BIGSERIAL PRIMARY KEY,
    
    -- Organization reference (nullable for system-level logs)
    org_id UUID REFERENCES organizations(id) ON DELETE SET NULL,
    
    -- Request identification
    request_id UUID DEFAULT gen_random_uuid(),
    
    -- Client information
    ip_address INET,
    user_agent TEXT,
    
    -- Request fingerprint: Hash of (IP + User-Agent + Date)
    -- Used for detecting distributed attacks
    request_fingerprint TEXT,
    
    -- Action classification
    action_type security_action_type NOT NULL,
    severity log_severity NOT NULL DEFAULT 'INFO',
    
    -- Detailed message
    message TEXT,
    
    -- Request details (sanitized - no sensitive data)
    request_path TEXT,
    request_method TEXT,
    
    -- Response info
    response_status INTEGER,
    response_time_ms INTEGER,
    
    -- Additional context (JSONB for flexibility)
    context JSONB DEFAULT '{}'::jsonb,
    
    -- Timestamp (with timezone for global deployments)
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Indexes for security_logs (optimized for querying)
CREATE INDEX IF NOT EXISTS idx_security_logs_org_id ON security_logs(org_id);
CREATE INDEX IF NOT EXISTS idx_security_logs_created_at ON security_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_logs_action_type ON security_logs(action_type);
CREATE INDEX IF NOT EXISTS idx_security_logs_severity ON security_logs(severity) 
    WHERE severity IN ('WARN', 'ERROR', 'CRITICAL');
CREATE INDEX IF NOT EXISTS idx_security_logs_ip ON security_logs(ip_address);
CREATE INDEX IF NOT EXISTS idx_security_logs_fingerprint ON security_logs(request_fingerprint);

-- Partitioning hint: For high-volume production, consider partitioning by month
-- CREATE TABLE security_logs_YYYY_MM PARTITION OF security_logs 
--     FOR VALUES FROM ('YYYY-MM-01') TO ('YYYY-MM+1-01');

-- ============================================
-- TABLE: usage_audit
-- Credit usage tracking for billing
-- ============================================
CREATE TABLE IF NOT EXISTS usage_audit (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Organization reference
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    
    -- Workflow identification
    workflow_id TEXT NOT NULL,
    workflow_name TEXT,
    
    -- Credit tracking (before and after for reconciliation)
    credits_before INTEGER NOT NULL,
    credits_after INTEGER NOT NULL,
    cost INTEGER NOT NULL,
    
    -- Execution metadata
    execution_id UUID,
    execution_status TEXT,
    execution_time_ms INTEGER,
    
    -- Request context
    request_id UUID,
    
    -- Timestamps
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Indexes for usage_audit
CREATE INDEX IF NOT EXISTS idx_usage_audit_org_id ON usage_audit(org_id);
CREATE INDEX IF NOT EXISTS idx_usage_audit_workflow_id ON usage_audit(workflow_id);
CREATE INDEX IF NOT EXISTS idx_usage_audit_created_at ON usage_audit(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_usage_audit_org_date ON usage_audit(org_id, created_at DESC);

-- ============================================
-- TABLE: api_key_history
-- Track API key rotations for security auditing
-- ============================================
CREATE TABLE IF NOT EXISTS api_key_history (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    
    -- Hash of the old key (for detection of reuse attempts)
    old_key_hash TEXT NOT NULL,
    
    -- Reason for rotation
    rotation_reason TEXT,
    
    -- Who initiated the rotation
    rotated_by TEXT,
    
    -- Timestamp
    rotated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_api_key_history_org_id ON api_key_history(org_id);

-- ============================================
-- FUNCTION: update_updated_at_column
-- Auto-update updated_at timestamp on modifications
-- ============================================
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Apply trigger to relevant tables
DROP TRIGGER IF EXISTS trigger_organizations_updated_at ON organizations;
CREATE TRIGGER trigger_organizations_updated_at
    BEFORE UPDATE ON organizations
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

DROP TRIGGER IF EXISTS trigger_credentials_updated_at ON tenant_credentials;
CREATE TRIGGER trigger_credentials_updated_at
    BEFORE UPDATE ON tenant_credentials
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

-- ============================================
-- FUNCTION: deduct_credits (ATOMIC BILLING)
-- CRITICAL: Prevents race conditions during concurrent API calls
-- ============================================
CREATE OR REPLACE FUNCTION deduct_credits(
    p_tenant_id TEXT,
    p_cost INTEGER,
    p_workflow_id TEXT DEFAULT NULL,
    p_request_id UUID DEFAULT NULL
)
RETURNS TABLE (
    success BOOLEAN,
    remaining_credits INTEGER,
    message TEXT
) AS $$
DECLARE
    v_org_id UUID;
    v_current_balance INTEGER;
    v_new_balance INTEGER;
    v_org_status org_status;
BEGIN
    -- Lock the row for update to prevent race conditions
    SELECT id, credits_balance, status 
    INTO v_org_id, v_current_balance, v_org_status
    FROM organizations
    WHERE tenant_id = p_tenant_id
      AND deleted_at IS NULL
    FOR UPDATE;
    
    -- Check if organization exists
    IF v_org_id IS NULL THEN
        RETURN QUERY SELECT FALSE, 0, 'Organization not found'::TEXT;
        RETURN;
    END IF;
    
    -- Check organization status
    IF v_org_status != 'active' THEN
        RETURN QUERY SELECT FALSE, v_current_balance, 
            ('Organization is ' || v_org_status::TEXT)::TEXT;
        RETURN;
    END IF;
    
    -- Validate cost
    IF p_cost <= 0 THEN
        RETURN QUERY SELECT FALSE, v_current_balance, 'Invalid cost amount'::TEXT;
        RETURN;
    END IF;
    
    -- Check sufficient balance
    IF v_current_balance < p_cost THEN
        -- Log insufficient credits attempt
        INSERT INTO security_logs (
            org_id, action_type, severity, message, context
        ) VALUES (
            v_org_id, 
            'INSUFFICIENT_CREDITS', 
            'WARN',
            'Credit deduction failed: insufficient balance',
            jsonb_build_object(
                'requested_cost', p_cost,
                'available_balance', v_current_balance,
                'workflow_id', p_workflow_id
            )
        );
        
        RETURN QUERY SELECT FALSE, v_current_balance, 'Insufficient credits'::TEXT;
        RETURN;
    END IF;
    
    -- Calculate new balance
    v_new_balance := v_current_balance - p_cost;
    
    -- Perform atomic deduction
    UPDATE organizations
    SET credits_balance = v_new_balance,
        last_activity_at = NOW()
    WHERE id = v_org_id;
    
    -- Insert usage audit record
    INSERT INTO usage_audit (
        org_id,
        workflow_id,
        credits_before,
        credits_after,
        cost,
        request_id
    ) VALUES (
        v_org_id,
        COALESCE(p_workflow_id, 'unknown'),
        v_current_balance,
        v_new_balance,
        p_cost,
        p_request_id
    );
    
    -- Return success
    RETURN QUERY SELECT TRUE, v_new_balance, 'Credits deducted successfully'::TEXT;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- ============================================
-- FUNCTION: add_credits
-- Add credits to organization (for billing integration)
-- ============================================
CREATE OR REPLACE FUNCTION add_credits(
    p_tenant_id TEXT,
    p_amount INTEGER,
    p_reason TEXT DEFAULT 'manual_addition'
)
RETURNS TABLE (
    success BOOLEAN,
    new_balance INTEGER,
    message TEXT
) AS $$
DECLARE
    v_org_id UUID;
    v_current_balance INTEGER;
    v_new_balance INTEGER;
BEGIN
    -- Lock and get current balance
    SELECT id, credits_balance 
    INTO v_org_id, v_current_balance
    FROM organizations
    WHERE tenant_id = p_tenant_id
      AND deleted_at IS NULL
    FOR UPDATE;
    
    IF v_org_id IS NULL THEN
        RETURN QUERY SELECT FALSE, 0, 'Organization not found'::TEXT;
        RETURN;
    END IF;
    
    IF p_amount <= 0 THEN
        RETURN QUERY SELECT FALSE, v_current_balance, 'Invalid amount'::TEXT;
        RETURN;
    END IF;
    
    v_new_balance := v_current_balance + p_amount;
    
    UPDATE organizations
    SET credits_balance = v_new_balance
    WHERE id = v_org_id;
    
    -- Audit the credit addition
    INSERT INTO usage_audit (
        org_id,
        workflow_id,
        credits_before,
        credits_after,
        cost
    ) VALUES (
        v_org_id,
        'CREDIT_ADDITION:' || p_reason,
        v_current_balance,
        v_new_balance,
        -p_amount  -- Negative cost indicates addition
    );
    
    RETURN QUERY SELECT TRUE, v_new_balance, 'Credits added successfully'::TEXT;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- ============================================
-- FUNCTION: rotate_api_key
-- Securely rotate an organization's API key
-- ============================================
CREATE OR REPLACE FUNCTION rotate_api_key(
    p_tenant_id TEXT,
    p_new_key_hash TEXT,
    p_new_salt TEXT DEFAULT NULL,
    p_rotated_by TEXT DEFAULT 'system'
)
RETURNS TABLE (
    success BOOLEAN,
    message TEXT
) AS $$
DECLARE
    v_org_id UUID;
    v_old_hash TEXT;
BEGIN
    -- Lock and get organization
    SELECT id, api_key_hash 
    INTO v_org_id, v_old_hash
    FROM organizations
    WHERE tenant_id = p_tenant_id
      AND deleted_at IS NULL
    FOR UPDATE;
    
    IF v_org_id IS NULL THEN
        RETURN QUERY SELECT FALSE, 'Organization not found'::TEXT;
        RETURN;
    END IF;
    
    -- Store old key hash in history
    INSERT INTO api_key_history (
        org_id, old_key_hash, rotated_by
    ) VALUES (
        v_org_id, v_old_hash, p_rotated_by
    );
    
    -- Update to new key
    UPDATE organizations
    SET api_key_hash = p_new_key_hash,
        api_key_salt = COALESCE(p_new_salt, api_key_salt)
    WHERE id = v_org_id;
    
    -- Security log
    INSERT INTO security_logs (
        org_id, action_type, severity, message
    ) VALUES (
        v_org_id, 'API_KEY_ROTATED', 'INFO', 
        'API key rotated by ' || p_rotated_by
    );
    
    RETURN QUERY SELECT TRUE, 'API key rotated successfully'::TEXT;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- ============================================
-- FUNCTION: log_security_event
-- Unified security logging function
-- ============================================
CREATE OR REPLACE FUNCTION log_security_event(
    p_org_id UUID,
    p_action_type security_action_type,
    p_severity log_severity,
    p_message TEXT,
    p_ip_address INET DEFAULT NULL,
    p_user_agent TEXT DEFAULT NULL,
    p_context JSONB DEFAULT '{}'::jsonb
)
RETURNS UUID AS $$
DECLARE
    v_fingerprint TEXT;
    v_log_id BIGINT;
BEGIN
    -- Generate request fingerprint
    IF p_ip_address IS NOT NULL AND p_user_agent IS NOT NULL THEN
        v_fingerprint := encode(
            sha256(
                (p_ip_address::TEXT || p_user_agent || CURRENT_DATE::TEXT)::bytea
            ),
            'hex'
        );
    END IF;
    
    INSERT INTO security_logs (
        org_id,
        ip_address,
        user_agent,
        request_fingerprint,
        action_type,
        severity,
        message,
        context
    ) VALUES (
        p_org_id,
        p_ip_address,
        p_user_agent,
        v_fingerprint,
        p_action_type,
        p_severity,
        p_message,
        p_context
    )
    RETURNING id INTO v_log_id;
    
    RETURN gen_random_uuid();  -- Return a request tracking ID
END;
$$ LANGUAGE plpgsql;

-- ============================================
-- FUNCTION: get_org_by_api_key_hash
-- Retrieve organization by API key hash (for auth)
-- ============================================
CREATE OR REPLACE FUNCTION get_org_by_api_key_hash(
    p_api_key_hash TEXT
)
RETURNS TABLE (
    id UUID,
    tenant_id TEXT,
    credits_balance INTEGER,
    rate_limit_rpm INTEGER,
    status org_status
) AS $$
BEGIN
    RETURN QUERY
    SELECT 
        o.id,
        o.tenant_id,
        o.credits_balance,
        o.rate_limit_rpm,
        o.status
    FROM organizations o
    WHERE o.api_key_hash = p_api_key_hash
      AND o.deleted_at IS NULL;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- ============================================
-- ROW LEVEL SECURITY (RLS) POLICIES
-- ============================================

-- Enable RLS on all tables
ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE usage_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE api_key_history ENABLE ROW LEVEL SECURITY;

-- Policy: Organizations - Service role has full access
CREATE POLICY "Service role full access to organizations"
ON organizations
FOR ALL
TO service_role
USING (true)
WITH CHECK (true);

-- Policy: Tenant credentials - Service role full access
CREATE POLICY "Service role full access to credentials"
ON tenant_credentials
FOR ALL
TO service_role
USING (true)
WITH CHECK (true);

-- Policy: Security logs - Service role full access
CREATE POLICY "Service role full access to security_logs"
ON security_logs
FOR ALL
TO service_role
USING (true)
WITH CHECK (true);

-- Policy: Usage audit - Service role full access
CREATE POLICY "Service role full access to usage_audit"
ON usage_audit
FOR ALL
TO service_role
USING (true)
WITH CHECK (true);

-- Policy: API key history - Service role full access
CREATE POLICY "Service role full access to api_key_history"
ON api_key_history
FOR ALL
TO service_role
USING (true)
WITH CHECK (true);

-- ============================================
-- GRANTS
-- ============================================

-- Grant execute on functions to service role
GRANT EXECUTE ON FUNCTION deduct_credits TO service_role;
GRANT EXECUTE ON FUNCTION add_credits TO service_role;
GRANT EXECUTE ON FUNCTION rotate_api_key TO service_role;
GRANT EXECUTE ON FUNCTION log_security_event TO service_role;
GRANT EXECUTE ON FUNCTION get_org_by_api_key_hash TO service_role;

-- ============================================
-- MAINTENANCE: Cleanup old security logs
-- Run periodically via pg_cron or external scheduler
-- ============================================
CREATE OR REPLACE FUNCTION cleanup_old_security_logs(
    p_days_to_keep INTEGER DEFAULT 90
)
RETURNS INTEGER AS $$
DECLARE
    v_deleted_count INTEGER;
BEGIN
    DELETE FROM security_logs
    WHERE created_at < NOW() - (p_days_to_keep || ' days')::INTERVAL
      AND severity NOT IN ('ERROR', 'CRITICAL');
    
    GET DIAGNOSTICS v_deleted_count = ROW_COUNT;
    
    RETURN v_deleted_count;
END;
$$ LANGUAGE plpgsql;

-- ============================================
-- SAMPLE DATA (for development/testing only)
-- Comment out or remove in production
-- ============================================
-- INSERT INTO organizations (tenant_id, name, api_key_hash, credits_balance, status)
-- VALUES 
--     ('tenant_test_001', 'Test Organization', 
--      encode(sha256('test_api_key_12345'::bytea), 'hex'), 
--      1000, 'active');
