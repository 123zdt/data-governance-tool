CREATE TABLE IF NOT EXISTS ingest_batch (
    batch_id uuid PRIMARY KEY,
    source_id text NOT NULL,
    entity_type text NOT NULL,
    input_kind text NOT NULL DEFAULT 'file',
    original_name text NOT NULL,
    original_ref text,
    original_sha256 text,
    rule_version text NOT NULL,
    governance_status text NOT NULL CHECK (governance_status IN ('completed', 'paused')),
    storage_status text NOT NULL CHECK (storage_status IN ('pending', 'completed', 'failed')),
    records_read bigint CHECK (records_read >= 0),
    published_count bigint CHECK (published_count >= 0),
    warning_count bigint CHECK (warning_count >= 0),
    isolated_count bigint CHECK (isolated_count >= 0),
    duplicate_count bigint CHECK (duplicate_count >= 0),
    report_details jsonb NOT NULL,
    artifact_sha256 text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    stored_at timestamptz,
    storage_error text,
    UNIQUE (batch_id, source_id),
    CHECK (governance_status <> 'completed' OR (
        num_nonnulls(records_read, published_count, warning_count, isolated_count, duplicate_count) = 5
        AND records_read = published_count + warning_count + isolated_count + duplicate_count
    ))
);

CREATE INDEX IF NOT EXISTS ingest_batch_source_created ON ingest_batch (source_id, created_at);

CREATE TABLE IF NOT EXISTS alert (
    record_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    batch_id uuid NOT NULL,
    source_id text NOT NULL,
    original_order integer NOT NULL CHECK (original_order > 0),
    original_records jsonb NOT NULL CHECK (jsonb_typeof(original_records) = 'array'),
    disposition text NOT NULL CHECK (disposition IN ('published', 'published_with_warning')),
    payload jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'object'),
    alert_id text NOT NULL,
    rule_id text,
    alert_name text,
    alert_severity text,
    source_ip inet,
    destination_ip inet,
    collected_at timestamptz,
    raw_event_ids text[],
    FOREIGN KEY (batch_id, source_id) REFERENCES ingest_batch (batch_id, source_id),
    UNIQUE (batch_id, original_order)
);

CREATE TABLE IF NOT EXISTS work_order (
    record_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    batch_id uuid NOT NULL,
    source_id text NOT NULL,
    original_order integer NOT NULL CHECK (original_order > 0),
    original_records jsonb NOT NULL CHECK (jsonb_typeof(original_records) = 'array'),
    disposition text NOT NULL CHECK (disposition IN ('published', 'published_with_warning')),
    payload jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'object'),
    work_order_id text NOT NULL,
    alert_id text,
    alert_source_system text,
    work_order_status text,
    opened_at timestamptz,
    closed_at timestamptz,
    assessment jsonb,
    FOREIGN KEY (batch_id, source_id) REFERENCES ingest_batch (batch_id, source_id),
    UNIQUE (batch_id, original_order)
);

CREATE TABLE IF NOT EXISTS asset (
    record_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    batch_id uuid NOT NULL,
    source_id text NOT NULL,
    original_order integer NOT NULL CHECK (original_order > 0),
    original_records jsonb NOT NULL CHECK (jsonb_typeof(original_records) = 'array'),
    disposition text NOT NULL CHECK (disposition IN ('published', 'published_with_warning')),
    payload jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'object'),
    asset_kind text NOT NULL CHECK (asset_kind IN ('host',
    'domain')),
    source_asset_id text,
    asset_name text,
    domain text,
    service_port integer CHECK (service_port BETWEEN 0 AND 65535),
    ip_addresses inet[],
    business_system text,
    region text,
    FOREIGN KEY (batch_id, source_id) REFERENCES ingest_batch (batch_id, source_id),
    UNIQUE (batch_id, original_order)
);

CREATE TABLE IF NOT EXISTS vulnerability_finding (
    record_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    batch_id uuid NOT NULL,
    source_id text NOT NULL,
    original_order integer NOT NULL CHECK (original_order > 0),
    original_records jsonb NOT NULL CHECK (jsonb_typeof(original_records) = 'array'),
    disposition text NOT NULL CHECK (disposition IN ('published', 'published_with_warning')),
    payload jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'object'),
    finding_id text NOT NULL,
    title text,
    vulnerability_severity text,
    finding_status text,
    cve_ids text[],
    affected_ips inet[],
    evidence_ref jsonb,
    FOREIGN KEY (batch_id, source_id) REFERENCES ingest_batch (batch_id, source_id),
    UNIQUE (batch_id, original_order)
);

CREATE TABLE IF NOT EXISTS quality_issue (
    issue_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    batch_id uuid NOT NULL REFERENCES ingest_batch (batch_id),
    location_key text NOT NULL,
    original_record jsonb NOT NULL,
    issue_order integer NOT NULL CHECK (issue_order > 0),
    business_key text,
    disposition text NOT NULL CHECK (disposition IN ('published_with_warning', 'isolated', 'duplicate')),
    rule_code text NOT NULL,
    field_name text,
    reason text NOT NULL,
    UNIQUE (batch_id, location_key, issue_order)
);

CREATE INDEX IF NOT EXISTS quality_issue_batch_disposition ON quality_issue (batch_id, disposition);
CREATE INDEX IF NOT EXISTS alert_source_event ON alert (source_id, alert_id);
CREATE INDEX IF NOT EXISTS alert_source_time ON alert (source_id, collected_at);
CREATE INDEX IF NOT EXISTS work_order_source_id ON work_order (source_id, work_order_id);
CREATE INDEX IF NOT EXISTS work_order_alert ON work_order (alert_source_system, alert_id);
CREATE INDEX IF NOT EXISTS asset_source_domain ON asset (source_id, domain);
CREATE INDEX IF NOT EXISTS asset_source_id ON asset (source_id, source_asset_id);
CREATE INDEX IF NOT EXISTS finding_source_id ON vulnerability_finding (source_id, finding_id);
CREATE INDEX IF NOT EXISTS finding_status ON vulnerability_finding (finding_status);
