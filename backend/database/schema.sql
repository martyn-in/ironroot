PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    filename TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    device_info TEXT,
    device_class TEXT,
    status TEXT NOT NULL CHECK (
        status IN (
            'queued',
            'validating',
            'archive_preprocessing',
            'firmware_discovery',
            'awaiting_firmware_selection',
            'extracting',
            'inventorying',
            'scanning',
            'risk_scoring',
            'completed',
            'partial',
            'failed',
            'unsupported'
        )
    ),
    progress INTEGER NOT NULL DEFAULT 0 CHECK (progress >= 0 AND progress <= 100),
    stage_message TEXT NOT NULL DEFAULT 'Queued',
    extractor_engine TEXT,
    isolation_mode TEXT,
    failed_stages TEXT NOT NULL DEFAULT '[]',
    ml_skip_reason TEXT,
    extraction_attempted INTEGER NOT NULL DEFAULT 0,
    extraction_succeeded INTEGER NOT NULL DEFAULT 0,
    extracted_files_count INTEGER NOT NULL DEFAULT 0,
    error_message TEXT,
    started_at TEXT,
    completed_at TEXT,
    duration_seconds REAL,
    created_at TEXT NOT NULL,
    is_archive INTEGER NOT NULL DEFAULT 0,
    archive_format TEXT,
    archive_extracted_size INTEGER,
    archive_entries_count INTEGER,
    archive_candidate_count INTEGER,
    archive_duration_seconds REAL,
    archive_isolation_mode TEXT,
    archive_warnings TEXT NOT NULL DEFAULT '[]',
    archive_failure_reason TEXT,
    archive_security_rejected INTEGER NOT NULL DEFAULT 0,
    selected_firmware_filename TEXT,
    selected_firmware_rel_path TEXT,
    selected_firmware_sha256 TEXT,
    selected_firmware_size INTEGER,
    selected_firmware_format TEXT
);

CREATE TABLE IF NOT EXISTS firmware_candidates (
    candidate_id TEXT NOT NULL,
    scan_id TEXT NOT NULL,
    filename TEXT NOT NULL,
    relative_path TEXT NOT NULL,
    file_size INTEGER NOT NULL CHECK (file_size >= 0),
    sha256 TEXT NOT NULL,
    detected_format TEXT NOT NULL,
    discovery_reason TEXT NOT NULL DEFAULT '',
    selected INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    PRIMARY KEY (scan_id, candidate_id),
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_candidates_scan_id ON firmware_candidates(scan_id);

CREATE TABLE IF NOT EXISTS inventory_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    relative_path TEXT NOT NULL,
    file_type TEXT NOT NULL CHECK (
        file_type IN ('binary', 'config_text', 'library', 'web_resource', 'other')
    ),
    size INTEGER NOT NULL CHECK (size >= 0),
    sha256 TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_inventory_scan_id ON inventory_files(scan_id);
CREATE INDEX IF NOT EXISTS idx_inventory_scan_type ON inventory_files(scan_id, file_type);

CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    category TEXT NOT NULL CHECK (
        category IN (
            'secrets',
            'insecure_config',
            'component_cve',
            'binary_analysis',
            'yara_pattern',
            'ml_anomaly'
        )
    ),
    severity TEXT NOT NULL CHECK (
        severity IN ('critical', 'high', 'medium', 'low', 'unknown')
    ),
    confidence TEXT NOT NULL CHECK (confidence IN ('high', 'medium', 'low')),
    priority TEXT NOT NULL,
    priority_reason TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('requires_review', 'verified')),
    remediation TEXT NOT NULL,
    remediation_checklist TEXT NOT NULL DEFAULT '[]',
    verification_steps TEXT NOT NULL DEFAULT '[]',
    device_class_highlighted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_scan_severity ON findings(scan_id, severity);

-- Empty scaffold reserved for Stage 3 (Component inventory + CVE matching)
CREATE TABLE IF NOT EXISTS cve_records (
    cve_id TEXT NOT NULL,
    component TEXT NOT NULL,
    version_spec TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (
        severity IN ('critical', 'high', 'medium', 'low', 'unknown')
    ),
    source TEXT NOT NULL CHECK (source IN ('NVD', 'CVE List')),
    description TEXT NOT NULL,
    PRIMARY KEY (cve_id, component, source)
);
