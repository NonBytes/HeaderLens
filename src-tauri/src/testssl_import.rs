use serde::{Deserialize, Serialize};

/// Imported observations stay separate from native scans: absent checks are unknown.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestsslFinding {
    pub id: String,
    pub category: String,
    pub severity: String,
    pub finding: String,
    pub cve: String,
    pub cwe: String,
    pub hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportedTestssl {
    pub source: String,
    pub format: String,
    pub target: String,
    pub ip: String,
    pub port: String,
    pub version: String,
    pub findings: Vec<TestsslFinding>,
}
