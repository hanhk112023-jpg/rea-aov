use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize)]
pub struct BridgeRequest {
    pub id: u64,
    pub cmd: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_sec: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_hint: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub symbol_hints: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BridgeHello {
    #[serde(rename = "type")]
    pub msg_type: String,
    pub token: String,
    pub program: String,
    pub image_base: String,
    pub language: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeCallee {
    pub name: String,
    pub address: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BridgeResponse {
    pub id: u64,
    pub ok: bool,
    #[serde(default)]
    pub pong: bool,
    #[serde(default)]
    pub requested_address: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub entry_point: Option<String>,
    #[serde(default)]
    pub signature: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub c_code: Option<String>,
    #[serde(default)]
    pub callees: Vec<BridgeCallee>,
    #[serde(default)]
    pub error: Option<String>,
}
