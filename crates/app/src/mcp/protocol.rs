use super::{
    AuthenticatedMcpAdmission, MAX_FRAME_BYTES, MAX_TOOLS, McpArguments, McpError, McpInputSchema,
    PROTOCOL_REVISION, tool_name,
};
use crate::{
    canonical_j,
    source_mapping::json::{SourceJsonLimits, validate_json_value},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpToolDescriptor {
    pub name: String,
    pub description: String,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
}

impl McpToolDescriptor {
    pub fn digest(&self) -> Result<[u8; 32], McpError> {
        if !tool_name(&self.name) || self.description.len() > 4096 {
            return Err(McpError::Schema);
        }
        McpInputSchema::decode(&self.input_schema)?;
        let mut descriptor = json!({
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
        });
        let bytes = canonical_j::encode(&mut descriptor).map_err(|_| McpError::Schema)?;
        Ok(crate::sha256(&bytes))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum McpResponse {
    Text(String),
    Declined,
}

/// A session does not acquire host tool authority. It validates only the
/// protocol and descriptors behind a separately authenticated admission.
pub struct McpProtocol {
    next_id: u32,
    pending: State,
    tools: BTreeMap<String, McpInputSchema>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Initialize(u32),
    List(u32),
    Idle,
    Call(u32),
    Closed,
}

impl McpProtocol {
    pub fn begin() -> Result<(Self, Vec<u8>), McpError> {
        let init = request(
            1,
            "initialize",
            &json!({
                "capabilities": {},
                "clientInfo": {"name":"IRMind","version":"0.8"},
                "protocolVersion": PROTOCOL_REVISION,
            }),
        )?;
        Ok((
            Self {
                next_id: 2,
                pending: State::Initialize(1),
                tools: BTreeMap::new(),
            },
            init,
        ))
    }

    pub fn initialized(&mut self, frame: &[u8]) -> Result<(Vec<u8>, Vec<u8>), McpError> {
        let pending = std::mem::replace(&mut self.pending, State::Closed);
        let State::Initialize(id) = pending else {
            return Err(McpError::Protocol);
        };
        let Some(result) = response(frame, id)? else {
            return Err(McpError::Protocol);
        };
        let result: Init = serde_json::from_value(result).map_err(|_| McpError::Protocol)?;
        if result.protocol_version != PROTOCOL_REVISION {
            return Err(McpError::Revision);
        }
        if !result
            .capabilities
            .get("tools")
            .is_some_and(Value::is_object)
            || result.server_info.name.is_empty()
            || result.server_info.name.len() > 128
            || result.server_info.version.is_empty()
            || result.server_info.version.len() > 128
        {
            return Err(McpError::Protocol);
        }
        let id = self.take_id()?;
        let notification = wire(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))?;
        let list = request(id, "tools/list", &json!({}))?;
        self.pending = State::List(id);
        Ok((notification, list))
    }

    /// During admission the analyst reviews the bounded descriptors. For
    /// execution, pass the already authenticated admission and match all tools.
    pub fn tools(
        &mut self,
        frame: &[u8],
        admission: Option<&AuthenticatedMcpAdmission>,
    ) -> Result<Vec<McpToolDescriptor>, McpError> {
        let pending = std::mem::replace(&mut self.pending, State::Closed);
        let State::List(id) = pending else {
            return Err(McpError::Protocol);
        };
        let Some(result) = response(frame, id)? else {
            return Err(McpError::Protocol);
        };
        // The initial profile accepts precisely one unpaginated tools/list.
        let mut list: ToolList = serde_json::from_value(result).map_err(|_| McpError::Protocol)?;
        list.tools.sort_by(|a, b| a.name.cmp(&b.name));
        if list.tools.len() > MAX_TOOLS
            || list
                .tools
                .windows(2)
                .any(|pair| pair[0].name == pair[1].name)
        {
            return Err(McpError::Schema);
        }
        let descriptors = list
            .tools
            .into_iter()
            .map(WireDescriptor::descriptor)
            .collect::<Vec<_>>();
        let hashes: Vec<_> = descriptors
            .iter()
            .map(McpToolDescriptor::digest)
            .collect::<Result<_, _>>()?;
        if let Some(admission) = admission {
            let admitted = admission.body();
            if admitted.tools.len() != descriptors.len()
                || admitted
                    .tools
                    .iter()
                    .zip(descriptors.iter().zip(hashes))
                    .any(|(expected, (tool, hash))| {
                        expected.name != tool.name
                            || expected.descriptor != crate::hex(&hash)
                            || expected.risk != 0
                    })
            {
                return Err(McpError::Admission);
            }
            self.tools = descriptors
                .iter()
                .map(|tool| {
                    Ok((
                        tool.name.clone(),
                        McpInputSchema::decode(&tool.input_schema)?,
                    ))
                })
                .collect::<Result<_, McpError>>()?;
            self.pending = State::Idle;
        }
        Ok(descriptors)
    }

    pub fn call(&mut self, tool: &str, args: &McpArguments) -> Result<Vec<u8>, McpError> {
        let pending = std::mem::replace(&mut self.pending, State::Closed);
        if pending != State::Idle {
            return Err(McpError::Protocol);
        }
        self.tools
            .get(tool)
            .ok_or(McpError::Admission)?
            .validate_arguments(&args.0)?;
        let id = self.take_id()?;
        let frame = request(
            id,
            "tools/call",
            &json!({"name": tool, "arguments": args.0}),
        )?;
        self.pending = State::Call(id);
        Ok(frame)
    }

    pub fn result(&mut self, frame: &[u8]) -> Result<McpResponse, McpError> {
        let pending = std::mem::replace(&mut self.pending, State::Closed);
        let State::Call(id) = pending else {
            return Err(McpError::Protocol);
        };
        let Some(value) = response(frame, id)? else {
            return Ok(McpResponse::Declined);
        };
        // Only the text output projection is supported by this codec. Binary
        // results, resource links and unregistered structured bodies fail closed.
        let tool: TextResult = serde_json::from_value(value).map_err(|_| McpError::Protocol)?;
        if tool.is_error {
            return Ok(McpResponse::Declined);
        }
        let text = tool
            .content
            .into_iter()
            .map(|Content::Text { text }| text)
            .collect::<Vec<_>>()
            .join("\n");
        self.pending = State::Idle;
        Ok(McpResponse::Text(text))
    }

    fn take_id(&mut self) -> Result<u32, McpError> {
        let id = self.next_id;
        self.next_id = id.checked_add(1).ok_or(McpError::Protocol)?;
        Ok(id)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Init {
    protocol_version: String,
    capabilities: BTreeMap<String, Value>,
    server_info: ServerInfo,
}

#[derive(Deserialize)]
struct ServerInfo {
    name: String,
    version: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolList {
    tools: Vec<WireDescriptor>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireDescriptor {
    name: String,
    description: String,
    input_schema: Value,
    // Server annotations are hints. Dropping them keeps risk host-controlled.
    #[serde(default, rename = "annotations")]
    _annotations: Option<BTreeMap<String, Value>>,
}

impl WireDescriptor {
    fn descriptor(self) -> McpToolDescriptor {
        McpToolDescriptor {
            name: self.name,
            description: self.description,
            input_schema: self.input_schema,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TextResult {
    content: Vec<Content>,
    #[serde(default)]
    is_error: bool,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Content {
    Text { text: String },
}

fn response(frame: &[u8], expected: u32) -> Result<Option<Value>, McpError> {
    let content = frame.strip_suffix(b"\n").ok_or(McpError::Frame)?;
    if frame.len() > MAX_FRAME_BYTES
        || content.is_empty()
        || content.contains(&b'\n')
        || content.contains(&b'\r')
    {
        return Err(McpError::Frame);
    }
    validate_json_value(
        content,
        SourceJsonLimits {
            bytes: MAX_FRAME_BYTES,
            nodes: canonical_j::MAX_NODES,
            fields: canonical_j::MAX_NODES,
            depth: canonical_j::MAX_DEPTH,
        },
    )
    .map_err(|_| McpError::Frame)?;
    let Value::Object(mut fields) = serde_json::from_slice(content).map_err(|_| McpError::Frame)?
    else {
        return Err(McpError::Protocol);
    };
    let revision = fields.remove("jsonrpc");
    let id = fields.remove("id");
    if revision.as_ref().and_then(Value::as_str) != Some("2.0")
        || id.as_ref().and_then(Value::as_u64) != Some(u64::from(expected))
        || fields.len() != 1
    {
        return Err(McpError::Protocol);
    }
    if let Some(result) = fields.remove("result") {
        return Ok(Some(result));
    }
    let Some(Value::Object(error)) = fields.remove("error") else {
        return Err(McpError::Protocol);
    };
    if error.get("code").and_then(Value::as_i64).is_none()
        || error.get("message").and_then(Value::as_str).is_none()
    {
        return Err(McpError::Protocol);
    }
    Ok(None)
}

fn request(id: u32, method: &str, params: &Value) -> Result<Vec<u8>, McpError> {
    wire(json!({"jsonrpc":"2.0", "id":id, "method":method, "params":params}))
}
fn wire(mut value: Value) -> Result<Vec<u8>, McpError> {
    let mut bytes = canonical_j::encode(&mut value).map_err(|_| McpError::Frame)?;
    if bytes.len() >= MAX_FRAME_BYTES {
        return Err(McpError::Frame);
    }
    bytes.push(b'\n');
    Ok(bytes)
}
