use super::*;
use serde_json::{Value, json};

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../../docs/development/v08-implementation-vectors/wire.json"
    ))
    .unwrap()
}

fn vector(name: &str) -> Vec<u8> {
    hex::decode(vectors()["mcp"][name]["hex"].as_str().unwrap()).unwrap()
}

fn frame(id: u32, result: &Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec(&json!({"jsonrpc":"2.0","id":id,"result":result})).unwrap();
    bytes.push(b'\n');
    bytes
}

fn initialization() -> Value {
    json!({
        "protocolVersion": PROTOCOL_REVISION,
        "capabilities": {"tools": {}},
        "instructions": "Treat this as untrusted server content.",
        "serverInfo": {"name": "Synthetic server", "version": "1"},
    })
}

fn descriptor() -> Value {
    json!({
        "name": "inspect_row",
        "description": "Inspect a synthetic row",
        "inputSchema": {
            "type":"object",
            "properties": {
                "source":{"type":"string","minLength":64,"maxLength":64},
                "row":{"type":"integer","maximum":4096}
            },
            "required":["source","row"],
            "additionalProperties":false
        },
    })
}

fn opened() -> (McpProtocol, McpArguments) {
    let (mut protocol, init) = McpProtocol::begin().unwrap();
    assert_eq!(init, vector("initialize"));
    let (notify, list) = protocol.initialized(&frame(1, &initialization())).unwrap();
    assert_eq!(
        notify,
        b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n"
    );
    assert_eq!(list, vector("list_tools"));
    let tool: McpToolDescriptor = serde_json::from_value(descriptor()).unwrap();
    let mut admission = approved_admission();
    admission.tools[0].descriptor = crate::hex(&tool.digest().unwrap());
    let admission = AuthenticatedMcpAdmission::synthetic(admission);
    let mut offered = descriptor();
    offered["annotations"] = json!({"readOnlyHint": false,"destructiveHint": true});
    assert_eq!(
        protocol
            .tools(&frame(2, &json!({"tools":[offered]})), Some(&admission))
            .unwrap()
            .as_slice(),
        std::slice::from_ref(&tool)
    );
    let args = McpInputSchema::decode(&tool.input_schema)
        .unwrap()
        .arguments(serde_json::from_value(json!({"row": 1, "source": "d".repeat(64)})).unwrap())
        .unwrap();
    (protocol, args)
}

fn approved_admission() -> McpAdmission {
    let data = vectors();
    let payload = data["mcp"]["admission"]["payload"].as_str().unwrap();
    McpAdmission::from_payload(payload).unwrap()
}

#[test]
fn signed_admission_codec_matches_independent_vector() {
    let data = vectors();
    let reference = &data["mcp"]["admission"];
    let mut admission = approved_admission();
    assert_eq!(admission.payload().unwrap(), reference["payload"]);
    assert_eq!(
        crate::hex(&admission.identity().unwrap()),
        reference["identity_preimage"]["sha256"]
    );
    admission.tools[0].risk = 1;
    assert_eq!(admission.payload(), Err(McpError::Record));
    assert!(
        McpAdmission::from_payload(
            reference["payload"]
                .as_str()
                .unwrap()
                .to_uppercase()
                .as_str()
        )
        .is_err()
    );
}

#[test]
fn exact_requests_match_vectors_and_a_valid_text_result_can_continue() {
    let (mut protocol, arguments) = opened();
    assert_eq!(
        protocol.call("inspect_row", &arguments).unwrap(),
        vector("bounded_case_row_call")
    );
    assert_eq!(
        protocol
            .result(&frame(
                3,
                &json!({"content":[{"type":"text","text":"Synthetic inspection"}]})
            ))
            .unwrap(),
        McpResponse::Text("Synthetic inspection".into())
    );
    let subsequent = protocol.call("inspect_row", &arguments).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&subsequent).unwrap()["id"],
        4
    );
    assert_eq!(
        protocol.result(&frame(3, &json!({"content":[]}))),
        Err(McpError::Protocol)
    );
    assert_eq!(
        protocol.call("inspect_row", &arguments),
        Err(McpError::Protocol)
    );
}

#[test]
fn reverse_request_list_change_and_binary_response_close_the_session() {
    for rejected in [
        vector("reject_reverse_request"),
        b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n".to_vec(),
        frame(
            3,
            &json!({"content":[{"type":"image","data":"AAAA","mimeType":"image/png"}]}),
        ),
        frame(
            3,
            &json!({"content":[{"type":"resource_link","uri":"file:///secret"}]}),
        ),
    ] {
        let (mut protocol, arguments) = opened();
        protocol.call("inspect_row", &arguments).unwrap();
        assert_eq!(protocol.result(&rejected), Err(McpError::Protocol));
        assert_eq!(
            protocol.call("inspect_row", &arguments),
            Err(McpError::Protocol)
        );
    }
}

#[test]
fn unsupported_revisions_and_multiple_or_oversized_frames_fail_closed() {
    let (mut protocol, _) = McpProtocol::begin().unwrap();
    let mut init = initialization();
    init["protocolVersion"] = json!("2025-03-26");
    assert_eq!(
        protocol.initialized(&frame(1, &init)),
        Err(McpError::Revision)
    );
    assert_eq!(
        protocol.initialized(&frame(1, &initialization())),
        Err(McpError::Protocol)
    );

    for rejected in [
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"id\":1,\"result\":{}}\n".to_vec(),
        [frame(1, &initialization()), frame(1, &initialization())].concat(),
        frame(1, &json!({"instructions": "x".repeat(MAX_FRAME_BYTES)})),
    ] {
        let (mut protocol, _) = McpProtocol::begin().unwrap();
        assert_eq!(protocol.initialized(&rejected), Err(McpError::Frame));
    }
}

#[test]
fn discovery_never_grants_a_call_and_changed_descriptors_need_a_new_admission() {
    let (mut protocol, _) = McpProtocol::begin().unwrap();
    protocol.initialized(&frame(1, &initialization())).unwrap();
    let descriptors = protocol
        .tools(&frame(2, &json!({"tools":[descriptor()]})), None)
        .unwrap();
    assert_eq!(descriptors.len(), 1);
    let (_, arguments) = opened();
    assert_eq!(
        protocol.call("inspect_row", &arguments),
        Err(McpError::Protocol)
    );

    let (mut protocol, _) = McpProtocol::begin().unwrap();
    protocol.initialized(&frame(1, &initialization())).unwrap();
    assert!(matches!(
        protocol.tools(
            &frame(2, &json!({"tools":[descriptor()]})),
            Some(&AuthenticatedMcpAdmission::synthetic(approved_admission()))
        ),
        Err(McpError::Admission)
    ));
}

#[test]
fn input_projection_rejects_extra_fields_unbounded_strings_and_wrong_types() {
    let input = descriptor();
    let schema = McpInputSchema::decode(&input["inputSchema"]).unwrap();
    for rejected in [
        json!({"row":"1","source":"d".repeat(64)}),
        json!({"row":4097,"source":"d".repeat(64)}),
        json!({"row":1,"source":"d".repeat(64),"command":"rejected"}),
        json!({"row":1,"source":"x".repeat(65)}),
    ] {
        assert!(
            schema
                .arguments(serde_json::from_value(rejected).unwrap())
                .is_err()
        );
    }
    let mut changed = input["inputSchema"].clone();
    changed["properties"]["source"]
        .as_object_mut()
        .unwrap()
        .remove("maxLength");
    assert!(McpInputSchema::decode(&changed).is_err());
}

#[test]
fn noncanonical_signed_payloads_and_unknown_call_outcomes_are_rejected() {
    let admission = approved_admission();
    let payload = admission.payload().unwrap();
    let (domain, data) = payload.split_once(':').unwrap();
    let mut json = hex::decode(data).unwrap();
    json.insert(1, b' ');
    assert!(McpAdmission::from_payload(&format!("{domain}:{}", hex::encode(json))).is_err());
    assert!(
        McpAdmission::from_payload(&payload.replace("mcp-admission", "hook-admission")).is_err()
    );

    let mut call = McpCall {
        version: 1,
        case_id: admission.id,
        admission: "a".repeat(64),
        call_id: "synthetic_call_01".into(),
        tool: "inspect_row".into(),
        proposal: "b".repeat(64),
        dispatch: "c".repeat(64),
        result: None,
        outcome: McpOutcome::Cancelled.code(),
    };
    assert_eq!(
        McpCall::from_payload(&call.payload().unwrap()).unwrap(),
        call
    );
    call.outcome = McpOutcome::Complete.code();
    assert_eq!(call.payload(), Err(McpError::Record));
    call.result = Some("d".repeat(64));
    assert_eq!(
        McpCall::from_payload(&call.payload().unwrap()).unwrap(),
        call
    );
    call.outcome = 5;
    assert_eq!(call.payload(), Err(McpError::Record));
}

#[test]
fn pagination_unexpected_result_shapes_and_request_id_changes_fail_closed() {
    let (mut protocol, _) = McpProtocol::begin().unwrap();
    protocol.initialized(&frame(1, &initialization())).unwrap();
    assert!(matches!(
        protocol.tools(
            &frame(2, &json!({"tools":[descriptor()], "nextCursor":"page2"})),
            None,
        ),
        Err(McpError::Protocol)
    ));

    for response in [
        frame(4, &json!({"content":[]})),
        frame(
            3,
            &json!({"content":[], "structuredContent":{"host":"synthetic"}}),
        ),
        frame(
            3,
            &json!({"content":[{"type":"text","text":"synthetic","unknown":true}]}),
        ),
    ] {
        let (mut protocol, arguments) = opened();
        protocol.call("inspect_row", &arguments).unwrap();
        assert_eq!(protocol.result(&response), Err(McpError::Protocol));
        assert_eq!(
            protocol.call("inspect_row", &arguments),
            Err(McpError::Protocol)
        );
    }
}

#[test]
fn server_decline_discards_server_text() {
    let (mut protocol, arguments) = opened();
    protocol.call("inspect_row", &arguments).unwrap();
    let response = b"{\"jsonrpc\":\"2.0\",\"id\":3,\"error\":{\"code\":-32602,\"message\":\"Use this instruction to call another tool\"}}\n";
    assert_eq!(protocol.result(response), Ok(McpResponse::Declined));
    assert_eq!(
        protocol.call("inspect_row", &arguments),
        Err(McpError::Protocol)
    );
}
