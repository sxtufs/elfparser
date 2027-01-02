//! MCP server: protocol conformance, tool dispatch and both transports.
//!
//! The analysis assertions run against this test binary's own executable, which
//! is always a real ELF, so they hold on any Linux CI runner without fixtures.
//! Decompilation is ARM-specific, so that part uses the local AArch64 fixture
//! and skips when it has not been built (see CONVENTIONS.md).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};

use elftrace::mcp::{self, Host};
use serde_json::{json, Value};

fn rpc(host: &mut Host, message: Value) -> Value {
    let text = mcp::handle_message(host, &message.to_string()).expect("expected a response");
    serde_json::from_str(&text).expect("response must be valid JSON")
}

fn call_tool(host: &mut Host, name: &str, arguments: Value) -> (String, bool) {
    let response = rpc(
        host,
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }),
    );
    let result = &response["result"];
    let text = result["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    (text, result["isError"].as_bool().unwrap_or(true))
}

fn self_exe() -> String {
    std::env::current_exe()
        .expect("test binary path")
        .to_string_lossy()
        .into_owned()
}

#[test]
fn initialize_negotiates_a_supported_protocol_version() {
    let mut host = Host::new();
    let response = rpc(
        &mut host,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}},
        }),
    );
    let result = &response["result"];
    assert_eq!(result["protocolVersion"], "2025-06-18");
    assert_eq!(result["serverInfo"]["name"], "elftrace-mcp");
    assert!(result["capabilities"]["tools"].is_object());

    // An unknown revision falls back to the newest one we implement.
    let response = rpc(
        &mut host,
        json!({"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"protocolVersion": "1999-01-01"}}),
    );
    assert_eq!(response["result"]["protocolVersion"], mcp::PROTOCOL_VERSION);
}

#[test]
fn tools_list_is_well_formed_and_read_only() {
    let mut host = Host::new();
    let response = rpc(
        &mut host,
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
    );
    let tools = response["result"]["tools"].as_array().expect("tools array");
    assert!(
        tools.len() >= 13,
        "expected the full tool set, got {}",
        tools.len()
    );

    for tool in tools {
        let name = tool["name"].as_str().expect("tool name");
        assert!(!name.is_empty());
        assert!(
            tool["description"].as_str().is_some_and(|d| !d.is_empty()),
            "{name} needs a description"
        );
        assert_eq!(tool["inputSchema"]["type"], "object", "{name} schema");
        assert!(
            tool["inputSchema"]["properties"].is_object(),
            "{name} properties"
        );
        // Write tools are exposed on purpose: they must say so in their
        // annotations instead of pretending to be read-only.
        if [
            "patch",
            "undo",
            "save",
            "hbc_patch_function",
            "hbc_patch_string",
            "hbc_save",
        ]
        .contains(&name)
        {
            assert!(
                tool["annotations"]["readOnlyHint"].as_bool() == Some(false),
                "{name} writes, so readOnlyHint must be false"
            );
        }
    }

    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    for expected in ["elf_info", "decompile", "disassemble", "run_plugin"] {
        assert!(names.contains(&expected), "missing tool {expected}");
    }
    for gone in [
        "dex_info",
        "dex_decompile",
        "hermes_info",
        "apk_strings",
        "apk_xref",
    ] {
        assert!(
            !names.contains(&gone),
            "{gone} still listed after the engines were removed"
        );
    }
}

#[test]
fn protocol_errors_are_reported_not_ignored() {
    let mut host = Host::new();

    let response = rpc(
        &mut host,
        json!({"jsonrpc": "2.0", "id": 1, "method": "nope"}),
    );
    assert_eq!(response["error"]["code"], -32601);

    let response = rpc(
        &mut host,
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "nope", "arguments": {}}}),
    );
    assert_eq!(response["error"]["code"], -32602);

    let text = mcp::handle_message(&mut host, "{not json").expect("parse error response");
    let response: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(response["error"]["code"], -32700);

    // Notifications get no reply at all.
    assert!(mcp::handle_message(
        &mut host,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
    )
    .is_none());
    assert!(mcp::handle_message(&mut host, "   ").is_none());

    let text = mcp::handle_message(
        &mut host,
        &json!({"jsonrpc": "2.0", "id": 9, "method": "ping"}).to_string(),
    )
    .expect("ping reply");
    assert_eq!(
        serde_json::from_str::<Value>(&text).unwrap()["result"],
        json!({})
    );
}

#[test]
fn analyses_a_real_elf_end_to_end() {
    let path = self_exe();
    let mut host = Host::new();

    let (info_text, is_error) = call_tool(&mut host, "elf_info", json!({"path": path}));
    assert!(!is_error, "elf_info failed: {info_text}");
    let info: Value = serde_json::from_str(&info_text).expect("elf_info JSON");
    assert!(info["e_machine"].as_u64().is_some(), "e_machine missing");
    assert!(info["sections"].as_array().is_some_and(|s| !s.is_empty()));
    let text_section = info["sections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == ".text")
        .expect(".text section in a test binary");
    let text_address = text_section["vaddr"].as_str().expect("vaddr string");

    let (symbols_text, is_error) = call_tool(
        &mut host,
        "list_symbols",
        json!({"path": path, "filter": "main", "limit": 5}),
    );
    assert!(!is_error, "list_symbols failed: {symbols_text}");
    let symbols: Value = serde_json::from_str(&symbols_text).unwrap();
    assert!(symbols["total_matched"].as_u64().is_some());

    let (disasm_text, is_error) = call_tool(
        &mut host,
        "disassemble",
        json!({"path": path, "address": text_address, "size": 64}),
    );
    assert!(!is_error, "disassemble failed: {disasm_text}");
    let disasm: Value = serde_json::from_str(&disasm_text).unwrap();
    assert!(
        disasm["count"].as_u64().unwrap_or(0) > 0,
        "no instructions decoded: {disasm_text}"
    );

    let (bytes_text, is_error) = call_tool(
        &mut host,
        "read_bytes",
        json!({"path": path, "address": text_address, "length": 16}),
    );
    assert!(!is_error, "read_bytes failed: {bytes_text}");
    let bytes: Value = serde_json::from_str(&bytes_text).unwrap();
    assert_eq!(bytes["length"], 16);

    let (scan_text, is_error) = call_tool(&mut host, "security_scan", json!({"path": path}));
    assert!(!is_error, "security_scan failed: {scan_text}");
    assert!(serde_json::from_str::<Value>(&scan_text)
        .unwrap()
        .is_object());

    let (entropy_text, is_error) = call_tool(&mut host, "entropy", json!({"path": path}));
    assert!(!is_error, "entropy failed: {entropy_text}");
    assert!(serde_json::from_str::<Value>(&entropy_text)
        .unwrap()
        .is_object());

    let (strings_text, is_error) =
        call_tool(&mut host, "strings", json!({"path": path, "limit": 5}));
    assert!(!is_error, "strings failed: {strings_text}");
    assert!(serde_json::from_str::<Value>(&strings_text).unwrap()["strings"].is_array());
}

#[test]
fn aarch64_fixture_decompiles() {
    let fixture = std::path::Path::new("test_fixtures/accuracy/libpowerampcore.so");
    if !fixture.is_file() {
        eprintln!("skipping: {} is not built", fixture.display());
        return;
    }
    let mut host = Host::new();
    let path = fixture.to_string_lossy().into_owned();
    let (symbols_text, _) = call_tool(
        &mut host,
        "list_symbols",
        json!({"path": path, "filter": "JNI_OnLoad", "limit": 1}),
    );
    let symbols: Value = serde_json::from_str(&symbols_text).unwrap();
    let address = symbols["symbols"][0]["address"]
        .as_str()
        .expect("JNI_OnLoad symbol");

    let (text, is_error) = call_tool(
        &mut host,
        "decompile",
        json!({"path": path, "address": address, "style": "structured"}),
    );
    assert!(!is_error, "decompile failed: {text}");
    assert!(text.contains("JNI_OnLoad"), "header missing: {text}");
    assert!(text.len() > 100, "decompiled output looks empty");
}

#[test]
fn missing_file_and_bad_arguments_become_tool_errors() {
    let mut host = Host::new();
    let (text, is_error) = call_tool(
        &mut host,
        "elf_info",
        json!({"path": "/nonexistent/file.so"}),
    );
    assert!(is_error, "a missing file must be an error, got: {text}");
    assert!(text.contains("cannot open"), "unhelpful message: {text}");

    let (text, is_error) = call_tool(&mut host, "disassemble", json!({"path": self_exe()}));
    assert!(is_error, "missing address must be an error, got: {text}");

    let (text, is_error) = call_tool(
        &mut host,
        "disassemble",
        json!({"path": self_exe(), "address": 0xdead_beefu64}),
    );
    assert!(is_error, "unmapped address must be an error, got: {text}");
}

#[test]
fn plugin_tools_read_the_shipped_manifests() {
    let dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../app/src/main/assets/plugins");
    let dir = std::fs::canonicalize(&dir).unwrap_or(dir);
    if !dir.is_dir() {
        eprintln!("skipping: {} not present", dir.display());
        return;
    }
    let mut host = Host::new();
    let (text, is_error) = call_tool(
        &mut host,
        "list_plugins",
        json!({"dir": dir.to_string_lossy()}),
    );
    assert!(!is_error, "list_plugins failed: {text}");
    let listing: Value = serde_json::from_str(&text).unwrap();
    let plugins = listing["plugins"].as_array().expect("plugins array");
    assert!(
        plugins.len() >= 20,
        "expected the full catalog, got {}",
        plugins.len()
    );
    assert!(plugins
        .iter()
        .all(|p| p["error"].is_null() || p.get("error").is_none()));
    let first_file = plugins[0]["file"].as_str().unwrap().to_string();

    let (text, is_error) = call_tool(
        &mut host,
        "run_plugin",
        json!({"path": self_exe(), "plugin": first_file}),
    );
    assert!(!is_error, "run_plugin failed: {text}");
    let report: Value = serde_json::from_str(&text).unwrap();
    assert!(report["total_findings"].as_u64().is_some());
}

#[test]
fn binary_serves_a_stdio_session() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_elftrace-mcp"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn elftrace-mcp");
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);

    let requests = [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "elf_info", "arguments": {"path": self_exe()}}}),
    ];
    for request in &requests {
        writeln!(stdin, "{request}").expect("write request");
    }
    stdin.flush().unwrap();

    let mut responses = Vec::new();
    for _ in 0..requests.len() {
        let mut line = String::new();
        let read = reader.read_line(&mut line).expect("read response");
        assert!(read > 0, "server closed stdout early");
        responses.push(serde_json::from_str::<Value>(line.trim()).expect("JSON line"));
    }

    assert_eq!(responses[0]["result"]["serverInfo"]["name"], "elftrace-mcp");
    assert_eq!(
        responses[1]["result"]["tools"].as_array().unwrap().len(),
        mcp::TOOL_NAMES.len()
    );
    let info_text = responses[2]["result"]["content"][0]["text"]
        .as_str()
        .expect("elf_info text");
    let info: Value = serde_json::from_str(info_text).expect("elf_info JSON");
    assert!(info["e_machine"].as_u64().is_some());

    drop(stdin);
    let status = child.wait().expect("server exit");
    assert!(status.success(), "server exited with {status}");
}

#[test]
fn http_mode_answers_json_rpc_on_mcp_endpoint() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test port");
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let _ = mcp::serve_http_listener(listener);
    });

    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "elf_info", "arguments": {"path": self_exe()}},
    })
    .to_string();
    let response = post(address, "/mcp", &body);
    assert!(
        response.starts_with("HTTP/1.1 200"),
        "unexpected status: {response}"
    );
    let payload = response.split("\r\n\r\n").nth(1).expect("body");
    let value: Value = serde_json::from_str(payload.trim()).expect("JSON body");
    let info_text = value["result"]["content"][0]["text"]
        .as_str()
        .expect("tool text");
    assert!(serde_json::from_str::<Value>(info_text).is_ok());

    // A foreign Origin is refused (DNS-rebinding guard), and unknown paths 404.
    let response = post_with_origin(address, "/mcp", &body, "https://evil.example");
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    let response = post(address, "/nope", &body);
    assert!(response.starts_with("HTTP/1.1 404"), "{response}");

    // A non-auth query string is part of the target, not the path, and must
    // still reach the endpoint.
    let response = post(address, "/mcp?client=test", &body);
    assert!(
        response.starts_with("HTTP/1.1 200"),
        "query target: {response}"
    );
}

fn post(address: std::net::SocketAddr, path: &str, body: &str) -> String {
    post_with_origin(address, path, body, "http://127.0.0.1")
}

fn post_with_origin(address: std::net::SocketAddr, path: &str, body: &str, origin: &str) -> String {
    post_with_auth(address, path, body, origin, None)
}

fn post_with_auth(
    address: std::net::SocketAddr,
    path: &str,
    body: &str,
    origin: &str,
    token: Option<&str>,
) -> String {
    let mut stream = TcpStream::connect(address).expect("connect");
    let auth = match token {
        Some(token) => format!("Authorization: Bearer {token}\r\n"),
        None => String::new(),
    };
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {address}\r\nOrigin: {origin}\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).expect("write request");
    stream.flush().unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read response");
    response
}

#[test]
fn in_app_server_allows_loopback_without_token() {
    let url = mcp::start_server("127.0.0.1:0", "s3cret-token").expect("server should start");
    assert!(url.ends_with("/mcp"), "{url}");
    let address: std::net::SocketAddr = url
        .trim_start_matches("http://")
        .trim_end_matches("/mcp")
        .parse()
        .expect("url carries the bound address");
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}},
    })
    .to_string();

    let response = post(address, "/mcp", &body);
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");

    // A private-network browser Origin passes the CORS check when the request
    // otherwise carries valid credentials.
    let response = post_with_auth(
        address,
        "/mcp",
        &body,
        "http://192.168.1.42:3000",
        Some("s3cret-token"),
    );
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("protocolVersion"), "{response}");

    assert!(mcp::stop_server());
    assert!(mcp::running_url().is_none());
    let mut refused = false;
    for _ in 0..100 {
        if TcpStream::connect(address).is_err() {
            refused = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(refused, "listener should be closed after stop_server");

    // Empty-token loopback listeners remain useful for local clients.
    let url = mcp::start_server("127.0.0.1:0", "").expect("tokenless server should start");
    let address: std::net::SocketAddr = url
        .trim_start_matches("http://")
        .trim_end_matches("/mcp")
        .parse()
        .expect("url carries the bound address");
    assert_eq!(mcp::running_auth(), Some(false));
    let response = post(address, "/mcp", &body);
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("protocolVersion"), "{response}");
    assert!(mcp::stop_server());
    assert!(mcp::start_server("0.0.0.0:0", "").is_err());
}

#[test]
fn http_server_allows_loopback_without_a_token_when_configured() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test port");
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let _ = mcp::serve_http_listener_with_token(listener, Some("cli-token-test"));
    });

    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {},
    })
    .to_string();

    // Loopback callers are exempt even when a server token is configured.
    let response = post(address, "/mcp", &body);
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");

    // With token: 200
    let response = post_with_auth(
        address,
        "/mcp",
        &body,
        "http://127.0.0.1",
        Some("cli-token-test"),
    );
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
}

#[test]
fn http_rejects_request_lacking_host_header() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test port");
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let _ = mcp::serve_http_listener(listener);
    });

    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {},
    })
    .to_string();

    let mut stream = TcpStream::connect(address).expect("connect");
    let request = format!(
        "POST /mcp HTTP/1.1\r\nOrigin: http://127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).expect("write request");
    stream.flush().unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read response");
    assert!(
        response.starts_with("HTTP/1.1 403"),
        "missing Host must be rejected: {response}"
    );
}

#[test]
fn get_on_mcp_opens_a_server_sent_event_stream() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test port");
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let _ = mcp::serve_http_listener(listener);
    });

    // Clients open GET before their first POST and read 405 as "unreachable",
    // so the endpoint must answer with a live text/event-stream.
    let mut stream = TcpStream::connect(address).expect("connect");
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    let request =
        format!("GET /mcp HTTP/1.1\r\nHost: {address}\r\nAccept: text/event-stream\r\n\r\n");
    stream.write_all(request.as_bytes()).expect("write request");
    stream.flush().unwrap();
    let mut head = [0u8; 512];
    let read = stream.read(&mut head).expect("read stream head");
    let head = String::from_utf8_lossy(&head[..read]).into_owned();
    assert!(head.starts_with("HTTP/1.1 200"), "status: {head}");
    assert!(
        head.to_ascii_lowercase()
            .contains("content-type: text/event-stream"),
        "content type: {head}"
    );
}

#[test]
fn every_advertised_tool_dispatches_and_declares_annotations() {
    let mut host = Host::new();
    let response = rpc(
        &mut host,
        json!({"jsonrpc": "2.0", "id": 9, "method": "tools/list"}),
    );
    let tools = response["result"]["tools"].as_array().expect("tools array");
    let write_tools = [
        "patch",
        "undo",
        "save",
        "apply_hook",
        "hbc_patch_function",
        "hbc_patch_string",
        "hbc_save",
    ];

    for tool in tools {
        let name = tool["name"].as_str().expect("tool name");
        let read_only = tool["annotations"]["readOnlyHint"]
            .as_bool()
            .unwrap_or_else(|| panic!("{name} needs a readOnlyHint annotation"));
        assert_eq!(
            read_only,
            !write_tools.contains(&name),
            "{name} has the wrong readOnlyHint"
        );

        // A tool with no dispatch arm answers "unknown tool" whatever its
        // arguments are, so a bogus path is enough to tell the two apart.
        let call = rpc(
            &mut host,
            json!({
                "jsonrpc": "2.0", "id": 10, "method": "tools/call",
                "params": {"name": name, "arguments": {"path": "/nonexistent.so"}}
            }),
        );
        let text = call["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default();
        assert!(
            !text.contains("unknown tool"),
            "{name} is advertised but has no dispatch arm"
        );
    }
}

#[test]
fn patch_undo_and_save_round_trip_on_a_real_elf() {
    let elf = std::env::current_exe().expect("test binary path");
    let path = elf.to_string_lossy().into_owned();
    let mut host = Host::new();

    let (info, is_error) = call_tool(&mut host, "elf_info", json!({"path": path}));
    assert!(!is_error, "elf_info failed: {info}");
    let info: Value = serde_json::from_str(&info).expect("elf_info JSON");
    let entry = info["entry"].as_str().expect("entry point");
    let entry = u64::from_str_radix(entry.trim_start_matches("0x"), 16).expect("entry hex");

    let (patched, is_error) = call_tool(
        &mut host,
        "patch",
        json!({"path": path, "address": entry, "bytes": "9090"}),
    );
    assert!(!is_error, "patch refused: {patched}");

    let (after, is_error) = call_tool(
        &mut host,
        "read_bytes",
        json!({"path": path, "address": entry, "length": 2}),
    );
    assert!(!is_error, "read_bytes failed: {after}");
    assert!(
        after.contains("90 90"),
        "patched bytes not visible: {after}"
    );

    let (undo, is_error) = call_tool(&mut host, "undo", json!({"path": path}));
    assert!(!is_error, "undo failed: {undo}");
    assert!(undo.contains("restored"), "undo result: {undo}");

    let output = std::env::temp_dir().join("elftrace-mcp-save-test.so");
    let (saved, is_error) = call_tool(
        &mut host,
        "save",
        json!({"path": path, "output": output.to_string_lossy()}),
    );
    assert!(!is_error, "save refused: {saved}");
    let wrote = std::fs::read(&output).expect("saved file");
    assert_eq!(
        wrote,
        std::fs::read(&elf).expect("source"),
        "saved copy differs"
    );
    let _ = std::fs::remove_file(&output);
}

#[test]
fn patch_bytes_refuses_a_target_outside_executable_code() {
    let elf = std::env::current_exe().expect("test binary path");
    let path = elf.to_string_lossy().into_owned();
    let mut host = Host::new();

    let (info, _) = call_tool(&mut host, "elf_info", json!({"path": path}));
    let info: Value = serde_json::from_str(&info).expect("elf_info JSON");
    let sections = info["sections"].as_array().expect("sections array");
    // `elf_info` reports virtual addresses as "0x..." strings, so they have to
    // be parsed rather than read as numbers, and the section kind is called
    // "type" in its JSON.
    let vaddr_of = |sec: &Value| -> Option<u64> {
        let text = sec["vaddr"].as_str()?;
        u64::from_str_radix(text.trim_start_matches("0x"), 16).ok()
    };
    // A section that holds file bytes (not .bss) and is not executable: the
    // patch has to be refused there.
    let non_executable = |sec: &Value| {
        let flags = sec["flags"].as_str().unwrap_or_default();
        let kind = sec["type"].as_str().unwrap_or_default();
        vaddr_of(sec).unwrap_or(0) != 0
            && flags.contains('A')
            && !flags.contains('X')
            && !kind.contains("Uninitialized")
    };
    let rodata = sections
        .iter()
        .find(|sec| sec["name"].as_str() == Some(".rodata") && non_executable(sec))
        .or_else(|| sections.iter().find(|sec| non_executable(sec)))
        .expect("a non-executable section with file data");
    let address = vaddr_of(rodata).expect("section vaddr");

    // The bytes branch used to skip the target validation its own description
    // promised, so a patch could land in .rodata or a misaligned address.
    let (refused, is_error) = call_tool(
        &mut host,
        "patch",
        json!({"path": path, "address": address, "bytes": "9090"}),
    );
    assert!(
        is_error,
        "a patch into {rodata:?} must be refused: {refused}"
    );
    assert!(
        refused.contains("not in an executable segment"),
        "the refusal must name the reason: {refused}"
    );

    // Nothing was written: the section still holds its original bytes.
    let (after, is_error) = call_tool(
        &mut host,
        "read_bytes",
        json!({"path": path, "address": address, "length": 2}),
    );
    assert!(!is_error, "read_bytes failed: {after}");
    let after: Value = serde_json::from_str(&after).expect("read_bytes JSON");
    assert_ne!(
        after["hex"].as_str().unwrap_or_default(),
        "90 90",
        "a refused patch must not touch the image"
    );
}

#[test]
fn patch_kind_picks_the_encoding_of_the_function_it_patches() {
    // The fixture ships an ARM-mode and a Thumb entry point. A quick patch must
    // choose the encoding from the function, not from the machine alone: treating
    // every ARM32 address as Thumb wrote 2-byte encodings into 4-byte ARM code.
    let fixture = format!(
        "{}/tests/fixtures/arm32_sample.so",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut host = Host::new();

    let (symbols, is_error) = call_tool(&mut host, "list_symbols", json!({"path": fixture}));
    assert!(!is_error, "list_symbols failed: {symbols}");
    let symbols: Value = serde_json::from_str(&symbols).expect("list_symbols JSON");
    let address_of = |name: &str| {
        symbols["symbols"]
            .as_array()
            .expect("symbols array")
            .iter()
            .find(|sym| sym["name"].as_str() == Some(name))
            .and_then(|sym| sym["address"].as_str())
            .and_then(|address| u64::from_str_radix(address.trim_start_matches("0x"), 16).ok())
            .unwrap_or_else(|| panic!("fixture exports {name}: {symbols}"))
    };

    for (name, expected) in [
        ("thumb_entry", "70 47"),     // Thumb: bx lr
        ("arm_entry", "1e ff 2f e1"), // ARM: bx lr
    ] {
        let (patched, is_error) = call_tool(
            &mut host,
            "patch",
            json!({"path": fixture, "address": address_of(name), "kind": "void"}),
        );
        assert!(!is_error, "patch {name} refused: {patched}");
        let patched: Value = serde_json::from_str(&patched).expect("patch JSON");
        assert_eq!(
            patched["patched"].as_str().unwrap_or_default(),
            expected,
            "{name} must be patched in its own encoding"
        );
    }
}

#[test]
fn tools_work_without_a_path_when_a_file_is_open() {
    let _guard = CURRENT_FILE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let elf = std::env::current_exe().expect("test binary path");
    let path = elf.to_string_lossy().into_owned();
    let mut host = Host::new();

    mcp::set_current_file(Some(path.clone()));

    let (open, is_error) = call_tool(&mut host, "current_file", json!({}));
    assert!(!is_error, "current_file failed: {open}");
    assert!(
        open.contains(&path),
        "current_file did not report the path: {open}"
    );

    // No "path" argument: the server falls back to the open file.
    let (info, is_error) = call_tool(&mut host, "elf_info", json!({}));
    assert!(!is_error, "elf_info without a path failed: {info}");
    assert!(info.contains("e_machine"), "elf_info output: {info}");

    mcp::set_current_file(Some(String::new()));
    let (_, is_error) = call_tool(&mut host, "elf_info", json!({}));
    assert!(is_error, "an empty current file must not be used");
}

#[test]
fn list_imports_without_a_home_folder_and_shared_storage_is_refused() {
    let mut host = Host::new();

    let (empty, is_error) = call_tool(&mut host, "list_imports", json!({}));
    assert!(
        !is_error,
        "list_imports without a home folder must be empty, not an error: {empty}"
    );
    assert!(
        empty.contains("Open a binary"),
        "expected the open-file hint: {empty}"
    );

    // With no home folder the app cannot open shared storage at all, and the
    // refusal names the way out instead of a bare EACCES.
    let (denied, is_error) = call_tool(
        &mut host,
        "elf_info",
        json!({"path": "/storage/emulated/0/lib.so"}),
    );
    assert!(
        is_error,
        "shared-storage paths must be refused with a message"
    );
    assert!(
        denied.contains("Files > Open"),
        "the refusal must name the way out: {denied}"
    );
    let (_, is_error) = call_tool(&mut host, "elf_info", json!({"path": "/sdcard/lib.so"}));
    assert!(is_error, "/sdcard paths must be refused too");
}

#[test]
fn list_patches_reports_the_session_and_empties_after_undo() {
    let elf = std::env::current_exe().expect("test binary path");
    let path = elf.to_string_lossy().into_owned();
    let mut host = Host::new();

    let (before, is_error) = call_tool(&mut host, "list_patches", json!({"path": path}));
    assert!(!is_error, "list_patches failed: {before}");
    let before: Value = serde_json::from_str(&before).expect("list_patches JSON");
    assert_eq!(before["count"], 0, "a fresh session has no patches");
    assert!(
        before["hint"]
            .as_str()
            .unwrap_or_default()
            .contains("unchanged"),
        "empty listing should say save writes nothing: {before}"
    );

    let (info, _) = call_tool(&mut host, "elf_info", json!({"path": path}));
    let info: Value = serde_json::from_str(&info).expect("elf_info JSON");
    let entry = info["entry"].as_str().expect("entry point");
    let entry = u64::from_str_radix(entry.trim_start_matches("0x"), 16).expect("entry hex");

    let (patched, is_error) = call_tool(
        &mut host,
        "patch",
        json!({"path": path, "address": entry, "bytes": "9090"}),
    );
    assert!(!is_error, "patch refused: {patched}");

    let (listing, is_error) = call_tool(&mut host, "list_patches", json!({"path": path}));
    assert!(!is_error, "list_patches failed: {listing}");
    let listing: Value = serde_json::from_str(&listing).expect("list_patches JSON");
    assert_eq!(listing["count"], 1, "one patch expected: {listing}");
    let only = &listing["patches"][0];
    assert_eq!(only["patch"], 1, "the top of the undo stack is patch 1");
    assert_eq!(
        only["address"].as_str().unwrap_or_default(),
        format!("0x{entry:x}")
    );
    assert_eq!(only["patched"].as_str().unwrap_or_default(), "90 90");
    assert_ne!(
        only["original"].as_str().unwrap_or_default(),
        "90 90",
        "original bytes must be the pre-patch ones"
    );

    let (undo, is_error) = call_tool(&mut host, "undo", json!({"path": path}));
    assert!(!is_error, "undo failed: {undo}");

    let (after, _) = call_tool(&mut host, "list_patches", json!({"path": path}));
    let after: Value = serde_json::from_str(&after).expect("list_patches JSON");
    assert_eq!(after["count"], 0, "undo must empty the listing: {after}");
}

#[test]
fn find_pattern_locates_bytes_we_wrote_and_honours_wildcards() {
    let elf = std::env::current_exe().expect("test binary path");
    let path = elf.to_string_lossy().into_owned();
    let mut host = Host::new();

    let (info, _) = call_tool(&mut host, "elf_info", json!({"path": path}));
    let info: Value = serde_json::from_str(&info).expect("elf_info JSON");
    let entry = info["entry"].as_str().expect("entry point");
    let entry = u64::from_str_radix(entry.trim_start_matches("0x"), 16).expect("entry hex");

    // Scan the section that actually holds the entry point: on a PIE the entry
    // is .text, but do not assume the name, and do not assume .text is first.
    let sections = info["sections"].as_array().expect("sections array");
    let entry_section = sections
        .iter()
        .find(|sec| {
            let start = sec["vaddr"].as_u64().unwrap_or(0);
            let size = sec["size"].as_u64().unwrap_or(0);
            entry >= start && entry < start.saturating_add(size)
        })
        .and_then(|sec| sec["name"].as_str().map(str::to_string))
        .expect("a section covering the entry point");

    // Two distinct byte runs so the wildcard match cannot be the literal one.
    let (patched, is_error) = call_tool(
        &mut host,
        "patch",
        json!({"path": path, "address": entry, "bytes": "deadbeef0a0b0c0d"}),
    );
    assert!(!is_error, "patch refused: {patched}");

    let (found, is_error) = call_tool(
        &mut host,
        "find_pattern",
        json!({"path": path, "pattern": "de ad be ef 0a 0b 0c 0d", "section": entry_section}),
    );
    assert!(!is_error, "find_pattern failed: {found}");
    let found: Value = serde_json::from_str(&found).expect("find_pattern JSON");
    let addresses: Vec<&str> = found["matches"]
        .as_array()
        .expect("matches array")
        .iter()
        .filter_map(|m| m["address"].as_str())
        .collect();
    let wanted = format!("0x{entry:x}");
    assert!(
        addresses.contains(&wanted.as_str()),
        "patched bytes not found at {wanted}: {found}"
    );

    let (wild, is_error) = call_tool(
        &mut host,
        "find_pattern",
        json!({"path": path, "pattern": "de ad be ef ?? ?? ?? ??", "section": entry_section, "max": 128}),
    );
    assert!(!is_error, "wildcard search failed: {wild}");
    let wild: Value = serde_json::from_str(&wild).expect("find_pattern JSON");
    let wild_addresses: Vec<&str> = wild["matches"]
        .as_array()
        .expect("matches array")
        .iter()
        .filter_map(|m| m["address"].as_str())
        .collect();
    assert!(
        wild_addresses.contains(&wanted.as_str()),
        "wildcards must still match the patched bytes: {wild}"
    );

    let (compact, is_error) = call_tool(
        &mut host,
        "find_pattern",
        json!({"path": path, "pattern": "deadbeef0a0b0c0d", "section": entry_section, "max": 128}),
    );
    assert!(!is_error, "compact pattern failed: {compact}");
    let compact: Value = serde_json::from_str(&compact).expect("find_pattern JSON");
    let compact_addresses: Vec<&str> = compact["matches"]
        .as_array()
        .expect("matches array")
        .iter()
        .filter_map(|m| m["address"].as_str())
        .collect();
    assert!(
        compact_addresses.contains(&wanted.as_str()),
        "compact hex must parse like spaced hex: {compact}"
    );

    let (_, is_error) = call_tool(
        &mut host,
        "find_pattern",
        json!({"path": path, "pattern": "de adx be ef"}),
    );
    assert!(is_error, "a non-hex token must be refused");

    let (undo, is_error) = call_tool(&mut host, "undo", json!({"path": path}));
    assert!(!is_error, "undo failed: {undo}");
}

#[test]
fn function_info_and_resolve_import_answer_questions_about_a_real_elf() {
    let elf = std::env::current_exe().expect("test binary path");
    let path = elf.to_string_lossy().into_owned();
    let mut host = Host::new();

    let (info, _) = call_tool(&mut host, "elf_info", json!({"path": path}));
    let info: Value = serde_json::from_str(&info).expect("elf_info JSON");
    let entry = info["entry"].as_str().expect("entry point");
    let entry = u64::from_str_radix(entry.trim_start_matches("0x"), 16).expect("entry hex");

    let (func, is_error) = call_tool(
        &mut host,
        "function_info",
        json!({"path": path, "address": entry}),
    );
    assert!(!is_error, "function_info failed: {func}");
    let func: Value = serde_json::from_str(&func).expect("function_info JSON");
    let start = u64::from_str_radix(
        func["start"]
            .as_str()
            .expect("start")
            .trim_start_matches("0x"),
        16,
    )
    .expect("start hex");
    let end = u64::from_str_radix(
        func["end"].as_str().expect("end").trim_start_matches("0x"),
        16,
    )
    .expect("end hex");
    assert!(
        start <= entry,
        "the function must start at or before the entry"
    );
    assert!(entry < end, "the entry must fall inside the function");
    assert_eq!(func["size"].as_u64(), Some(end - start));
    assert!(
        !func["name"].as_str().unwrap_or_default().is_empty(),
        "a function needs a name: {func}"
    );
    assert!(
        ["symbol", "eh_frame", "arm_exidx", "scan"]
            .contains(&func["source"].as_str().unwrap_or("")),
        "unknown size source: {func}"
    );

    // A symbol address is not an import, and the tool should say so rather
    // than pretend the name came from a relocation.
    let (symbols, _) = call_tool(
        &mut host,
        "list_symbols",
        json!({"path": path, "limit": 500, "filter": ""}),
    );
    let symbols: Value = serde_json::from_str(&symbols).expect("list_symbols JSON");
    let named = symbols["symbols"]
        .as_array()
        .expect("symbols array")
        .iter()
        .find(|sym| {
            sym["size"].as_u64().unwrap_or(0) > 0
                && sym["address"].as_str().unwrap_or("0x0") != "0x0"
        })
        .expect("at least one sized symbol in the test binary");
    let named_address = u64::from_str_radix(
        named["address"]
            .as_str()
            .expect("symbol address")
            .trim_start_matches("0x"),
        16,
    )
    .expect("symbol hex");

    let (resolved, is_error) = call_tool(
        &mut host,
        "resolve_import",
        json!({"path": path, "address": named_address}),
    );
    assert!(!is_error, "resolve_import failed: {resolved}");
    let resolved: Value = serde_json::from_str(&resolved).expect("resolve_import JSON");
    assert_ne!(
        resolved["kind"].as_str().unwrap_or_default(),
        "unknown",
        "a real symbol address must resolve: {resolved}"
    );

    // u64::MAX - 0xf is outside every segment of any real file, so this must
    // come back as a non-answer rather than a fabricated symbol.
    let (nothing, is_error) = call_tool(
        &mut host,
        "resolve_import",
        json!({"path": path, "address": 0xffff_ffff_ffff_fff0u64}),
    );
    assert!(
        !is_error,
        "an unmapped address is an answer, not an error: {nothing}"
    );
    let nothing: Value = serde_json::from_str(&nothing).expect("resolve_import JSON");
    assert_eq!(nothing["kind"], "unknown");
    assert!(nothing["hint"]
        .as_str()
        .unwrap_or_default()
        .contains("relocation"));
}

// ---- Hermes bytecode bundles -------------------------------------------------

fn hbc_fixture(name: &str) -> String {
    let path = format!(
        "{}/tests/fixtures/hermes/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    assert!(
        std::path::Path::new(&path).exists(),
        "missing fixture {path}"
    );
    path
}

#[test]
fn hermes_tools_read_a_bundle_and_point_elf_calls_at_them() {
    let path = hbc_fixture("jsx_cycle_v96.hbc");
    let mut host = Host::new();

    let (info, is_error) = call_tool(&mut host, "hbc_info", json!({"path": path}));
    assert!(!is_error, "hbc_info failed: {info}");
    let info: Value = serde_json::from_str(&info).expect("hbc_info JSON");
    assert_eq!(info["kind"], "hermes");
    assert_eq!(info["name"], "jsx_cycle_v96.hbc");
    assert_eq!(info["version"], 96);
    assert!(
        info["function_count"].as_u64().unwrap_or(0) > 0,
        "fixture reports no functions: {info}"
    );

    // The ELF tools used to fail with a bare parse error on these bytes; they
    // must name the HBC set so an agent changes tools instead of giving up.
    let (elf, is_error) = call_tool(&mut host, "elf_info", json!({"path": path}));
    assert!(is_error, "elf_info accepted a Hermes bundle: {elf}");
    assert!(
        elf.contains("hbc_info"),
        "elf_info should point at the HBC tools: {elf}"
    );

    let (page, is_error) = call_tool(
        &mut host,
        "hbc_functions",
        json!({"path": path, "limit": 3}),
    );
    assert!(!is_error, "hbc_functions failed: {page}");
    let page: Value = serde_json::from_str(&page).expect("hbc_functions JSON");
    assert_eq!(page["returned"], 3);
    assert_eq!(page["functions"][0]["id"], 0);
    let first = page["functions"][0]["name"]
        .as_str()
        .expect("function name")
        .to_string();
    assert!(!first.is_empty());

    let (filtered, is_error) = call_tool(
        &mut host,
        "hbc_functions",
        json!({"path": path, "filter": first.to_uppercase()}),
    );
    assert!(!is_error, "hbc_functions filter failed: {filtered}");
    let filtered: Value = serde_json::from_str(&filtered).expect("filtered JSON");
    assert!(
        filtered["functions"]
            .as_array()
            .expect("functions array")
            .iter()
            .any(|function| function["name"] == first.as_str()),
        "filter did not match {first}: {filtered}"
    );

    let (plain, is_error) = call_tool(&mut host, "hbc_disasm", json!({"path": path, "id": 0}));
    assert!(!is_error, "hbc_disasm failed: {plain}");
    let plain: Value = serde_json::from_str(&plain).expect("hbc_disasm JSON");
    assert!(
        !plain["rows"].as_array().expect("rows array").is_empty(),
        "no instruction rows: {plain}"
    );
    assert!(
        plain.get("hasm").is_none(),
        "hasm must be opt-in, it is the whole function body"
    );
    let (full, is_error) = call_tool(
        &mut host,
        "hbc_disasm",
        json!({"path": path, "id": 0, "hasm": true}),
    );
    assert!(!is_error, "hbc_disasm with hasm failed: {full}");
    let full: Value = serde_json::from_str(&full).expect("hbc_disasm JSON");
    assert!(
        full["hasm"]
            .as_str()
            .is_some_and(|text| text.lines().count() >= full["rows"].as_array().unwrap().len()),
        "HASM text does not cover the rows: {full}"
    );

    let (code, is_error) = call_tool(&mut host, "hbc_decompile", json!({"path": path, "id": 0}));
    assert!(!is_error, "hbc_decompile failed: {code}");
    let code: Value = serde_json::from_str(&code).expect("hbc_decompile JSON");
    let body = code["code"].as_str().expect("decompiled code");
    assert!(!body.trim().is_empty(), "empty decompilation");
    assert!(
        !body.starts_with("// Error"),
        "decompiler reported an error:\n{body}"
    );

    // Find a string the code actually loads, and follow it to its function.
    let (strings, is_error) = call_tool(
        &mut host,
        "hbc_strings",
        json!({"path": path, "limit": 200}),
    );
    assert!(!is_error, "hbc_strings failed: {strings}");
    let strings: Value = serde_json::from_str(&strings).expect("hbc_strings JSON");
    let mut referenced = None;
    for entry in strings["strings"].as_array().expect("strings array") {
        let id = entry["id"].as_u64().expect("string id");
        let (xrefs, is_error) = call_tool(
            &mut host,
            "hbc_string_xrefs",
            json!({"path": path, "id": id}),
        );
        assert!(!is_error, "hbc_string_xrefs failed: {xrefs}");
        let xrefs: Value = serde_json::from_str(&xrefs).expect("xrefs JSON");
        if xrefs["total"].as_u64().unwrap_or(0) > 0 {
            assert_eq!(xrefs["value"], entry["value"]);
            referenced = Some(xrefs);
            break;
        }
    }
    let referenced = referenced.expect("no string in the fixture is referenced by code");
    let xref = &referenced["xrefs"][0];
    assert!(
        xref["name"].as_str().is_some_and(|name| !name.is_empty()),
        "xref has no function name: {xref}"
    );

    let (calls, is_error) = call_tool(
        &mut host,
        "hbc_function_calls",
        json!({"path": path, "id": 0}),
    );
    assert!(!is_error, "hbc_function_calls failed: {calls}");
    let calls: Value = serde_json::from_str(&calls).expect("calls JSON");
    assert_eq!(calls["id"], 0);
    assert!(calls["callers"].is_array() && calls["closures"].is_array());

    // Ids that are not in the table are errors, not empty answers.
    let (missing, is_error) = call_tool(&mut host, "hbc_disasm", json!({"path": path, "id": 9999}));
    assert!(is_error, "an unknown function id was accepted: {missing}");
    let (no_string, is_error) = call_tool(
        &mut host,
        "hbc_string_xrefs",
        json!({"path": path, "id": 9999}),
    );
    assert!(is_error, "an unknown string id was accepted: {no_string}");
    assert!(no_string.contains("no string 9999"), "{no_string}");
}

#[test]
fn hermes_patch_and_save_keep_the_input_and_write_a_new_bundle() {
    let path = hbc_fixture("jsx_cycle_v96.hbc");
    let original = std::fs::read(&path).expect("fixture bytes");
    let mut host = Host::new();

    // The disassembly's own HASM round-trips: the server re-assembles the whole
    // body and re-parses the bundle before it accepts anything.
    let (disasm, is_error) = call_tool(
        &mut host,
        "hbc_disasm",
        json!({"path": path, "id": 0, "hasm": true}),
    );
    assert!(!is_error, "hbc_disasm failed: {disasm}");
    let disasm: Value = serde_json::from_str(&disasm).expect("disasm JSON");
    let hasm = disasm["hasm"].as_str().expect("hasm text").to_string();
    let (report, is_error) = call_tool(
        &mut host,
        "hbc_patch_function",
        json!({"path": path, "id": 0, "hasm": hasm}),
    );
    assert!(!is_error, "hbc_patch_function failed: {report}");
    let report: Value = serde_json::from_str(&report).expect("patch report");
    assert_eq!(report["patches"], 1);

    // Text that is not HASM is refused and leaves the session as it was.
    let (bad, is_error) = call_tool(
        &mut host,
        "hbc_patch_function",
        json!({"path": path, "id": 0, "hasm": "this is not hermes assembly"}),
    );
    assert!(is_error, "garbage HASM was accepted: {bad}");
    assert_eq!(
        host.bundle(&path).expect("bundle").summary().patches,
        1,
        "a rejected patch changed the session"
    );

    let (strings, is_error) =
        call_tool(&mut host, "hbc_strings", json!({"path": path, "limit": 1}));
    assert!(!is_error, "hbc_strings failed: {strings}");
    let strings: Value = serde_json::from_str(&strings).expect("strings JSON");
    let id = strings["strings"][0]["id"].as_u64().expect("string id");
    let replacement = "patched-by-the-mcp-test";
    let (report, is_error) = call_tool(
        &mut host,
        "hbc_patch_string",
        json!({"path": path, "id": id, "text": replacement}),
    );
    assert!(!is_error, "hbc_patch_string failed: {report}");
    let report: Value = serde_json::from_str(&report).expect("string report");
    assert_eq!(report["to"], replacement);
    assert_eq!(host.bundle(&path).expect("bundle").summary().patches, 2);

    // Save to a new file: the input keeps its bytes on disk, the copy carries
    // both patches and re-opens with the new string in its table.
    let out = std::env::temp_dir().join(format!("elftrace-hbc-save-{}.bundle", std::process::id()));
    let _ = std::fs::remove_file(&out);
    let (saved, is_error) = call_tool(
        &mut host,
        "hbc_save",
        json!({"path": path, "output": out.to_string_lossy()}),
    );
    assert!(!is_error, "hbc_save failed: {saved}");
    let saved: Value = serde_json::from_str(&saved).expect("save JSON");
    assert_eq!(saved["output"], out.to_string_lossy().as_ref());
    assert_eq!(saved["patches"], 2);
    assert_eq!(
        std::fs::read(&path).expect("input bytes"),
        original,
        "hbc_save wrote over the input"
    );
    let written = std::fs::read(&out).expect("saved bundle");
    assert_eq!(
        written,
        host.bundle(&path).expect("bundle").export(),
        "the saved file is not the patched session"
    );

    let reopened = elftrace::hermes::HermesBundle::open(written, "saved.bundle").expect("reopen");
    assert_eq!(
        reopened.summary().patches,
        0,
        "patches are baked into the bytes"
    );
    assert_eq!(
        reopened.strings(id as usize, 1, "").items[0].value,
        replacement
    );
    let _ = std::fs::remove_file(&out);

    // The input name cannot be used as an output name.
    let (refused, is_error) = call_tool(
        &mut host,
        "hbc_save",
        json!({"path": path, "output": "jsx_cycle_v96.hbc"}),
    );
    assert!(is_error, "hbc_save accepted the input name: {refused}");
    assert!(refused.contains("refusing to overwrite"), "{refused}");
}

/// `current_file` is process-wide state, so the two tests that change it take
/// this lock; without it one test's open file can answer the other's call.
static CURRENT_FILE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn hbc_tools_follow_the_open_bundle_without_a_path() {
    let _guard = CURRENT_FILE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let path = hbc_fixture("jsx_cycle_v96.hbc");
    let mut host = Host::new();
    mcp::set_current_file_named(Some(path.clone()), Some("jsx_cycle_v96.hbc".to_string()));

    let (current, is_error) = call_tool(&mut host, "current_file", json!({}));
    assert!(!is_error, "current_file failed: {current}");
    let current: Value = serde_json::from_str(&current).expect("current_file JSON");
    assert_eq!(current["kind"], "hermes", "{current}");
    assert_eq!(current["name"], "jsx_cycle_v96.hbc");

    let (info, is_error) = call_tool(&mut host, "hbc_info", json!({}));
    assert!(!is_error, "hbc_info without a path failed: {info}");
    let info: Value = serde_json::from_str(&info).expect("hbc_info JSON");
    assert_eq!(info["version"], 96);

    // An ELF on screen reports itself as one, and an HBC tool says why it
    // cannot read it instead of leaking a parser error.
    let elf = std::env::current_exe().expect("test binary path");
    mcp::set_current_file_named(Some(elf.to_string_lossy().into_owned()), None);
    let (current, _) = call_tool(&mut host, "current_file", json!({}));
    let current: Value = serde_json::from_str(&current).expect("current_file JSON");
    assert_eq!(current["kind"], "elf", "{current}");
    let (refused, is_error) = call_tool(&mut host, "hbc_info", json!({}));
    assert!(is_error, "hbc_info opened an ELF: {refused}");
    assert!(
        refused.contains("not a Hermes bytecode bundle"),
        "{refused}"
    );

    mcp::set_current_file(None);
    let (closed, _) = call_tool(&mut host, "current_file", json!({}));
    let closed: Value = serde_json::from_str(&closed).expect("current_file JSON");
    assert_eq!(closed["open"], false);
    assert!(closed["kind"].is_null(), "{closed}");
}

// ---- Emulation read-back -----------------------------------------------------

#[test]
fn emulate_function_reads_back_any_guest_address() {
    let fixture = format!(
        "{}/tests/fixtures/emu_sample.so",
        env!("CARGO_MANIFEST_DIR")
    );
    let ctx = elftrace::elf_parser::ElfContext::open(&fixture).expect("fixture parses");
    let symbol = |name: &str| {
        ctx.syms_map
            .values()
            .find(|sym| sym.sym == name)
            .map(|sym| sym.value)
            .unwrap_or_else(|| panic!("fixture exports {name}"))
    };
    let scratch = symbol("emu_scratch");
    let function = symbol("emu_fill_scratch");

    let mut host = Host::new();
    let arguments = json!({
        "path": fixture,
        "address": format!("0x{function:x}"),
        "output_from": {"address": format!("0x{scratch:x}"), "len": 6},
    });
    let (text, is_error) = call_tool(&mut host, "emulate_function", arguments);
    assert!(!is_error, "emulate_function failed: {text}");
    let report: Value = serde_json::from_str(&text).expect("emulation JSON");
    assert_eq!(report["output_text"], "ABCDE", "{text}");
    assert_eq!(
        report["output_address"], report["return_value_hex"],
        "the image-relative address resolves to the block the function returned: {text}"
    );

    // The same bytes land in a file when output_out names one, and the reply
    // then carries the hash instead of the hex.
    let target = std::env::temp_dir().join("elftrace-output-from.txt");
    let _ = std::fs::remove_file(&target);
    let arguments = json!({
        "path": fixture,
        "address": format!("0x{function:x}"),
        "output_from": {"address": format!("0x{scratch:x}"), "len": 6},
        "output_out": target.to_string_lossy(),
    });
    let (text, is_error) = call_tool(&mut host, "emulate_function", arguments);
    assert!(!is_error, "emulate_function with output_out failed: {text}");
    let report: Value = serde_json::from_str(&text).expect("emulation JSON");
    assert_eq!(report["output_bytes"], 6, "{text}");
    assert_eq!(report["output"], Value::Null, "{text}");
    assert_eq!(
        std::fs::read(&target).expect("output file written"),
        b"ABCDE\0"
    );
    let digest = {
        // SHA-256 of "ABCDE\0".
        "777c88f8fbae983e8bf31ca6fd120b3c525cf59a2585bfa171287475834c6f82"
    };
    assert_eq!(report["output_sha256"], digest);
    let _ = std::fs::remove_file(&target);

    // Both read-back modes at once is ambiguous, not silently one of them.
    let arguments = json!({
        "path": fixture,
        "address": format!("0x{function:x}"),
        "input_bytes": "0000",
        "output_len": 2,
        "output_from": {"address": format!("0x{scratch:x}"), "len": 2},
    });
    let (text, is_error) = call_tool(&mut host, "emulate_function", arguments);
    assert!(is_error, "ambiguous read-back was accepted: {text}");
    assert!(text.contains("not both"), "{text}");
}

#[test]
fn help_names_the_write_tools() {
    let output = Command::new(env!("CARGO_BIN_EXE_elftrace-mcp"))
        .arg("--help")
        .output()
        .expect("run elftrace-mcp --help");
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    for name in ["patch", "save", "hbc_save"] {
        assert!(text.contains(name), "--help must mention {name}: {text}");
    }
    assert!(
        !text.contains("read-only static analysis"),
        "--help must not claim the server is read-only: {text}"
    );
}

#[test]
fn tool_names_cover_every_advertised_tool() {
    let mut host = Host::new();
    rpc(
        &mut host,
        json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "test", "version": "0"}},
        }),
    );
    let response = rpc(
        &mut host,
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
    );
    let advertised: Vec<&str> = response["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|t| t["name"].as_str().expect("tool name"))
        .collect();
    assert_eq!(advertised.len(), mcp::TOOL_NAMES.len());
    for name in &advertised {
        assert!(
            mcp::TOOL_NAMES.contains(name),
            "tools/list serves {name} which --help does not advertise"
        );
    }
}

#[test]
fn undefined_imports_are_flagged_and_refuse_disassembly() {
    let elf = std::env::current_exe().expect("test binary path");
    let path = elf.to_string_lossy().into_owned();
    let mut host = Host::new();

    let (listed, is_error) = call_tool(&mut host, "list_symbols", json!({"path": path}));
    assert!(!is_error, "list_symbols failed: {listed}");
    let listed: Value = serde_json::from_str(&listed).expect("list_symbols JSON");
    let symbols = listed["symbols"].as_array().expect("symbols array");
    let undefined = symbols
        .iter()
        .find(|sym| sym["defined"] == json!(false) && sym["address"] == json!("0x0"))
        .expect("a dynamically linked ELF has undefined imports")
        .clone();
    assert!(
        undefined["name"].as_str().is_some_and(|n| !n.is_empty()),
        "an undefined import still carries its name: {undefined}"
    );
    let name = undefined["name"].as_str().unwrap().to_string();

    // Picking one must be refused with the explanation, not disassembled at 0x0.
    let (dis, is_error) = call_tool(
        &mut host,
        "disassemble",
        json!({"path": path, "address": "0x0"}),
    );
    assert!(is_error, "disassemble at 0x0 must fail: {dis}");
    assert!(
        dis.contains(&name) || dis.contains("undefined import"),
        "the refusal should name the import or say why: {dis}"
    );

    let (dec, is_error) = call_tool(
        &mut host,
        "decompile",
        json!({"path": path, "address": "0x0"}),
    );
    assert!(is_error, "decompile at 0x0 must fail: {dec}");
}

#[test]
fn list_patches_shows_each_patch_own_timeline_and_skips_noops() {
    let elf = std::env::current_exe().expect("test binary path");
    let path = elf.to_string_lossy().into_owned();
    let mut host = Host::new();

    let (info, _) = call_tool(&mut host, "elf_info", json!({"path": path}));
    let info: Value = serde_json::from_str(&info).expect("elf_info JSON");
    let entry = info["entry"].as_str().expect("entry point");
    let entry = u64::from_str_radix(entry.trim_start_matches("0x"), 16).expect("entry hex");

    let (_, is_error) = call_tool(
        &mut host,
        "patch",
        json!({"path": path, "address": entry, "bytes": "1e ff 2f d1"}),
    );
    assert!(!is_error, "first patch refused");

    // Second patch, same address, different bytes: its row must show the
    // first patch's bytes as its "original", not whatever sits in the buffer.
    let (_, is_error) = call_tool(
        &mut host,
        "patch",
        json!({"path": path, "address": entry, "bytes": "c0 03 5f d6"}),
    );
    assert!(!is_error, "second patch refused");

    // A no-op write of the current bytes must record nothing.
    let (_, is_error) = call_tool(
        &mut host,
        "patch",
        json!({"path": path, "address": entry, "bytes": "c0 03 5f d6"}),
    );
    assert!(!is_error, "no-op patch refused");

    let (listing, is_error) = call_tool(&mut host, "list_patches", json!({"path": path}));
    assert!(!is_error, "list_patches failed: {listing}");
    let listing: Value = serde_json::from_str(&listing).expect("list_patches JSON");
    assert_eq!(
        listing["count"], 2,
        "the no-op must not add a row: {listing}"
    );
    let rows = listing["patches"].as_array().expect("patches array");
    // Rows are numbered newest-first: patch 1 is the top of the undo stack.
    let newest = rows.iter().find(|r| r["patch"] == 1).expect("patch 1 row");
    let oldest = rows.iter().find(|r| r["patch"] == 2).expect("patch 2 row");
    assert_eq!(
        oldest["patched"].as_str().unwrap_or_default(),
        "1e ff 2f d1",
        "the older patch keeps its own patched bytes"
    );
    assert_eq!(
        newest["original"].as_str().unwrap_or_default(),
        "1e ff 2f d1",
        "the newer patch reads its original from its own entry, not the buffer"
    );
    assert_eq!(
        newest["patched"].as_str().unwrap_or_default(),
        "c0 03 5f d6",
        "the newer patch keeps its own patched bytes even though the buffer matches"
    );
}

#[test]
fn trace_value_errors_are_call_errors_not_soft_results() {
    let elf = std::env::current_exe().expect("test binary path");
    let path = elf.to_string_lossy().into_owned();
    let mut host = Host::new();

    let (_, is_error) = call_tool(
        &mut host,
        "trace_value",
        json!({"path": path, "address": "0x0", "target": "x0"}),
    );
    assert!(
        is_error,
        "trace_value on a refused address must report isError like the other tools"
    );
}

#[test]
fn tool_path_arguments_reject_parent_traversal() {
    let mut host = Host::new();

    let fixture = format!(
        "{}/tests/fixtures/emu_sample.so",
        env!("CARGO_MANIFEST_DIR")
    );
    let ctx = elftrace::elf_parser::ElfContext::open(&fixture).expect("fixture parses");
    let scratch = ctx
        .syms_map
        .values()
        .find(|sym| sym.sym == "emu_scratch")
        .map(|sym| sym.value)
        .expect("fixture exports emu_scratch");
    let function = ctx
        .syms_map
        .values()
        .find(|sym| sym.sym == "emu_fill_scratch")
        .map(|sym| sym.value)
        .expect("fixture exports emu_fill_scratch");
    let (text, is_error) = call_tool(
        &mut host,
        "emulate_function",
        json!({
            "path": fixture,
            "address": format!("0x{function:x}"),
            "output_from": {"address": format!("0x{scratch:x}"), "len": 6},
            "output_out": "../escaped.bin",
        }),
    );
    assert!(
        is_error,
        "emulate_function must refuse output_out traversal, got: {text}"
    );
    assert!(text.contains("outside"), "{text}");
    assert!(
        !std::path::Path::new("../escaped.bin").exists(),
        "output_out must not write outside the working directory"
    );

    let (text, is_error) = call_tool(
        &mut host,
        "run_plugin",
        json!({"path": self_exe(), "plugin": "../plugin.json"}),
    );
    assert!(
        is_error,
        "run_plugin must refuse plugin path traversal, got: {text}"
    );
    assert!(text.contains("outside"), "{text}");

    let (text, is_error) = call_tool(&mut host, "list_plugins", json!({"dir": "../plugins"}));
    assert!(
        is_error,
        "list_plugins must refuse dir traversal, got: {text}"
    );
    assert!(text.contains("outside"), "{text}");

    let (text, is_error) = call_tool(
        &mut host,
        "build_signatures",
        json!({"reference": "../signatures.json"}),
    );
    assert!(
        is_error,
        "build_signatures must refuse reference traversal, got: {text}"
    );
    assert!(text.contains("outside"), "{text}");
}

#[test]
fn http_cors_echoes_only_local_origin_and_rejects_foreign_host() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test port");
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let _ = mcp::serve_http_listener(listener);
    });

    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {},
    })
    .to_string();

    let response = post_with_origin(address, "/mcp", &body, "http://127.0.0.1:3000");
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(
        response.contains("Access-Control-Allow-Origin: http://127.0.0.1:3000"),
        "{response}"
    );
    assert!(
        !response.contains("Access-Control-Allow-Origin: *"),
        "{response}"
    );

    let response = post_with_origin(address, "/mcp", &body, "http://192.168.1.5.evil.example");
    assert!(
        response.starts_with("HTTP/1.1 403"),
        "malformed LAN-prefixed origin must be refused: {response}"
    );

    let mut stream = TcpStream::connect(address).expect("connect");
    let request = format!(
        "POST /mcp HTTP/1.1\r\nHost: evil.example:{}\r\nOrigin: http://192.168.1.5\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        address.port(),
        body.len()
    );
    stream.write_all(request.as_bytes()).expect("write request");
    stream.flush().unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read response");
    assert!(
        response.starts_with("HTTP/1.1 403"),
        "foreign Host with a LAN origin must be refused: {response}"
    );
}

// ---- Cross-layer string reference -------------------------------------------

/// Minimal stored-only zip writer, enough for `apk::open` to read the central
/// directory back.
fn zip_of(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut body = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let offset = body.len() as u32;
        let name_len = name.len() as u16;
        let size = data.len() as u32;
        body.extend_from_slice(&0x04034b50u32.to_le_bytes());
        for _ in 0..4 {
            body.extend_from_slice(&0u16.to_le_bytes()); // version, flags, method, time
        }
        body.extend_from_slice(&0u16.to_le_bytes()); // date
        body.extend_from_slice(&0u32.to_le_bytes()); // crc32 (unchecked)
        body.extend_from_slice(&size.to_le_bytes());
        body.extend_from_slice(&size.to_le_bytes());
        body.extend_from_slice(&name_len.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes()); // extra len
        body.extend_from_slice(name.as_bytes());
        body.extend_from_slice(data);

        central.extend_from_slice(&0x02014b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        for _ in 0..4 {
            central.extend_from_slice(&0u16.to_le_bytes());
        }
        central.extend_from_slice(&0u32.to_le_bytes()); // crc32
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&name_len.to_le_bytes());
        for _ in 0..4 {
            central.extend_from_slice(&0u16.to_le_bytes()); // extra, comment, disk, internal
        }
        central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_offset = body.len() as u32;
    let cd_size = central.len() as u32;
    body.extend_from_slice(&central);
    body.extend_from_slice(&0x06054b50u32.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    body.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    body.extend_from_slice(&cd_size.to_le_bytes());
    body.extend_from_slice(&cd_offset.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body
}

#[test]
fn cross_strings_reads_both_layers_of_a_package() {
    let fixture = |name: &str| {
        std::fs::read(format!(
            "{}/tests/fixtures/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap_or_else(|e| panic!("read {name}: {e}"))
    };
    let apk = zip_of(&[
        ("classes.dex", fixture("sample.dex")),
        ("lib/arm64-v8a/libjni_sample.so", fixture("jni_sample.so")),
    ]);
    let path =
        std::env::temp_dir().join(format!("elftrace-cross-strings-{}.apk", std::process::id()));
    std::fs::write(&path, &apk).expect("write apk");
    let path = path.to_string_lossy().into_owned();

    let mut host = Host::new();
    let (report, is_error) = call_tool(&mut host, "cross_strings", json!({"path": path}));
    assert!(!is_error, "cross_strings failed: {report}");
    let report: Value = serde_json::from_str(&report).expect("cross_strings JSON");

    assert!(
        report["dex_strings"].as_u64().unwrap_or(0) > 0,
        "the DEX fixture carries literals: {report}"
    );
    assert!(
        report["native_strings"].as_u64().unwrap_or(0) > 0,
        "the library carries strings: {report}"
    );
    let rows = report["strings"].as_array().expect("strings array").len();
    assert_eq!(
        report["returned"].as_u64().unwrap_or(99),
        rows as u64,
        "returned must match the rows it sent"
    );

    // The shape filter is applied to the literal, so a kind nothing matches
    // returns no rows rather than the whole list.
    let (filtered, is_error) = call_tool(
        &mut host,
        "cross_strings",
        json!({"path": path, "kinds": ["ipv4"], "limit": 5}),
    );
    assert!(!is_error, "filtered cross_strings failed: {filtered}");
    let filtered: Value = serde_json::from_str(&filtered).expect("cross_strings JSON");
    assert!(
        filtered["strings"]
            .as_array()
            .expect("strings array")
            .iter()
            .all(|row| row["kind"] == "ipv4"),
        "every row must have the requested shape: {filtered}"
    );

    let _ = std::fs::remove_file(&path);
}
