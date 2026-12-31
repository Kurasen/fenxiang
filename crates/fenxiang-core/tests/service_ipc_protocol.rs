mod common;

use common::TempDir;
use fenxiang_core::ipc::{
    ServiceIpcClient, ServiceIpcDescriptor, ServiceIpcModes, ServiceIpcRequest, ServiceIpcResponse,
    ServiceIpcServer, ServiceSendSummary, ServiceStatusSnapshot,
};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::time::Duration;

const CLIENT_TIMEOUT_MS: i32 = 5_000;

fn handle(request: &ServiceIpcRequest) -> ServiceIpcResponse {
    match request.command.as_str() {
        "status" => ServiceIpcResponse {
            ok: true,
            status: Some(ServiceStatusSnapshot {
                running: true,
                status_text: "ipc-roundtrip".to_string(),
                save_directory: "save".to_string(),
                device_name: "device".to_string(),
                ..Default::default()
            }),
            ..Default::default()
        },
        "enqueue_send" => ServiceIpcResponse {
            ok: true,
            send_result: Some(ServiceSendSummary {
                file_count: request.files.as_ref().map(|f| f.len() as i32).unwrap_or(0),
                ..Default::default()
            }),
            ..Default::default()
        },
        "reload" => ServiceIpcResponse {
            ok: true,
            ..Default::default()
        },
        _ => ServiceIpcResponse::failure("unknown_command"),
    }
}

fn send(ipc_path: &str, mut request: ServiceIpcRequest) -> Option<ServiceIpcResponse> {
    ServiceIpcClient::try_send(ipc_path, &mut request, CLIENT_TIMEOUT_MS)
}

#[test]
fn service_ipc_loopback_roundtrip_status_enqueue_send_reload() {
    let temp = TempDir::new();
    let ipc_path = temp.combine(&["ipc.json"]);
    let server =
        ServiceIpcServer::new(&ipc_path, handle, Some(ServiceIpcModes::SERVICE)).unwrap();
    let descriptor = ServiceIpcClient::read_descriptor(&ipc_path).expect("descriptor readable");
    assert_eq!(server.port(), descriptor.port);
    assert_eq!(ServiceIpcModes::SERVICE, descriptor.mode);
    assert_eq!(std::process::id() as i32, descriptor.pid);
    let status = send(
        &ipc_path,
        ServiceIpcRequest {
            command: "status".to_string(),
            ..Default::default()
        },
    )
    .expect("status response");
    assert!(status.ok);
    let snapshot = status.status.expect("status snapshot");
    assert!(snapshot.running);
    assert_eq!("ipc-roundtrip", snapshot.status_text);
    let enqueue = send(
        &ipc_path,
        ServiceIpcRequest {
            command: "enqueue_send".to_string(),
            files: Some(vec![temp.combine(&["sample.txt"])]),
            ..Default::default()
        },
    )
    .expect("enqueue response");
    assert!(enqueue.ok);
    assert_eq!(1, enqueue.send_result.map(|s| s.file_count).unwrap_or(-1));
    let reload = send(
        &ipc_path,
        ServiceIpcRequest {
            command: "reload".to_string(),
            ..Default::default()
        },
    )
    .expect("reload response");
    assert!(reload.ok);
}

#[test]
fn service_ipc_invalid_token_is_rejected() {
    let temp = TempDir::new();
    let ipc_path = temp.combine(&["ipc.json"]);
    let _server =
        ServiceIpcServer::new(&ipc_path, handle, Some(ServiceIpcModes::SERVICE)).unwrap();
    let descriptor = ServiceIpcClient::read_descriptor(&ipc_path).expect("descriptor");

    let mut client = TcpStream::connect(("127.0.0.1", descriptor.port as u16)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_millis(CLIENT_TIMEOUT_MS as u64)))
        .unwrap();
    let zero_token = "0".repeat(32);
    let line = format!("{{\"token\":\"{}\",\"command\":\"status\"}}\n", zero_token);
    client.write_all(line.as_bytes()).unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();

    let mut reader = BufReader::new(client);
    let mut response_line = String::new();
    let n = reader.read_line(&mut response_line).unwrap();
    assert!(n > 0);
    let response: ServiceIpcResponse = serde_json::from_str(response_line.trim()).unwrap();
    assert!(!response.ok);
    assert_eq!(Some("invalid_token".to_string()), response.error);
}

#[test]
fn service_ipc_missing_or_stale_descriptor_returns_null() {
    let temp = TempDir::new();
    let ipc_path = temp.combine(&["ipc.json"]);
    assert!(ServiceIpcClient::read_descriptor(&ipc_path).is_none());
    assert!(send(
        &ipc_path,
        ServiceIpcRequest {
            command: "status".to_string(),
            ..Default::default()
        }
    )
    .is_none());

    fs::write(&ipc_path, "{\"port\":1234,").unwrap();
    assert!(ServiceIpcClient::read_descriptor(&ipc_path).is_none());
    assert!(send(
        &ipc_path,
        ServiceIpcRequest {
            command: "status".to_string(),
            ..Default::default()
        }
    )
    .is_none());

    let probe = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let closed_port = probe.local_addr().unwrap().port() as i32;
    drop(probe);

    let descriptor = ServiceIpcDescriptor {
        port: closed_port,
        token: "a".repeat(32),
        pid: 1,
        mode: ServiceIpcModes::SERVICE.to_string(),
    };
    fs::write(&ipc_path, serde_json::to_string(&descriptor).unwrap()).unwrap();
    assert!(ServiceIpcClient::read_descriptor(&ipc_path).is_some());
    assert!(send(
        &ipc_path,
        ServiceIpcRequest {
            command: "status".to_string(),
            ..Default::default()
        }
    )
    .is_none());
}

#[test]
fn service_ipc_dispose_removes_owned_descriptor() {
    let temp = TempDir::new();
    let ipc_path = temp.combine(&["ipc.json"]);
    let mut server =
        ServiceIpcServer::new(&ipc_path, handle, Some(ServiceIpcModes::SERVICE)).unwrap();
    assert!(std::path::Path::new(&ipc_path).exists());
    server.dispose();
    assert!(!std::path::Path::new(&ipc_path).exists());
    server.dispose();
    let _ = server.port();
}
