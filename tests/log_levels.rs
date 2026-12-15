//! The log line for a body the agent cannot read: `warn` when the body is
//! refused, `info` when `fail-open` lets it through.
//!
//! In a file of its own, with one test, so that no other test logs into the
//! captured output.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use std::collections::HashMap;
use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use tracing_subscriber::fmt::MakeWriter;
use zentinel_agent_ai_gateway::{AiGatewayAgent, AiGatewayConfig};
use zentinel_agent_protocol::v2::AgentHandlerV2;
use zentinel_agent_protocol::{
    Decision, RequestBodyChunkEvent, RequestHeadersEvent, RequestMetadata,
};

const NOT_AI_REQUEST: &str = "Request body is not a recognized AI request format";
const NOT_BASE64: &str = "Request body chunk is not valid base64";

/// Log output, shared with the subscriber.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Captured {
    /// The levels of the lines that hold `message`, and empties the output.
    fn take_levels(&self, message: &str) -> Vec<String> {
        let bytes = std::mem::take(&mut *self.0.lock().unwrap());
        String::from_utf8(bytes)
            .unwrap()
            .lines()
            .filter(|line| line.contains(message))
            .map(|line| line.split_whitespace().next().unwrap_or("").to_string())
            .collect()
    }
}

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Captured {
    type Writer = Captured;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

fn headers_event(correlation_id: &str) -> RequestHeadersEvent {
    RequestHeadersEvent {
        metadata: RequestMetadata {
            correlation_id: correlation_id.to_string(),
            request_id: format!("req-{correlation_id}"),
            client_ip: "127.0.0.1".to_string(),
            client_port: 12345,
            server_name: None,
            protocol: "HTTP/1.1".to_string(),
            tls_version: None,
            tls_cipher: None,
            route_id: None,
            upstream_id: None,
            timestamp: "2026-01-01T00:00:00Z".to_string(),
            traceparent: None,
        },
        method: "POST".to_string(),
        uri: "/v1/chat/completions".to_string(),
        headers: HashMap::new(),
    }
}

/// Sends one request whose only chunk carries `data` as it is (base64 or
/// not), and returns whether the agent refused it.
async fn refused(agent: &AiGatewayAgent, correlation_id: &str, data: String) -> bool {
    agent
        .on_request_headers(headers_event(correlation_id))
        .await;
    let response = agent
        .on_request_body_chunk(RequestBodyChunkEvent {
            correlation_id: correlation_id.to_string(),
            bytes_received: data.len(),
            data,
            is_last: true,
            total_size: None,
            chunk_index: 0,
        })
        .await;
    matches!(response.decision, Decision::Block { .. })
}

#[test]
fn unreadable_body_is_logged_at_warn_when_refused_and_at_info_when_let_through() {
    let captured = Captured::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(captured.clone())
        .with_ansi(false)
        .without_time()
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    tracing::subscriber::with_default(subscriber, || {
        runtime.block_on(async {
            for (fail_open, level) in [(false, "WARN"), (true, "INFO")] {
                let agent = AiGatewayAgent::new(AiGatewayConfig {
                    fail_open,
                    ..Default::default()
                });
                let cases = [
                    ("not JSON", BASE64.encode("not json"), NOT_AI_REQUEST),
                    ("not base64", "%%% not base64 %%%".to_string(), NOT_BASE64),
                ];
                for (what, data, message) in cases {
                    let refused = refused(&agent, &format!("{what}-{fail_open}"), data).await;
                    assert_eq!(refused, !fail_open, "{what}, fail-open {fail_open}");
                    assert_eq!(
                        captured.take_levels(message),
                        vec![level.to_string()],
                        "{what}, fail-open {fail_open}: one line, at {level}"
                    );
                }
            }
        });
    });
}
