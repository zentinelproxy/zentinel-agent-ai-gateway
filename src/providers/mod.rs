//! AI provider detection and request parsing.

pub mod anthropic;
pub mod openai;
pub mod schema;

use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashMap;

/// Detected AI provider
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AiProvider {
    OpenAI,
    Anthropic,
    Azure,
    #[default]
    Unknown,
}

impl AiProvider {
    /// Get the provider name as a string
    pub fn as_str(&self) -> &'static str {
        match self {
            AiProvider::OpenAI => "openai",
            AiProvider::Anthropic => "anthropic",
            AiProvider::Azure => "azure",
            AiProvider::Unknown => "unknown",
        }
    }
}

/// A message in a conversation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub role: String,
    pub content: String,
}

/// Parsed AI request
#[derive(Debug, Clone)]
pub struct AiRequest {
    pub provider: AiProvider,
    pub model: Option<String>,
    pub messages: Vec<Message>,
    pub max_tokens: Option<u32>,
    pub system_prompt: Option<String>,
}

impl AiRequest {
    /// Get all text content from the request for scanning
    pub fn all_content(&self) -> Vec<&str> {
        let mut content: Vec<&str> = self.messages.iter().map(|m| m.content.as_str()).collect();
        if let Some(ref sys) = self.system_prompt {
            content.push(sys.as_str());
        }
        content
    }

    /// Estimate token count (rough approximation)
    pub fn estimate_tokens(&self) -> u32 {
        let total_chars: usize = self
            .messages
            .iter()
            .map(|m| m.content.len() + m.role.len())
            .sum();

        let system_chars = self.system_prompt.as_ref().map(|s| s.len()).unwrap_or(0);

        // Rough estimate: ~4 characters per token for English
        ((total_chars + system_chars) as f32 / 4.0).ceil() as u32
    }
}

/// Detect provider from request path and headers
pub fn detect_provider(path: &str, headers: &HashMap<String, Vec<String>>) -> AiProvider {
    // Check path patterns
    if path.contains("/openai/deployments/") {
        return AiProvider::Azure;
    }

    if path.starts_with("/v1/chat/completions")
        || path.starts_with("/v1/completions")
        || path.starts_with("/v1/responses")
        || path.starts_with("/v1/embeddings")
    {
        // Could be OpenAI or Anthropic - check headers
        if headers.contains_key("anthropic-version") || headers.contains_key("x-api-key") {
            // Check if it looks like Anthropic path
            if path.starts_with("/v1/messages") || path.starts_with("/v1/complete") {
                return AiProvider::Anthropic;
            }
        }

        // Check for OpenAI-style auth
        if let Some(auth) = headers.get("authorization") {
            if auth.iter().any(|v| v.starts_with("Bearer sk-")) {
                return AiProvider::OpenAI;
            }
        }

        // Default to OpenAI for these paths
        return AiProvider::OpenAI;
    }

    if path.starts_with("/v1/messages") || path.starts_with("/v1/complete") {
        return AiProvider::Anthropic;
    }

    AiProvider::Unknown
}

/// Read a token limit as the request schemas define it: an integer of at
/// least 1, with no upper bound. A value above `u32::MAX` is kept as
/// `u32::MAX`, so it is still compared with `max-tokens-per-request`. `0` is
/// read as it always was. A value below zero, or with a fractional part, is
/// not a limit: `None`.
fn max_tokens_from_number(number: &serde_json::Number) -> Option<u32> {
    if let Some(n) = number.as_u64() {
        return Some(u32::try_from(n).unwrap_or(u32::MAX));
    }

    // The schema also accepts an integer written with a fraction, as `1024.0`
    match number.as_f64() {
        Some(f) if f >= 0.0 && f.fract() == 0.0 => Some(f as u32),
        _ => None,
    }
}

/// Read `max_tokens` (see [`max_tokens_from_number`]). A value that is not a
/// limit makes the whole body unreadable.
fn deserialize_max_tokens<'de, D>(deserializer: D) -> Result<Option<u32>, D::Error>
where
    D: Deserializer<'de>,
{
    let Some(number) = Option::<serde_json::Number>::deserialize(deserializer)? else {
        return Ok(None);
    };

    max_tokens_from_number(&number)
        .map(Some)
        .ok_or_else(|| serde::de::Error::custom("max_tokens must be a non-negative integer"))
}

/// Read a field the schemas do not constrain, such as `prompt` next to
/// `messages`: a value of another shape is read as absent instead of making
/// the whole body unreadable.
fn deserialize_or_absent<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(serde_json::from_value(value).ok())
}

/// Parse request body based on detected provider
pub fn parse_request(provider: AiProvider, body: &str) -> Option<AiRequest> {
    match provider {
        AiProvider::OpenAI | AiProvider::Azure => openai::parse_request(body),
        AiProvider::Anthropic => anthropic::parse_request(body),
        AiProvider::Unknown => {
            // Try OpenAI format first, then Anthropic
            openai::parse_request(body).or_else(|| anthropic::parse_request(body))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_openai() {
        let headers = HashMap::new();
        assert_eq!(
            detect_provider("/v1/chat/completions", &headers),
            AiProvider::OpenAI
        );
    }

    #[test]
    fn test_detect_anthropic() {
        let headers = HashMap::new();
        assert_eq!(
            detect_provider("/v1/messages", &headers),
            AiProvider::Anthropic
        );
    }

    #[test]
    fn test_detect_openai_responses_and_embeddings() {
        let headers = HashMap::new();
        for path in ["/v1/responses", "/v1/embeddings"] {
            assert_eq!(
                detect_provider(path, &headers),
                AiProvider::OpenAI,
                "path: {path}"
            );
        }
    }

    #[test]
    fn test_detect_azure_embeddings_deployment() {
        let headers = HashMap::new();
        assert_eq!(
            detect_provider("/openai/deployments/embed/embeddings", &headers),
            AiProvider::Azure
        );
    }

    #[test]
    fn test_detect_azure() {
        let headers = HashMap::new();
        assert_eq!(
            detect_provider("/openai/deployments/gpt-4/chat/completions", &headers),
            AiProvider::Azure
        );
    }

    /// A body of each accepted shape is read.
    #[test]
    fn test_parser_reads_a_body_of_each_shape_the_schema_accepts() {
        let bodies = [
            (
                AiProvider::OpenAI,
                r#"{"model": "gpt-4", "messages": [{"role": "user", "content": "Hello"}]}"#,
            ),
            (
                AiProvider::OpenAI,
                r#"{"model": "gpt-4", "messages": [
                    {"role": "user", "content": "Hello"},
                    {"role": "assistant", "content": null, "tool_calls": [{"id": "call_1"}]}
                ]}"#,
            ),
            (
                AiProvider::OpenAI,
                r#"{"model": "gpt-4", "messages": [
                    {"role": "user", "content": "Hello"},
                    {"role": "assistant", "tool_calls": [{"id": "call_1"}]},
                    {"role": "tool", "tool_call_id": "call_1", "content": "Sunny"}
                ]}"#,
            ),
            (
                AiProvider::Azure,
                r#"{"model": "gpt-4", "messages": [
                    {"role": "assistant", "tool_calls": [{"id": "call_1"}]}
                ]}"#,
            ),
            (
                AiProvider::Unknown,
                r#"{"model": "gpt-4", "messages": [
                    {"role": "assistant", "tool_calls": [{"id": "call_1"}]}
                ]}"#,
            ),
            (
                AiProvider::Azure,
                r#"{"model": "gpt-4", "messages": [{"role": "assistant", "content": null}]}"#,
            ),
            (
                AiProvider::Unknown,
                r#"{"model": "gpt-4", "messages": [{"role": "assistant", "content": null}]}"#,
            ),
            (
                AiProvider::OpenAI,
                r#"{"model": "gpt-4", "messages": [{"role": "user", "content": "Hi"}], "prompt": 5}"#,
            ),
            (
                AiProvider::Unknown,
                r#"{"model": "gpt-4", "messages": [{"role": "user", "content": "Hi"}], "prompt": [5]}"#,
            ),
            (
                AiProvider::OpenAI,
                r#"{"model": "gpt-3.5-turbo-instruct", "prompt": "Say hello"}"#,
            ),
            (
                AiProvider::OpenAI,
                r#"{"model": "gpt-3.5-turbo-instruct", "prompt": ["Say hello", "Say goodbye"]}"#,
            ),
            (
                AiProvider::OpenAI,
                r#"{"model": "gpt-3.5-turbo-instruct", "prompt": []}"#,
            ),
            (
                AiProvider::Unknown,
                r#"{"model": "gpt-3.5-turbo-instruct", "prompt": ["Say hello"]}"#,
            ),
            (
                AiProvider::OpenAI,
                r#"{"model": "gpt-4", "messages": [{"role": "user", "content": "Hi"}], "max_tokens": 5000000000}"#,
            ),
            (
                AiProvider::OpenAI,
                r#"{"model": "gpt-4", "messages": [{"role": "user", "content": "Hi"}], "max_tokens": 100.0}"#,
            ),
            (
                AiProvider::OpenAI,
                r#"{"model": "gpt-4o", "input": "Hello"}"#,
            ),
            (
                AiProvider::OpenAI,
                r#"{"model": "gpt-4o", "instructions": "Be brief.", "input": "Hello",
                    "max_output_tokens": 100}"#,
            ),
            (
                AiProvider::OpenAI,
                r#"{"model": "gpt-4o", "instructions": null, "input": "Hello",
                    "max_output_tokens": null}"#,
            ),
            (
                AiProvider::OpenAI,
                r#"{"model": "gpt-4o", "input": [
                    {"role": "developer", "content": "Be brief."},
                    {"role": "user", "content": "Hello"},
                    {"type": "message", "role": "user", "content": [
                        {"type": "input_text", "text": "Hello"},
                        {"type": "input_image", "image_url": "http://example.com/a.png"}
                    ]},
                    {"type": "function_call", "call_id": "call_1", "name": "f", "arguments": "{}"},
                    {"type": "function_call_output", "call_id": "call_1", "output": "Sunny"},
                    {"type": "reasoning", "id": "rs_1", "summary": []}
                ]}"#,
            ),
            (
                AiProvider::OpenAI,
                r#"{"model": "gpt-4o", "input": [
                    {"type": "message", "content": "No role."},
                    {"role": "user", "content": [{"text": "No part type."}, {"type": "text", "text": "Chat part."}]},
                    {"type": "function_call_output", "role": "user", "call_id": "call_1",
                     "content": "Both.", "output": "Both."},
                    {"type": "shell_call_output", "call_id": "call_2", "output": [
                        {"stdout": "out", "stderr": "err", "outcome": {"type": "exit", "exit_code": 0}}
                    ]},
                    {"type": "function_call_output", "call_id": "call_3", "output": [
                        {"type": "input_text", "text": "Text."}, {"type": "input_image"}
                    ]},
                    {"type": "custom_tool_call", "call_id": "call_4", "name": "g", "input": "text"},
                    {"type": "code_interpreter_call", "id": "ci_1", "code": "x", "outputs": []}
                ]}"#,
            ),
            (AiProvider::OpenAI, r#"{"model": "gpt-4o", "input": []}"#),
            (
                AiProvider::OpenAI,
                r#"{"model": "gpt-4o", "input": "Hello", "prompt": {"id": "pmpt_1", "variables": {}}}"#,
            ),
            (
                AiProvider::OpenAI,
                r#"{"model": "text-embedding-3-small", "input": "Hello"}"#,
            ),
            (
                AiProvider::OpenAI,
                r#"{"model": "text-embedding-3-small", "input": ["First", "Second"],
                    "encoding_format": "float", "dimensions": 256}"#,
            ),
            (
                AiProvider::Azure,
                r#"{"model": "text-embedding-3-small", "input": ["First", "Second"]}"#,
            ),
            (
                AiProvider::Azure,
                r#"{"model": "gpt-4o", "input": "Hello"}"#,
            ),
            (
                AiProvider::Unknown,
                r#"{"model": "gpt-4o", "input": "Hello"}"#,
            ),
            (
                AiProvider::Unknown,
                r#"{"model": "gpt-4o", "instructions": "Be brief.", "input": [
                    {"role": "user", "content": [{"type": "input_text", "text": "Hello"}]}
                ], "max_output_tokens": 100}"#,
            ),
            (
                AiProvider::Anthropic,
                r#"{"model": "claude-3-opus-20240229", "max_tokens": 1024,
                    "system": [{"type": "text", "text": "Be brief."}],
                    "messages": [{"role": "user", "content": [
                        {"type": "text", "text": "Hello"},
                        {"type": "image", "source": {"type": "base64", "data": "..."}}
                    ]}]}"#,
            ),
            (
                AiProvider::Anthropic,
                r#"{"model": "claude-3-opus-20240229", "max_tokens": 1024,
                    "messages": [{"role": "user", "content": "Hi"}], "prompt": 5}"#,
            ),
            (
                AiProvider::Anthropic,
                r#"{"model": "claude-3-opus-20240229", "max_tokens": 5000000000,
                    "messages": [{"role": "user", "content": "Hi"}]}"#,
            ),
            (
                AiProvider::Anthropic,
                r#"{"model": "claude-3-opus-20240229", "max_tokens": 1024.0,
                    "messages": [{"role": "user", "content": "Hi"}]}"#,
            ),
            (
                AiProvider::Unknown,
                r#"{"model": "claude-3-opus-20240229", "max_tokens": 5000000000,
                    "messages": [{"role": "user", "content": "Hi"}]}"#,
            ),
            // A stored prompt, with and without `input`
            (
                AiProvider::OpenAI,
                r#"{"model": "gpt-4o", "prompt": {"id": "pmpt_1", "variables": {"q": "Hi"}}}"#,
            ),
            (
                AiProvider::OpenAI,
                r#"{"model": "gpt-4o", "prompt": {"id": "pmpt_1", "version": "2"}}"#,
            ),
            (
                AiProvider::Azure,
                r#"{"model": "gpt-4o", "input": "Hello", "prompt": {"id": "pmpt_1",
                    "variables": {"q": {"type": "input_text", "text": "Hi"},
                                  "p": {"type": "input_image", "image_url": "http://example.com/a.png"}}}}"#,
            ),
            (
                AiProvider::Unknown,
                r#"{"model": "gpt-4o", "prompt": {"id": "pmpt_1", "variables": {"q": "Hi"}}}"#,
            ),
        ];

        for (provider, body) in bodies {
            let validation = schema::validate_request(provider, body);
            assert!(
                validation.valid,
                "the schema rejects {body}: {:?}",
                validation.errors
            );
            assert!(
                parse_request(provider, body).is_some(),
                "the schema accepts a body the parser cannot read ({provider:?}): {body}"
            );
        }
    }

    /// The one body the schema accepts and the parser does not read: token
    /// ids are valid input, and carry no text to check.
    #[test]
    fn test_schema_accepts_token_ids_that_the_parser_does_not_read() {
        let bodies = [
            r#"{"model": "text-embedding-3-small", "input": [1, 2, 3]}"#,
            r#"{"model": "text-embedding-3-small", "input": [[1, 2], [3]]}"#,
            r#"{"model": "gpt-4o", "input": [1, 2, 3]}"#,
            // `instructions` does not make up for an `input` that is not read
            r#"{"model": "gpt-4o", "instructions": "Be brief.", "input": [1, 2, 3]}"#,
            r#"{"model": "text-embedding-3-small", "instructions": "Be brief.", "input": [[1, 2], [3]]}"#,
        ];

        for provider in [AiProvider::OpenAI, AiProvider::Azure, AiProvider::Unknown] {
            for body in bodies {
                let validation = schema::validate_request(provider, body);
                assert!(
                    validation.valid,
                    "the schema rejects {body}: {:?}",
                    validation.errors
                );
                assert!(
                    parse_request(provider, body).is_none(),
                    "token ids were read ({provider:?}): {body}"
                );
            }
        }
    }

    /// A path that is not one of the known ones is parsed as OpenAI, then
    /// Anthropic, so any JSON body with an `input` or `instructions` string is
    /// read as an AI request there. This is intended: `prompt` is read the
    /// same way.
    #[test]
    fn test_unknown_provider_reads_a_body_with_input_or_instructions() {
        let headers = HashMap::new();
        assert_eq!(
            detect_provider("/api/search", &headers),
            AiProvider::Unknown
        );

        let request = parse_request(AiProvider::Unknown, r#"{"input": "x"}"#).unwrap();
        assert_eq!(request.provider, AiProvider::OpenAI);
        assert_eq!(request.all_content(), vec!["x"]);

        let request = parse_request(AiProvider::Unknown, r#"{"instructions": "x"}"#).unwrap();
        assert_eq!(request.all_content(), vec!["x"]);

        assert!(parse_request(AiProvider::Unknown, r#"{"input": [1, 2]}"#).is_none());
        assert!(parse_request(AiProvider::Unknown, r#"{"input": 5}"#).is_none());
    }
}
