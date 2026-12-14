//! JSON Schema validation for AI API requests.

use jsonschema::{JSONSchema, ValidationError};
use serde_json::Value;
use std::sync::OnceLock;

/// Schema validation result
#[derive(Debug, Clone)]
pub struct SchemaValidationResult {
    pub valid: bool,
    pub errors: Vec<String>,
}

impl SchemaValidationResult {
    pub fn valid() -> Self {
        Self {
            valid: true,
            errors: Vec::new(),
        }
    }

    pub fn invalid(errors: Vec<String>) -> Self {
        Self {
            valid: false,
            errors,
        }
    }
}

/// OpenAI Chat Completion request schema
///
/// Every message needs a `content`, which may be `null`, except an assistant
/// message with a non-empty `tool_calls` array: the OpenAI API lets it leave
/// `content` out. The `if`/`else` on a message states this; `content` is typed
/// by `properties` whenever it is present, and `tool_calls` is typed by
/// `properties` too (the `minItems` in the `if` only decides which branch
/// applies).
const OPENAI_CHAT_SCHEMA: &str = r#"{
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "OpenAI Chat Completion Request",
    "type": "object",
    "required": ["model", "messages"],
    "properties": {
        "model": {
            "type": "string",
            "minLength": 1
        },
        "messages": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "required": ["role"],
                "if": {
                    "properties": {
                        "role": {"const": "assistant"},
                        "tool_calls": {"minItems": 1}
                    },
                    "required": ["role", "tool_calls"]
                },
                "else": {
                    "required": ["content"]
                },
                "properties": {
                    "role": {
                        "type": "string",
                        "enum": ["system", "user", "assistant", "tool", "function"]
                    },
                    "content": {
                        "oneOf": [
                            {"type": "string"},
                            {"type": "null"},
                            {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "required": ["type"],
                                    "properties": {
                                        "type": {"type": "string"},
                                        "text": {"type": "string"},
                                        "image_url": {"type": "object"}
                                    }
                                }
                            }
                        ]
                    },
                    "name": {"type": "string"},
                    "tool_calls": {"type": "array"},
                    "tool_call_id": {"type": "string"},
                    "function_call": {"type": "object"}
                }
            }
        },
        "max_tokens": {
            "type": "integer",
            "minimum": 1
        },
        "temperature": {
            "type": "number",
            "minimum": 0,
            "maximum": 2
        },
        "top_p": {
            "type": "number",
            "minimum": 0,
            "maximum": 1
        },
        "n": {
            "type": "integer",
            "minimum": 1
        },
        "stream": {"type": "boolean"},
        "stop": {
            "oneOf": [
                {"type": "string"},
                {"type": "array", "items": {"type": "string"}, "maxItems": 4}
            ]
        },
        "presence_penalty": {
            "type": "number",
            "minimum": -2,
            "maximum": 2
        },
        "frequency_penalty": {
            "type": "number",
            "minimum": -2,
            "maximum": 2
        },
        "logit_bias": {
            "type": "object",
            "additionalProperties": {"type": "number"}
        },
        "user": {"type": "string"},
        "tools": {"type": "array"},
        "tool_choice": {},
        "response_format": {"type": "object"},
        "seed": {"type": "integer"}
    },
    "additionalProperties": true
}"#;

/// OpenAI Legacy Completion request schema
const OPENAI_COMPLETION_SCHEMA: &str = r#"{
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "OpenAI Completion Request",
    "type": "object",
    "required": ["model", "prompt"],
    "properties": {
        "model": {
            "type": "string",
            "minLength": 1
        },
        "prompt": {
            "oneOf": [
                {"type": "string"},
                {"type": "array", "items": {"type": "string"}}
            ]
        },
        "max_tokens": {
            "type": "integer",
            "minimum": 1
        },
        "temperature": {
            "type": "number",
            "minimum": 0,
            "maximum": 2
        },
        "top_p": {
            "type": "number",
            "minimum": 0,
            "maximum": 1
        },
        "n": {
            "type": "integer",
            "minimum": 1
        },
        "stream": {"type": "boolean"},
        "logprobs": {
            "type": "integer",
            "minimum": 0,
            "maximum": 5
        },
        "echo": {"type": "boolean"},
        "stop": {
            "oneOf": [
                {"type": "string"},
                {"type": "array", "items": {"type": "string"}, "maxItems": 4}
            ]
        },
        "presence_penalty": {
            "type": "number",
            "minimum": -2,
            "maximum": 2
        },
        "frequency_penalty": {
            "type": "number",
            "minimum": -2,
            "maximum": 2
        },
        "best_of": {
            "type": "integer",
            "minimum": 1
        },
        "logit_bias": {
            "type": "object",
            "additionalProperties": {"type": "number"}
        },
        "user": {"type": "string"}
    },
    "additionalProperties": true
}"#;

/// OpenAI Responses API and Embeddings request schema
///
/// Both carry their text in `input`: a string, an array of strings, an array
/// of items (the Responses API), or token ids, which the embeddings endpoint
/// takes too. The Responses API also takes `instructions`, and limits the
/// reply with `max_output_tokens`. The fields that the Responses API lets a
/// client send as `null` are nullable here too.
///
/// An item is typed as the parser reads it: `role`, when present, is a string;
/// `content`, when present, is a string, `null`, or an array of parts; and
/// `output`, when it is an array, is an array of parts. A part is an object
/// whose `text`, `refusal`, `stdout` and `stderr`, when present, are strings
/// (or `null`); it needs no `type`. Anything else about an item is left open,
/// as new kinds of item appear.
///
/// A body needs `input` or, without it, a string `instructions` or a stored
/// `prompt` (an object), so that a body the schema accepts is one the parser
/// reads. The values of a stored prompt's `variables` are strings or parts. The exception is
/// token ids: they are valid input and the parser does not read them (see
/// `parse_request`). `anyOf` is used for `input` because an empty array is
/// each of the array forms at once.
const OPENAI_INPUT_SCHEMA: &str = r##"{
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "OpenAI Responses and Embeddings Request",
    "type": "object",
    "required": ["model"],
    "if": {
        "not": {
            "anyOf": [
                {"required": ["input"]},
                {
                    "required": ["prompt"],
                    "properties": {"prompt": {"type": "object"}}
                }
            ]
        }
    },
    "then": {
        "required": ["instructions"],
        "properties": {"instructions": {"type": "string"}}
    },
    "definitions": {
        "part": {
            "type": "object",
            "properties": {
                "text": {"type": ["string", "null"]},
                "refusal": {"type": ["string", "null"]},
                "stdout": {"type": ["string", "null"]},
                "stderr": {"type": ["string", "null"]}
            }
        },
        "parts": {
            "type": "array",
            "items": {"$ref": "#/definitions/part"}
        }
    },
    "properties": {
        "model": {
            "type": "string",
            "minLength": 1
        },
        "input": {
            "anyOf": [
                {"type": "string"},
                {"type": "array", "items": {"type": "string"}},
                {"type": "array", "items": {"type": "integer"}},
                {
                    "type": "array",
                    "items": {"type": "array", "items": {"type": "integer"}}
                },
                {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "role": {"type": "string"},
                            "content": {
                                "anyOf": [
                                    {"type": "string"},
                                    {"type": "null"},
                                    {"$ref": "#/definitions/parts"}
                                ]
                            },
                            "output": {
                                "if": {"type": "array"},
                                "then": {"$ref": "#/definitions/parts"}
                            }
                        }
                    }
                }
            ]
        },
        "instructions": {"type": ["string", "null"]},
        "prompt": {
            "if": {"type": "object"},
            "then": {
                "properties": {
                    "variables": {
                        "type": ["object", "null"],
                        "additionalProperties": {
                            "anyOf": [
                                {"type": "string"},
                                {"$ref": "#/definitions/part"}
                            ]
                        }
                    }
                }
            }
        },
        "max_output_tokens": {
            "type": ["integer", "null"],
            "minimum": 1
        },
        "temperature": {
            "type": ["number", "null"],
            "minimum": 0,
            "maximum": 2
        },
        "top_p": {
            "type": ["number", "null"],
            "minimum": 0,
            "maximum": 1
        },
        "stream": {"type": ["boolean", "null"]},
        "user": {"type": "string"}
    },
    "additionalProperties": true
}"##;

/// Anthropic Messages API request schema
const ANTHROPIC_MESSAGES_SCHEMA: &str = r#"{
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "Anthropic Messages Request",
    "type": "object",
    "required": ["model", "max_tokens", "messages"],
    "properties": {
        "model": {
            "type": "string",
            "minLength": 1
        },
        "max_tokens": {
            "type": "integer",
            "minimum": 1
        },
        "messages": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "required": ["role", "content"],
                "properties": {
                    "role": {
                        "type": "string",
                        "enum": ["user", "assistant"]
                    },
                    "content": {
                        "oneOf": [
                            {"type": "string"},
                            {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "required": ["type"],
                                    "properties": {
                                        "type": {"type": "string"},
                                        "text": {"type": "string"},
                                        "source": {"type": "object"}
                                    }
                                }
                            }
                        ]
                    }
                }
            }
        },
        "system": {
            "oneOf": [
                {"type": "string"},
                {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["type", "text"],
                        "properties": {
                            "type": {"type": "string"},
                            "text": {"type": "string"},
                            "cache_control": {"type": "object"}
                        }
                    }
                }
            ]
        },
        "temperature": {
            "type": "number",
            "minimum": 0,
            "maximum": 1
        },
        "top_p": {
            "type": "number",
            "minimum": 0,
            "maximum": 1
        },
        "top_k": {
            "type": "integer",
            "minimum": 0
        },
        "stream": {"type": "boolean"},
        "stop_sequences": {
            "type": "array",
            "items": {"type": "string"}
        },
        "metadata": {
            "type": "object",
            "properties": {
                "user_id": {"type": "string"}
            }
        },
        "tools": {"type": "array"},
        "tool_choice": {"type": "object"}
    },
    "additionalProperties": true
}"#;

// Compiled schemas (cached)
static OPENAI_CHAT_COMPILED: OnceLock<JSONSchema> = OnceLock::new();
static OPENAI_COMPLETION_COMPILED: OnceLock<JSONSchema> = OnceLock::new();
static OPENAI_INPUT_COMPILED: OnceLock<JSONSchema> = OnceLock::new();
static ANTHROPIC_MESSAGES_COMPILED: OnceLock<JSONSchema> = OnceLock::new();

fn get_openai_chat_schema() -> &'static JSONSchema {
    OPENAI_CHAT_COMPILED.get_or_init(|| {
        let schema: Value = serde_json::from_str(OPENAI_CHAT_SCHEMA).unwrap();
        JSONSchema::compile(&schema).unwrap()
    })
}

fn get_openai_completion_schema() -> &'static JSONSchema {
    OPENAI_COMPLETION_COMPILED.get_or_init(|| {
        let schema: Value = serde_json::from_str(OPENAI_COMPLETION_SCHEMA).unwrap();
        JSONSchema::compile(&schema).unwrap()
    })
}

fn get_openai_input_schema() -> &'static JSONSchema {
    OPENAI_INPUT_COMPILED.get_or_init(|| {
        let schema: Value = serde_json::from_str(OPENAI_INPUT_SCHEMA).unwrap();
        JSONSchema::compile(&schema).unwrap()
    })
}

fn get_anthropic_messages_schema() -> &'static JSONSchema {
    ANTHROPIC_MESSAGES_COMPILED.get_or_init(|| {
        let schema: Value = serde_json::from_str(ANTHROPIC_MESSAGES_SCHEMA).unwrap();
        JSONSchema::compile(&schema).unwrap()
    })
}

fn format_validation_errors<'a>(errors: impl Iterator<Item = ValidationError<'a>>) -> Vec<String> {
    errors
        .map(|e| {
            let path = e.instance_path.to_string();
            if path.is_empty() {
                e.to_string()
            } else {
                format!("{}: {}", path, e)
            }
        })
        .collect()
}

/// Validate an OpenAI chat completion request
pub fn validate_openai_chat(body: &str) -> SchemaValidationResult {
    let value: Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return SchemaValidationResult::invalid(vec![format!("Invalid JSON: {}", e)]);
        }
    };

    let schema = get_openai_chat_schema();
    let result = schema.validate(&value);

    match result {
        Ok(_) => SchemaValidationResult::valid(),
        Err(errors) => SchemaValidationResult::invalid(format_validation_errors(errors)),
    }
}

/// Validate an OpenAI legacy completion request
pub fn validate_openai_completion(body: &str) -> SchemaValidationResult {
    let value: Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return SchemaValidationResult::invalid(vec![format!("Invalid JSON: {}", e)]);
        }
    };

    let schema = get_openai_completion_schema();
    let result = schema.validate(&value);

    match result {
        Ok(_) => SchemaValidationResult::valid(),
        Err(errors) => SchemaValidationResult::invalid(format_validation_errors(errors)),
    }
}

/// Validate an OpenAI Responses API or embeddings request
pub fn validate_openai_input(body: &str) -> SchemaValidationResult {
    let value: Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return SchemaValidationResult::invalid(vec![format!("Invalid JSON: {}", e)]);
        }
    };

    let schema = get_openai_input_schema();
    let result = schema.validate(&value);

    match result {
        Ok(_) => SchemaValidationResult::valid(),
        Err(errors) => SchemaValidationResult::invalid(format_validation_errors(errors)),
    }
}

/// Validate an Anthropic messages request
pub fn validate_anthropic_messages(body: &str) -> SchemaValidationResult {
    let value: Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return SchemaValidationResult::invalid(vec![format!("Invalid JSON: {}", e)]);
        }
    };

    let schema = get_anthropic_messages_schema();
    let result = schema.validate(&value);

    match result {
        Ok(_) => SchemaValidationResult::valid(),
        Err(errors) => SchemaValidationResult::invalid(format_validation_errors(errors)),
    }
}

/// Whether a body is shaped as a Responses API or embeddings request: it has
/// an `input` or `instructions`, or a `prompt` that is an object (a stored
/// prompt, not the text of a legacy completion). This is tried before the
/// completion schema for that reason.
fn is_input_body(value: &Value) -> bool {
    value.get("input").is_some()
        || value.get("instructions").is_some()
        || value.get("prompt").is_some_and(Value::is_object)
}

/// Validate request body based on provider, auto-detecting the request type
pub fn validate_request(provider: super::AiProvider, body: &str) -> SchemaValidationResult {
    let value: Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return SchemaValidationResult::invalid(vec![format!("Invalid JSON: {}", e)]);
        }
    };

    match provider {
        super::AiProvider::OpenAI | super::AiProvider::Azure => {
            // Detect if it's chat, Responses API or embeddings, or legacy
            // completion
            if value.get("messages").is_some() {
                validate_openai_chat(body)
            } else if is_input_body(&value) {
                validate_openai_input(body)
            } else if value.get("prompt").is_some() {
                validate_openai_completion(body)
            } else {
                SchemaValidationResult::invalid(vec![
                    "Missing required field: 'messages', 'input', 'instructions' or 'prompt'"
                        .to_string(),
                ])
            }
        }
        super::AiProvider::Anthropic => validate_anthropic_messages(body),
        super::AiProvider::Unknown => {
            // Try to detect format and validate
            if value.get("messages").is_some() {
                if value.get("max_tokens").is_some()
                    && !value
                        .get("model")
                        .is_some_and(|m| m.as_str().is_some_and(|s| s.starts_with("gpt")))
                {
                    // Likely Anthropic (requires max_tokens)
                    validate_anthropic_messages(body)
                } else {
                    validate_openai_chat(body)
                }
            } else if is_input_body(&value) {
                validate_openai_input(body)
            } else if value.get("prompt").is_some() {
                validate_openai_completion(body)
            } else {
                SchemaValidationResult::invalid(vec![
                    "Unable to determine request format".to_string()
                ])
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_openai_chat() {
        let body = r#"{
            "model": "gpt-4",
            "messages": [
                {"role": "user", "content": "Hello"}
            ]
        }"#;
        let result = validate_openai_chat(body);
        assert!(result.valid, "Errors: {:?}", result.errors);
    }

    #[test]
    fn test_openai_chat_missing_model() {
        let body = r#"{
            "messages": [
                {"role": "user", "content": "Hello"}
            ]
        }"#;
        let result = validate_openai_chat(body);
        assert!(!result.valid);
        assert!(result.errors.iter().any(|e| e.contains("model")));
    }

    #[test]
    fn test_openai_chat_missing_messages() {
        let body = r#"{
            "model": "gpt-4"
        }"#;
        let result = validate_openai_chat(body);
        assert!(!result.valid);
        assert!(result.errors.iter().any(|e| e.contains("messages")));
    }

    #[test]
    fn test_openai_chat_empty_messages() {
        let body = r#"{
            "model": "gpt-4",
            "messages": []
        }"#;
        let result = validate_openai_chat(body);
        assert!(!result.valid);
    }

    #[test]
    fn test_openai_chat_invalid_role() {
        let body = r#"{
            "model": "gpt-4",
            "messages": [
                {"role": "invalid_role", "content": "Hello"}
            ]
        }"#;
        let result = validate_openai_chat(body);
        assert!(!result.valid);
    }

    #[test]
    fn test_openai_chat_invalid_temperature() {
        let body = r#"{
            "model": "gpt-4",
            "messages": [{"role": "user", "content": "Hi"}],
            "temperature": 5.0
        }"#;
        let result = validate_openai_chat(body);
        assert!(!result.valid);
    }

    /// The `tool_calls` member of an assistant message
    const TOOL_CALLS: &str = r#""tool_calls": [
        {"id": "call_1", "type": "function", "function": {"name": "lookup", "arguments": "{}"}}
    ]"#;

    /// A chat body whose messages are the given JSON objects
    fn chat_with_messages(messages: &[&str]) -> String {
        format!(
            r#"{{"model": "gpt-4", "messages": [{}]}}"#,
            messages.join(", ")
        )
    }

    #[test]
    fn test_openai_chat_assistant_tool_calls_content_is_optional() {
        let messages = [
            (
                "content absent",
                format!(r#"{{"role": "assistant", {TOOL_CALLS}}}"#),
            ),
            (
                "content null",
                format!(r#"{{"role": "assistant", "content": null, {TOOL_CALLS}}}"#),
            ),
            (
                "content empty",
                format!(r#"{{"role": "assistant", "content": "", {TOOL_CALLS}}}"#),
            ),
            (
                "content text",
                format!(r#"{{"role": "assistant", "content": "Looking it up", {TOOL_CALLS}}}"#),
            ),
            (
                "content parts",
                format!(
                    r#"{{"role": "assistant", "content": [{{"type": "text", "text": "Hi"}}], {TOOL_CALLS}}}"#
                ),
            ),
        ];

        for (what, message) in messages {
            let body = chat_with_messages(&[&message]);
            let result = validate_openai_chat(&body);
            assert!(result.valid, "{what}: {:?}", result.errors);
        }
    }

    #[test]
    fn test_openai_chat_tool_call_round_trip_is_valid() {
        let assistant = format!(r#"{{"role": "assistant", {TOOL_CALLS}}}"#);
        let body = chat_with_messages(&[
            r#"{"role": "user", "content": "What is the weather in Paris?"}"#,
            &assistant,
            r#"{"role": "tool", "tool_call_id": "call_1", "content": "Sunny"}"#,
            r#"{"role": "user", "content": "Thanks"}"#,
        ]);
        let result = validate_openai_chat(&body);
        assert!(result.valid, "Errors: {:?}", result.errors);
    }

    #[test]
    fn test_openai_chat_content_is_still_required_elsewhere() {
        let messages = [
            (
                "assistant without tool_calls",
                r#"{"role": "assistant"}"#.to_string(),
            ),
            ("user", r#"{"role": "user"}"#.to_string()),
            ("system", r#"{"role": "system"}"#.to_string()),
            (
                "tool",
                r#"{"role": "tool", "tool_call_id": "call_1"}"#.to_string(),
            ),
            (
                "function",
                r#"{"role": "function", "name": "lookup"}"#.to_string(),
            ),
            // Only an assistant message is relieved of `content` by `tool_calls`
            (
                "user with tool_calls",
                format!(r#"{{"role": "user", {TOOL_CALLS}}}"#),
            ),
            (
                "system with tool_calls",
                format!(r#"{{"role": "system", {TOOL_CALLS}}}"#),
            ),
            // ... and only by a `tool_calls` that holds a call
            (
                "assistant with empty tool_calls",
                r#"{"role": "assistant", "tool_calls": []}"#.to_string(),
            ),
        ];

        for (what, message) in messages {
            let body = chat_with_messages(&[&message]);
            let result = validate_openai_chat(&body);
            assert!(!result.valid, "{what} was accepted without content");
            assert_eq!(
                result.errors,
                [r#"/messages/0: "content" is a required property"#],
                "{what}"
            );
        }
    }

    #[test]
    fn test_openai_chat_assistant_tool_calls_content_keeps_its_type() {
        for content in ["5", "true", r#"{"text": "Hi"}"#] {
            let message = format!(r#"{{"role": "assistant", "content": {content}, {TOOL_CALLS}}}"#);
            let result = validate_openai_chat(&chat_with_messages(&[&message]));
            assert!(!result.valid, "content {content} was accepted");
        }
    }

    #[test]
    fn test_openai_chat_tool_calls_must_still_be_an_array() {
        let result = validate_openai_chat(&chat_with_messages(&[
            r#"{"role": "assistant", "tool_calls": "call_1"}"#,
        ]));
        assert!(!result.valid);
    }

    #[test]
    fn test_valid_openai_completion() {
        let body = r#"{
            "model": "gpt-3.5-turbo-instruct",
            "prompt": "Hello, world"
        }"#;
        let result = validate_openai_completion(body);
        assert!(result.valid, "Errors: {:?}", result.errors);
    }

    #[test]
    fn test_valid_anthropic_messages() {
        let body = r#"{
            "model": "claude-3-opus-20240229",
            "max_tokens": 1024,
            "messages": [
                {"role": "user", "content": "Hello"}
            ]
        }"#;
        let result = validate_anthropic_messages(body);
        assert!(result.valid, "Errors: {:?}", result.errors);
    }

    #[test]
    fn test_anthropic_missing_max_tokens() {
        let body = r#"{
            "model": "claude-3-opus-20240229",
            "messages": [
                {"role": "user", "content": "Hello"}
            ]
        }"#;
        let result = validate_anthropic_messages(body);
        assert!(!result.valid);
        assert!(result.errors.iter().any(|e| e.contains("max_tokens")));
    }

    #[test]
    fn test_anthropic_invalid_role() {
        let body = r#"{
            "model": "claude-3-opus-20240229",
            "max_tokens": 1024,
            "messages": [
                {"role": "system", "content": "Hello"}
            ]
        }"#;
        let result = validate_anthropic_messages(body);
        assert!(!result.valid);
    }

    #[test]
    fn test_anthropic_with_system() {
        let body = r#"{
            "model": "claude-3-opus-20240229",
            "max_tokens": 1024,
            "system": "You are a helpful assistant",
            "messages": [
                {"role": "user", "content": "Hello"}
            ]
        }"#;
        let result = validate_anthropic_messages(body);
        assert!(result.valid, "Errors: {:?}", result.errors);
    }

    #[test]
    fn test_invalid_json() {
        let body = "not valid json";
        let result = validate_openai_chat(body);
        assert!(!result.valid);
        assert!(result.errors.iter().any(|e| e.contains("Invalid JSON")));
    }

    #[test]
    fn test_validate_request_auto_detect() {
        // OpenAI chat
        let openai_chat = r#"{"model": "gpt-4", "messages": [{"role": "user", "content": "Hi"}]}"#;
        let result = validate_request(super::super::AiProvider::Unknown, openai_chat);
        assert!(result.valid, "Errors: {:?}", result.errors);

        // Anthropic
        let anthropic = r#"{"model": "claude-3-opus", "max_tokens": 100, "messages": [{"role": "user", "content": "Hi"}]}"#;
        let result = validate_request(super::super::AiProvider::Anthropic, anthropic);
        assert!(result.valid, "Errors: {:?}", result.errors);
    }

    // Responses API and embeddings: a body with `input`

    use super::super::AiProvider;

    const INPUT_PROVIDERS: [AiProvider; 3] =
        [AiProvider::OpenAI, AiProvider::Azure, AiProvider::Unknown];

    #[test]
    fn test_input_bodies_are_valid() {
        let bodies = [
            r#"{"model": "gpt-4o", "input": "Hello"}"#,
            r#"{"model": "gpt-4o", "instructions": "Be brief.", "input": "Hello",
                "max_output_tokens": 100, "temperature": 1, "top_p": 0.5, "stream": true,
                "user": "u-1", "store": false, "metadata": {"k": "v"}}"#,
            r#"{"model": "gpt-4o", "instructions": null, "input": "Hello", "max_output_tokens": null,
                "temperature": null, "top_p": null, "stream": null}"#,
            // What an SDK sends with a tool, reasoning and a stored conversation
            r#"{"model": "gpt-4o", "input": [{"role": "user", "content": [
                    {"type": "input_text", "text": "Hello"}
                ]}], "tools": [{"type": "function", "name": "f", "parameters": {}, "strict": true}],
                "tool_choice": "auto", "parallel_tool_calls": true, "reasoning": {"effort": "low"},
                "text": {"format": {"type": "text"}}, "include": ["reasoning.encrypted_content"],
                "previous_response_id": null, "store": true, "truncation": "auto",
                "metadata": {"k": "v"}, "stream": false}"#,
            r#"{"model": "gpt-4o", "input": []}"#,
            // `instructions` stands in for `input`, as with a stored conversation
            r#"{"model": "gpt-4o", "previous_response_id": "resp_1", "instructions": "Be brief."}"#,
            r#"{"model": "gpt-4o", "input": [
                {"role": "user", "content": "Hello"},
                {"role": "developer", "content": [{"type": "input_text", "text": "Hi"}]},
                {"type": "message", "role": "assistant", "content": [
                    {"type": "output_text", "text": "Hi", "annotations": []},
                    {"type": "refusal", "refusal": "I cannot help with that."}
                ]},
                {"role": "user", "content": [
                    {"type": "input_image", "image_url": "http://example.com/a.png"},
                    {"type": "input_file", "file_id": "file-1"}
                ]},
                {"role": "user", "content": null},
                {"type": "message", "content": "An item with no role."},
                {"role": "user", "content": [
                    {"text": "A part with no type."},
                    {"type": "text", "text": "A chat part."},
                    {"type": "input_image", "text": "Alt text."}
                ]},
                {"type": "function_call_output", "role": "user", "call_id": "call_1",
                 "content": "Both.", "output": "Both."},
                {"type": "shell_call_output", "call_id": "call_5", "output": [
                    {"stdout": "out", "stderr": "err", "outcome": {"type": "exit", "exit_code": 0}},
                    {"stdout": "out", "stderr": null}
                ]},
                {"type": "function_call_output", "call_id": "call_6", "output": [
                    {"type": "input_text", "text": "Text."}, {"oops": 1}
                ]},
                {"type": "function_call", "call_id": "call_1", "name": "f", "arguments": "{}"},
                {"type": "function_call_output", "call_id": "call_1", "output": "Sunny"},
                {"type": "computer_call_output", "call_id": "call_2",
                 "output": {"type": "computer_screenshot", "image_url": "http://example.com/s.png"}},
                {"type": "reasoning", "id": "rs_1", "summary": [], "encrypted_content": "abc"},
                {"type": "item_reference", "id": "msg_1"}
            ]}"#,
            // `prompt` is a template object here, not the legacy completion prompt
            r#"{"model": "gpt-4o", "input": "Hello", "prompt": {"id": "pmpt_1", "variables": {}}}"#,
            r#"{"model": "text-embedding-3-small", "input": "Hello"}"#,
            r#"{"model": "text-embedding-3-small", "input": ["First", "Second"],
                "encoding_format": "float", "dimensions": 256, "user": "u-1"}"#,
            // Token ids are valid input; the parser has no text to read in them
            r#"{"model": "text-embedding-3-small", "input": [1, 2, 3]}"#,
            r#"{"model": "text-embedding-3-small", "input": [[1, 2], [3]]}"#,
        ];

        for provider in INPUT_PROVIDERS {
            for body in bodies {
                let result = validate_request(provider, body);
                assert!(
                    result.valid,
                    "{provider:?} rejects {body}: {:?}",
                    result.errors
                );
            }
        }
    }

    #[test]
    fn test_input_bodies_are_invalid() {
        let bodies = [
            ("no model", r#"{"input": "Hello"}"#),
            ("empty model", r#"{"model": "", "input": "Hello"}"#),
            ("input is a number", r#"{"model": "gpt-4o", "input": 5}"#),
            ("input is null", r#"{"model": "gpt-4o", "input": null}"#),
            (
                "input is an object",
                r#"{"model": "gpt-4o", "input": {"role": "user", "content": "Hi"}}"#,
            ),
            (
                "mixed strings and ids",
                r#"{"model": "gpt-4o", "input": ["Hello", 5]}"#,
            ),
            (
                "mixed strings and items",
                r#"{"model": "gpt-4o", "input": ["Hello", {"role": "user", "content": "Hi"}]}"#,
            ),
            (
                "role is not a string",
                r#"{"model": "gpt-4o", "input": [{"role": 5, "content": "Hi"}]}"#,
            ),
            (
                "content is a number",
                r#"{"model": "gpt-4o", "input": [{"role": "user", "content": 5}]}"#,
            ),
            (
                "content part is not an object",
                r#"{"model": "gpt-4o", "input": [{"role": "user", "content": ["Hi"]}]}"#,
            ),
            (
                "item with no role and a content that is a number",
                r#"{"model": "gpt-4o", "input": [{"type": "message", "content": 5}]}"#,
            ),
            (
                "item with no role and a content that is an object",
                r#"{"model": "gpt-4o", "input": [{"type": "message", "content": {"text": "Hi"}}]}"#,
            ),
            (
                "output part is not an object",
                r#"{"model": "gpt-4o", "input": [{"type": "function_call_output", "output": ["Hi"]}]}"#,
            ),
            (
                "output part text is a number",
                r#"{"model": "gpt-4o", "input": [{"type": "function_call_output", "output": [{"text": 5}]}]}"#,
            ),
            (
                "output part stdout is a number",
                r#"{"model": "gpt-4o", "input": [{"type": "shell_call_output", "output": [{"stdout": 5}]}]}"#,
            ),
            (
                "output part stderr is an object",
                r#"{"model": "gpt-4o", "input": [{"type": "shell_call_output", "output": [{"stderr": {}}]}]}"#,
            ),
            (
                "refusal is a number",
                r#"{"model": "gpt-4o", "input": [{"role": "assistant", "content": [{"type": "refusal", "refusal": 5}]}]}"#,
            ),
            (
                "content part text is a number",
                r#"{"model": "gpt-4o", "input": [{"role": "user", "content": [{"type": "input_text", "text": 5}]}]}"#,
            ),
            (
                "neither input nor a string instructions",
                r#"{"model": "gpt-4o", "instructions": null}"#,
            ),
            (
                "instructions is a number",
                r#"{"model": "gpt-4o", "instructions": 5, "input": "Hello"}"#,
            ),
            (
                "max_output_tokens is zero",
                r#"{"model": "gpt-4o", "input": "Hello", "max_output_tokens": 0}"#,
            ),
            (
                "max_output_tokens is negative",
                r#"{"model": "gpt-4o", "input": "Hello", "max_output_tokens": -1}"#,
            ),
            (
                "max_output_tokens is a string",
                r#"{"model": "gpt-4o", "input": "Hello", "max_output_tokens": "100"}"#,
            ),
            (
                "temperature is out of range",
                r#"{"model": "gpt-4o", "input": "Hello", "temperature": 3}"#,
            ),
            (
                "stored prompt variables are an array",
                r#"{"model": "gpt-4o", "prompt": {"id": "pmpt_1", "variables": ["Hi"]}}"#,
            ),
            (
                "a stored prompt variable is a number",
                r#"{"model": "gpt-4o", "input": "Hello",
                    "prompt": {"id": "pmpt_1", "variables": {"q": 5}}}"#,
            ),
            (
                "a stored prompt variable part has text that is not a string",
                r#"{"model": "gpt-4o",
                    "prompt": {"id": "pmpt_1", "variables": {"q": {"type": "input_text", "text": 5}}}}"#,
            ),
        ];

        for provider in INPUT_PROVIDERS {
            for (what, body) in bodies {
                let result = validate_request(provider, body);
                assert!(
                    !result.valid,
                    "{provider:?} accepts a body with {what}: {body}"
                );
            }
        }
    }

    /// The error for a body with no text names the field, not the whole body,
    /// as the error goes into a response header.
    #[test]
    fn test_input_body_without_text_gives_a_short_error() {
        let body = r#"{"model": "gpt-4o", "instructions": null, "tools": [{"type": "function"}]}"#;
        for provider in INPUT_PROVIDERS {
            let result = validate_request(provider, body);
            assert!(!result.valid, "{provider:?}");
            assert!(
                result.errors.iter().all(|e| !e.contains("tools")),
                "{provider:?}: {:?}",
                result.errors
            );
        }
    }

    /// A body is checked against the schema of its shape: `messages` first,
    /// then `input`, then the legacy `prompt`.
    #[test]
    fn test_validate_request_chooses_the_schema_by_shape() {
        for provider in INPUT_PROVIDERS {
            // `messages` wins over a stray `input`
            let chat = r#"{"model": "gpt-4", "messages": [{"role": "user", "content": "Hi"}],
                           "input": 5}"#;
            assert!(validate_request(provider, chat).valid, "{provider:?}");

            // `input` wins over a `prompt` that is not a completion prompt
            let responses = r#"{"model": "gpt-4o", "input": "Hi", "prompt": {"id": "pmpt_1"}}"#;
            assert!(validate_request(provider, responses).valid, "{provider:?}");

            let completion = r#"{"model": "gpt-3.5-turbo-instruct", "prompt": "Hi"}"#;
            assert!(validate_request(provider, completion).valid, "{provider:?}");
        }
    }

    #[test]
    fn test_validate_request_without_a_known_field_names_what_is_missing() {
        for provider in [AiProvider::OpenAI, AiProvider::Azure] {
            let result = validate_request(provider, r#"{"model": "gpt-4o"}"#);
            assert!(!result.valid);
            assert!(
                result.errors.iter().any(|e| e.contains("'input'")),
                "{provider:?}: {:?}",
                result.errors
            );
        }
    }
}
