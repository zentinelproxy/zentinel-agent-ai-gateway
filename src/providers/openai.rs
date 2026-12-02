//! OpenAI API request parsing.

use super::{deserialize_max_tokens, deserialize_or_absent, AiProvider, AiRequest, Message};
use serde::Deserialize;

/// OpenAI chat completion request format
#[derive(Debug, Deserialize)]
struct OpenAiChatRequest {
    model: Option<String>,
    messages: Option<Vec<OpenAiMessage>>,
    #[serde(default, deserialize_with = "deserialize_max_tokens")]
    max_tokens: Option<u32>,
    // Legacy completions API
    #[serde(default, deserialize_with = "deserialize_or_absent")]
    prompt: Option<OpenAiPrompt>,
}

#[derive(Debug, Deserialize)]
struct OpenAiMessage {
    role: String,
    /// `null` or absent on an assistant message that carries `tool_calls`
    content: Option<OpenAiContent>,
}

/// Legacy prompt: a string, or an array of strings (a batch of prompts)
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum OpenAiPrompt {
    Text(String),
    Batch(Vec<String>),
}

/// Content can be a string or an array (for vision models)
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum OpenAiContent {
    Text(String),
    Parts(Vec<OpenAiContentPart>),
}

#[derive(Debug, Deserialize)]
struct OpenAiContentPart {
    #[serde(rename = "type")]
    content_type: String,
    text: Option<String>,
    // image_url would be here for vision
}

impl OpenAiContent {
    fn as_text(&self) -> String {
        match self {
            OpenAiContent::Text(s) => s.clone(),
            OpenAiContent::Parts(parts) => parts
                .iter()
                .filter_map(|p| {
                    if p.content_type == "text" {
                        p.text.clone()
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>()
                .join(" "),
        }
    }
}

/// Parse OpenAI-format request body
pub fn parse_request(body: &str) -> Option<AiRequest> {
    let parsed: OpenAiChatRequest = serde_json::from_str(body).ok()?;

    let mut messages = Vec::new();
    let mut system_prompt = None;

    // Handle chat completions format
    if let Some(msgs) = parsed.messages {
        for msg in msgs {
            let content = msg.content.map(|c| c.as_text()).unwrap_or_default();
            if msg.role == "system" {
                system_prompt = Some(content.clone());
            }
            messages.push(Message {
                role: msg.role,
                content,
            });
        }
    }

    // Handle legacy completions format: each prompt is its own user message
    let has_prompt = parsed.prompt.is_some();
    match parsed.prompt {
        Some(OpenAiPrompt::Text(prompt)) => messages.push(Message {
            role: "user".to_string(),
            content: prompt,
        }),
        Some(OpenAiPrompt::Batch(prompts)) => {
            messages.extend(prompts.into_iter().map(|prompt| Message {
                role: "user".to_string(),
                content: prompt,
            }));
        }
        None => {}
    }

    // An empty prompt array has nothing to scan, but is still an AI request
    if messages.is_empty() && !has_prompt {
        return None;
    }

    Some(AiRequest {
        provider: AiProvider::OpenAI,
        model: parsed.model,
        messages,
        max_tokens: parsed.max_tokens,
        system_prompt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_chat_completion() {
        let body = r#"{
            "model": "gpt-4",
            "messages": [
                {"role": "system", "content": "You are a helpful assistant."},
                {"role": "user", "content": "Hello!"}
            ],
            "max_tokens": 100
        }"#;

        let req = parse_request(body).unwrap();
        assert_eq!(req.model, Some("gpt-4".to_string()));
        assert_eq!(req.messages.len(), 2);
        assert_eq!(req.max_tokens, Some(100));
        assert_eq!(
            req.system_prompt,
            Some("You are a helpful assistant.".to_string())
        );
    }

    #[test]
    fn test_parse_legacy_completion() {
        let body = r#"{
            "model": "gpt-3.5-turbo-instruct",
            "prompt": "Say hello",
            "max_tokens": 50
        }"#;

        let req = parse_request(body).unwrap();
        assert_eq!(req.model, Some("gpt-3.5-turbo-instruct".to_string()));
        assert_eq!(req.messages.len(), 1);
        assert_eq!(req.messages[0].content, "Say hello");
    }

    #[test]
    fn test_parse_multipart_content() {
        let body = r#"{
            "model": "gpt-4-vision-preview",
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "What's in this image?"},
                        {"type": "image_url", "image_url": {"url": "http://example.com/img.png"}}
                    ]
                }
            ]
        }"#;

        let req = parse_request(body).unwrap();
        assert_eq!(req.messages[0].content, "What's in this image?");
    }

    #[test]
    fn test_parse_null_content_with_tool_calls() {
        let body = r#"{
            "model": "gpt-4",
            "messages": [
                {"role": "user", "content": "What is the weather in Paris?"},
                {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {"name": "get_weather", "arguments": "{\"city\":\"Paris\"}"}
                        }
                    ]
                },
                {"role": "tool", "tool_call_id": "call_1", "content": "Sunny"}
            ]
        }"#;

        let req = parse_request(body).unwrap();
        let messages: Vec<(&str, &str)> = req
            .messages
            .iter()
            .map(|m| (m.role.as_str(), m.content.as_str()))
            .collect();
        assert_eq!(
            messages,
            vec![
                ("user", "What is the weather in Paris?"),
                ("assistant", ""),
                ("tool", "Sunny"),
            ]
        );
    }

    #[test]
    fn test_parse_missing_content() {
        let body = r#"{
            "model": "gpt-4",
            "messages": [
                {"role": "user", "content": "Hello"},
                {"role": "assistant", "tool_calls": []}
            ]
        }"#;

        let req = parse_request(body).unwrap();
        assert_eq!(req.messages.len(), 2);
        assert_eq!(req.messages[0].content, "Hello");
        assert_eq!(req.messages[1].role, "assistant");
        assert_eq!(req.messages[1].content, "");
    }

    #[test]
    fn test_parse_null_content_system_message() {
        let body = r#"{
            "model": "gpt-4",
            "messages": [
                {"role": "system", "content": null},
                {"role": "user", "content": "Hello"}
            ]
        }"#;

        let req = parse_request(body).unwrap();
        assert_eq!(req.messages.len(), 2);
        assert_eq!(req.system_prompt, Some(String::new()));
    }

    #[test]
    fn test_parse_legacy_prompt_array() {
        let body = r#"{
            "model": "gpt-3.5-turbo-instruct",
            "prompt": ["Say hello", "Say goodbye"],
            "max_tokens": 50
        }"#;

        let req = parse_request(body).unwrap();
        let messages: Vec<(&str, &str)> = req
            .messages
            .iter()
            .map(|m| (m.role.as_str(), m.content.as_str()))
            .collect();
        assert_eq!(
            messages,
            vec![("user", "Say hello"), ("user", "Say goodbye")]
        );
        assert_eq!(req.max_tokens, Some(50));
    }

    #[test]
    fn test_parse_empty_prompt_array() {
        let body = r#"{"model": "gpt-3.5-turbo-instruct", "prompt": []}"#;

        let req = parse_request(body).unwrap();
        assert_eq!(req.model, Some("gpt-3.5-turbo-instruct".to_string()));
        assert!(req.messages.is_empty());
    }

    #[test]
    fn test_parse_max_tokens_beyond_u32() {
        let body = r#"{
            "model": "gpt-4",
            "messages": [{"role": "user", "content": "Hello"}],
            "max_tokens": 5000000000
        }"#;

        let req = parse_request(body).unwrap();
        assert_eq!(req.max_tokens, Some(u32::MAX));
    }

    #[test]
    fn test_parse_max_tokens_written_as_float() {
        for (written, expected) in [("0", 0), ("100.0", 100), ("1e3", 1000)] {
            let body = format!(
                r#"{{"model": "gpt-4", "messages": [{{"role": "user", "content": "Hello"}}], "max_tokens": {written}}}"#
            );

            let req = parse_request(&body).unwrap();
            assert_eq!(req.max_tokens, Some(expected), "max_tokens: {written}");
        }
    }

    #[test]
    fn test_parse_ignores_prompt_of_another_type() {
        for prompt in ["5", "[5]", "[[1, 2, 3]]", "null", r#"{"text": "Hi"}"#] {
            let body = format!(
                r#"{{"model": "gpt-4", "messages": [{{"role": "user", "content": "Hello"}}], "prompt": {prompt}}}"#
            );

            let req = parse_request(&body).unwrap();
            assert_eq!(req.messages.len(), 1, "prompt: {prompt}");
            assert_eq!(req.messages[0].content, "Hello");
        }
    }

    /// The forms the parser reads today, pinned in one body so that reading
    /// more forms does not change what it makes of these.
    #[test]
    fn test_parse_existing_forms_unchanged() {
        let body = r#"{
            "model": "gpt-4",
            "max_tokens": 256,
            "messages": [
                {"role": "system", "content": "You are terse."},
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "First part."},
                        {"type": "image_url", "image_url": {"url": "http://example.com/a.png"}},
                        {"type": "text", "text": "Second part."}
                    ]
                },
                {"role": "assistant", "content": ""},
                {"role": "user", "content": "Last."}
            ],
            "prompt": "Trailing prompt"
        }"#;

        let req = parse_request(body).unwrap();
        assert_eq!(req.provider, AiProvider::OpenAI);
        assert_eq!(req.model, Some("gpt-4".to_string()));
        assert_eq!(req.max_tokens, Some(256));
        assert_eq!(req.system_prompt, Some("You are terse.".to_string()));
        let messages: Vec<(&str, &str)> = req
            .messages
            .iter()
            .map(|m| (m.role.as_str(), m.content.as_str()))
            .collect();
        assert_eq!(
            messages,
            vec![
                ("system", "You are terse."),
                ("user", "First part. Second part."),
                ("assistant", ""),
                ("user", "Last."),
                ("user", "Trailing prompt"),
            ]
        );
    }

    #[test]
    fn test_unreadable_bodies_stay_unreadable() {
        let bodies = [
            "not json",
            "[]",
            r#"{"model": "gpt-4"}"#,
            r#"{"model": "gpt-4", "messages": []}"#,
            r#"{"model": "gpt-4", "input": "Hello"}"#,
            r#"{"model": "gpt-4", "messages": [{"role": "user", "content": 5}]}"#,
            r#"{"model": "gpt-4", "messages": [{"content": "Hello"}]}"#,
            r#"{"model": "gpt-4", "prompt": 5}"#,
            r#"{"model": "gpt-4", "prompt": [5]}"#,
            r#"{"model": "gpt-4", "prompt": [[1, 2, 3]]}"#,
            r#"{"model": "gpt-4", "prompt": [1, 2, 3]}"#,
            r#"{"model": "gpt-4", "prompt": null}"#,
            r#"{"model": "gpt-4", "messages": [{"role": "user", "content": "Hi"}], "max_tokens": -1}"#,
            r#"{"model": "gpt-4", "messages": [{"role": "user", "content": "Hi"}], "max_tokens": 1.5}"#,
        ];

        for body in bodies {
            assert!(parse_request(body).is_none(), "body was read: {body}");
        }
    }
}
