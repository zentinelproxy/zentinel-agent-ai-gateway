//! OpenAI API request parsing.
//!
//! One parser reads the bodies of every OpenAI endpoint that takes text:
//! chat completions (`messages`), legacy completions (`prompt`), and the
//! Responses API and embeddings (`input`, and `instructions`).

use super::{
    deserialize_max_tokens, deserialize_or_absent, max_tokens_from_number, AiProvider, AiRequest,
    Message,
};
use serde::Deserialize;
use serde_json::Value;

/// OpenAI request format: chat completions, legacy completions, the Responses
/// API and embeddings
#[derive(Debug, Deserialize)]
struct OpenAiRequest {
    model: Option<String>,
    messages: Option<Vec<OpenAiMessage>>,
    #[serde(default, deserialize_with = "deserialize_max_tokens")]
    max_tokens: Option<u32>,
    // Legacy completions API
    // Legacy completions take a string or strings; the Responses API takes a
    // stored prompt, an object. See `read_prompt`.
    prompt: Option<Value>,
    // Responses API and embeddings; see `read_input`
    input: Option<Value>,
    // Responses API: the system prompt; see `parse_request`
    instructions: Option<Value>,
    // Responses API: the limit that `max_tokens` is for chat. A value that is
    // not a limit is read as absent, so that a body of another endpoint that
    // happens to carry the field stays readable.
    #[serde(default, deserialize_with = "deserialize_or_absent")]
    max_output_tokens: Option<serde_json::Number>,
}

#[derive(Debug, Deserialize)]
struct OpenAiMessage {
    role: String,
    /// `null` or absent on an assistant message that carries `tool_calls`
    content: Option<OpenAiContent>,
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

/// The fields of a part that hold text. `text` is the text of an input or
/// output part (and of a chat-style one), `refusal` an earlier assistant turn
/// that the client sends back, and `stdout` and `stderr` the output of a shell
/// call.
const PART_TEXT_FIELDS: [&str; 4] = ["text", "refusal", "stdout", "stderr"];

/// Text of a message `content` or a tool call `output`: a string, or an array
/// of parts.
///
/// A part is read for the text fields it has (see [`PART_TEXT_FIELDS`]),
/// whatever its `type` says or leaves out: a part of a type this parser has
/// never heard of is read as well as one it knows, and a part with no text
/// field (an image, a file) has nothing to read. `None` for another shape of
/// value, a part that is not an object, or a text field that is neither a
/// string nor `null`: the `content` or `output` is malformed.
fn content_text(content: &Value) -> Option<String> {
    match content {
        Value::String(text) => Some(text.clone()),
        Value::Array(parts) => {
            let mut texts = Vec::new();
            for part in parts {
                let part = part.as_object()?;
                for field in PART_TEXT_FIELDS {
                    match part.get(field) {
                        None | Some(Value::Null) => {}
                        Some(Value::String(text)) => texts.push(text.as_str()),
                        Some(_) => return None,
                    }
                }
            }
            Some(texts.join(" "))
        }
        _ => None,
    }
}

/// Read one object of an `input` array as messages. `None` when the item is
/// malformed, which makes the whole `input` unreadable. The text of an item
/// is read from two fields:
///
/// - `content`, as the message of the item's `role` (`user` when the item has
///   no `role`). It is a string or an array of parts; a message item has one,
///   and `null` or no `content` is empty. An item with a `role` and no
///   `content` is an empty message, as in chat; an item with neither is no
///   message.
/// - `output`, as a `tool` message: the result of a tool call
///   (`function_call_output`, `shell_call_output` and the like). A string or
///   an array of parts is read; an `output` of another type (`null`, an
///   object such as a screenshot) has no text to read.
///
/// An item with both is read as both. `role` is a string when present, as in
/// chat.
///
/// The other fields of an item are not read, whatever the item's `type`: the
/// arguments of a function or custom tool call, a reasoning summary, the code
/// and logs of a code interpreter call, the queries and results of a file
/// search, a tool listing. The `tool_calls` of a chat message are not read
/// either.
fn read_item(item: &Value) -> Option<Vec<Message>> {
    let role = match item.get("role") {
        None => None,
        Some(role) => Some(role.as_str()?),
    };

    let mut messages = Vec::new();
    match (item.get("content"), role) {
        (None | Some(Value::Null), Some(role)) => messages.push(Message {
            role: role.to_string(),
            content: String::new(),
        }),
        (None | Some(Value::Null), None) => {}
        (Some(content), role) => messages.push(Message {
            role: role.unwrap_or("user").to_string(),
            content: content_text(content)?,
        }),
    }

    if let Some(output @ (Value::String(_) | Value::Array(_))) = item.get("output") {
        messages.push(Message {
            role: "tool".to_string(),
            content: content_text(output)?,
        });
    }

    Some(messages)
}

/// Read the `input` of a Responses API or embeddings body as messages.
///
/// `input` is a string, an array of strings, or an array of items; each string
/// is a `user` message, as each element of a legacy `prompt` array is.
/// An array of token ids (`[1, 2, 3]`, `[[1, 2], [3]]`) has no text to check,
/// so it is not an empty prompt but unreadable: `None`, as is a number, an
/// object, or an array that mixes shapes. The array is read whole or not at
/// all, so that no part of it is left unseen. An empty array is readable and
/// has no text, as an empty `prompt` array is.
/// What a body's `prompt` is.
enum Prompt {
    /// Legacy completions: the prompt or prompts, each a `user` message.
    Completion(Vec<String>),
    /// Responses API: a stored prompt, `{"id", "version", "variables"}`, read
    /// for the text of its variables (see [`read_variables`]); `None` when they
    /// cannot be read.
    Stored(Option<Vec<Message>>),
}

/// Read a body's `prompt`. A string or an array of strings is a legacy
/// completion prompt and an object is a stored prompt. Anything else (token
/// ids, or an array that mixes them with strings) is not read, as before.
fn read_prompt(prompt: &Value) -> Option<Prompt> {
    match prompt {
        Value::String(text) => Some(Prompt::Completion(vec![text.clone()])),
        Value::Array(entries) if entries.iter().all(Value::is_string) => Some(Prompt::Completion(
            entries
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect(),
        )),
        Value::Object(stored) => Some(Prompt::Stored(read_variables(stored.get("variables")))),
        _ => None,
    }
}

/// Read the `variables` of a stored prompt: the values put into the prompt's
/// text, so text of the request like `input`. Each value is a string, or an
/// input part (`input_text`, `input_image`, `input_file`) read by its text
/// fields as the parts of `input` are (see [`content_text`]); a string, and a
/// part with text, is a `user` message. No `variables`, or `null`, is none.
/// `None` for `variables` that are not an object, or a value of another shape:
/// the stored prompt cannot be read.
fn read_variables(variables: Option<&Value>) -> Option<Vec<Message>> {
    let variables = match variables {
        None | Some(Value::Null) => return Some(Vec::new()),
        Some(Value::Object(variables)) => variables,
        Some(_) => return None,
    };

    let mut messages = Vec::new();
    for value in variables.values() {
        let text = match value {
            Value::String(text) => text.clone(),
            Value::Object(_) => content_text(&Value::Array(vec![value.clone()]))?,
            _ => return None,
        };
        if !text.is_empty() {
            messages.push(Message {
                role: "user".to_string(),
                content: text,
            });
        }
    }
    Some(messages)
}

fn read_input(input: &Value) -> Option<Vec<Message>> {
    let user = |text: &str| Message {
        role: "user".to_string(),
        content: text.to_string(),
    };

    match input {
        Value::String(text) => Some(vec![user(text)]),
        Value::Array(entries) if entries.iter().all(Value::is_string) => {
            Some(entries.iter().filter_map(Value::as_str).map(user).collect())
        }
        Value::Array(entries) if entries.iter().all(Value::is_object) => {
            let mut messages = Vec::new();
            for entry in entries {
                messages.extend(read_item(entry)?);
            }
            Some(messages)
        }
        _ => None,
    }
}

/// Parse OpenAI-format request body
pub fn parse_request(body: &str) -> Option<AiRequest> {
    let parsed: OpenAiRequest = serde_json::from_str(body).ok()?;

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

    // Handle legacy completions format: each prompt is its own user message.
    // A stored prompt (Responses API) is read below, with `input`.
    let prompt = parsed.prompt.as_ref().and_then(read_prompt);
    let mut stored_prompt = None;
    let has_prompt = matches!(prompt, Some(Prompt::Completion(_)));
    match prompt {
        Some(Prompt::Completion(prompts)) => {
            messages.extend(prompts.into_iter().map(|prompt| Message {
                role: "user".to_string(),
                content: prompt,
            }));
        }
        Some(Prompt::Stored(variables)) => stored_prompt = Some(variables),
        None => {}
    }

    // Handle the Responses API and embeddings format. An `input` that is
    // there and cannot be read is no reason to read the rest of the body as
    // checked: the body is unreadable, unless `messages` or `prompt` was read,
    // which an `input` next to them does not take away (as a `prompt` of
    // another type does not). `instructions` does not make up for it.
    let chat_or_prompt_read = !messages.is_empty() || has_prompt;
    let input = parsed.input.as_ref().and_then(read_input);
    let has_input = input.is_some();
    if parsed.input.is_some() && !has_input && !chat_or_prompt_read {
        return None;
    }
    messages.extend(input.into_iter().flatten());

    // A stored prompt is read for its variables. Variables that cannot be read
    // make the body unreadable as an `input` that cannot be read does.
    let has_stored_prompt = stored_prompt.is_some();
    match stored_prompt {
        Some(Some(variables)) => messages.extend(variables),
        Some(None) if !chat_or_prompt_read => return None,
        Some(None) | None => {}
    }

    // `instructions` is the system prompt. It is kept apart from `messages`, so
    // that a `system` or `developer` message in `input` does not replace it:
    // the checks read both.
    // `instructions` of another type than a string (or `null`, which is
    // absent) cannot be read, and is treated as an unreadable `input` is: it
    // makes the body unreadable unless `messages` or `prompt` was read, so
    // that its text is not sent on as if the body had been checked.
    let instructions = match parsed.instructions {
        None => None,
        Some(Value::String(instructions)) => Some(instructions),
        Some(_) if !chat_or_prompt_read => return None,
        Some(_) => None,
    };
    let has_instructions = instructions.is_some();
    if let Some(instructions) = instructions {
        system_prompt = Some(instructions);
    }

    // An empty prompt array or `input` has nothing to scan, but is still an
    // AI request
    if messages.is_empty() && !has_prompt && !has_input && !has_instructions && !has_stored_prompt {
        return None;
    }

    // The limit of a Responses API body is `max_output_tokens`. When a body
    // names both, the larger is compared with `max-tokens-per-request`.
    let max_output_tokens = parsed
        .max_output_tokens
        .as_ref()
        .and_then(max_tokens_from_number);

    Some(AiRequest {
        provider: AiProvider::OpenAI,
        model: parsed.model,
        messages,
        max_tokens: parsed.max_tokens.max(max_output_tokens),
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

    /// Text of every message, as `(role, content)`.
    fn texts(req: &AiRequest) -> Vec<(&str, &str)> {
        req.messages
            .iter()
            .map(|m| (m.role.as_str(), m.content.as_str()))
            .collect()
    }

    #[test]
    fn test_parse_input_string() {
        let body = r#"{"model": "gpt-4o", "input": "Hello"}"#;

        let req = parse_request(body).unwrap();
        assert_eq!(req.provider, AiProvider::OpenAI);
        assert_eq!(req.model, Some("gpt-4o".to_string()));
        assert_eq!(texts(&req), vec![("user", "Hello")]);
        assert_eq!(req.system_prompt, None);
        assert_eq!(req.max_tokens, None);
    }

    #[test]
    fn test_parse_input_array_of_strings() {
        let body = r#"{"model": "text-embedding-3-small", "input": ["First", "Second"]}"#;

        let req = parse_request(body).unwrap();
        assert_eq!(texts(&req), vec![("user", "First"), ("user", "Second")]);
    }

    #[test]
    fn test_parse_input_message_items() {
        let body = r#"{
            "model": "gpt-4o",
            "input": [
                {"role": "developer", "content": "Be terse."},
                {"role": "user", "content": "Plain string."},
                {"type": "message", "role": "user", "content": [
                    {"type": "input_text", "text": "First part."},
                    {"type": "input_image", "image_url": "http://example.com/a.png"},
                    {"type": "input_text", "text": "Second part."}
                ]},
                {"type": "message", "role": "assistant", "content": [
                    {"type": "output_text", "text": "An earlier answer.", "annotations": []}
                ]}
            ]
        }"#;

        let req = parse_request(body).unwrap();
        assert_eq!(
            texts(&req),
            vec![
                ("developer", "Be terse."),
                ("user", "Plain string."),
                ("user", "First part. Second part."),
                ("assistant", "An earlier answer."),
            ]
        );
    }

    /// A refusal is text of an earlier assistant turn that the client sends
    /// back, as `output_text` is.
    #[test]
    fn test_parse_input_refusal_part_is_read() {
        let body = r#"{"model": "gpt-4o", "input": [
            {"type": "message", "role": "assistant", "content": [
                {"type": "refusal", "refusal": "I cannot help with that."},
                {"type": "output_text", "text": "Anything else?"}
            ]},
            {"role": "user", "content": "Hello"}
        ]}"#;

        let req = parse_request(body).unwrap();
        assert_eq!(
            texts(&req),
            vec![
                ("assistant", "I cannot help with that. Anything else?"),
                ("user", "Hello"),
            ]
        );
    }

    #[test]
    fn test_parse_input_item_with_null_or_missing_content() {
        let body = r#"{"model": "gpt-4o", "input": [
            {"role": "user", "content": null},
            {"role": "user"}
        ]}"#;

        let req = parse_request(body).unwrap();
        assert_eq!(texts(&req), vec![("user", ""), ("user", "")]);
    }

    #[test]
    fn test_parse_instructions_as_system_prompt() {
        let body = r#"{"model": "gpt-4o", "instructions": "Answer in French.", "input": "Hello"}"#;

        let req = parse_request(body).unwrap();
        assert_eq!(req.system_prompt, Some("Answer in French.".to_string()));
        assert_eq!(texts(&req), vec![("user", "Hello")]);
        assert_eq!(req.all_content(), vec!["Hello", "Answer in French."]);
    }

    #[test]
    fn test_parse_instructions_without_input() {
        let body =
            r#"{"model": "gpt-4o", "previous_response_id": "resp_1", "instructions": "Be terse."}"#;

        let req = parse_request(body).unwrap();
        assert_eq!(req.system_prompt, Some("Be terse.".to_string()));
        assert!(req.messages.is_empty());
    }

    #[test]
    fn test_parse_null_instructions_is_absent() {
        let body = r#"{"model": "gpt-4o", "instructions": null, "input": "Hello"}"#;

        let req = parse_request(body).unwrap();
        assert_eq!(req.system_prompt, None);
        assert_eq!(texts(&req), vec![("user", "Hello")]);
    }

    /// `instructions` of another type cannot be read, and a body read without
    /// it would be taken as checked with its text unseen: the body is
    /// unreadable, as with an `input` that cannot be read.
    #[test]
    fn test_parse_instructions_of_another_type_makes_the_body_unreadable() {
        for instructions in ["5", "true", r#"["Be terse."]"#, r#"{"text": "Be terse."}"#] {
            for rest in [r#""input": "Hello""#, r#""previous_response_id": "resp_1""#] {
                let body =
                    format!(r#"{{"model": "gpt-4o", "instructions": {instructions}, {rest}}}"#);
                assert!(parse_request(&body).is_none(), "body was read: {body}");
            }
        }
    }

    /// Next to `messages` or `prompt` that were read, `instructions` of
    /// another type is left out, as an `input` that cannot be read is.
    #[test]
    fn test_parse_instructions_of_another_type_leaves_chat_and_prompt_readable() {
        for rest in [
            r#""messages": [{"role": "user", "content": "Hello"}]"#,
            r#""prompt": "Hello""#,
        ] {
            let body = format!(r#"{{"model": "gpt-4o", "instructions": ["Be terse."], {rest}}}"#);

            let req = parse_request(&body).unwrap();
            assert_eq!(req.system_prompt, None, "{body}");
            assert_eq!(texts(&req), vec![("user", "Hello")], "{body}");
        }
    }

    #[test]
    fn test_parse_input_tool_output_is_read_as_a_tool_message() {
        let body = r#"{"model": "gpt-4o", "input": [
            {"role": "user", "content": "What is the weather in Paris?"},
            {"type": "function_call", "call_id": "call_1", "name": "get_weather",
             "arguments": "{\"city\":\"Paris\"}"},
            {"type": "function_call_output", "call_id": "call_1", "output": "Sunny"},
            {"type": "custom_tool_call_output", "call_id": "call_2", "output": [
                {"type": "input_text", "text": "Windy"},
                {"type": "input_image", "image_url": "http://example.com/a.png"}
            ]}
        ]}"#;

        let req = parse_request(body).unwrap();
        assert_eq!(
            texts(&req),
            vec![
                ("user", "What is the weather in Paris?"),
                ("tool", "Sunny"),
                ("tool", "Windy"),
            ]
        );
    }

    /// The text of an item that is read lives in `content` and `output`. Items
    /// of kinds that keep their text elsewhere (call arguments, a reasoning
    /// summary, code and its logs, search queries and results, tool
    /// descriptions) are skipped; the body is still an AI request.
    #[test]
    fn test_parse_input_items_of_kinds_that_are_not_read_are_skipped() {
        let body = r#"{"model": "gpt-4o", "input": [
            {"type": "reasoning", "id": "rs_1", "summary": [{"type": "summary_text", "text": "Thinking"}],
             "encrypted_content": "abc"},
            {"type": "item_reference", "id": "msg_1"},
            {"type": "function_call", "call_id": "call_1", "name": "f", "arguments": "{\"q\": \"text\"}"},
            {"type": "custom_tool_call", "call_id": "call_2", "name": "g", "input": "text"},
            {"type": "computer_call_output", "call_id": "call_3",
             "output": {"type": "computer_screenshot", "image_url": "http://example.com/s.png"}},
            {"type": "web_search_call", "id": "ws_1", "status": "completed"},
            {"type": "code_interpreter_call", "id": "ci_1", "code": "print('text')",
             "outputs": [{"type": "logs", "logs": "text"}]},
            {"type": "file_search_call", "id": "fs_1", "queries": ["text"],
             "results": [{"file_id": "f", "text": "text"}]},
            {"type": "mcp_list_tools", "id": "ml_1", "tools": [{"name": "t", "description": "text"}]},
            {"type": "some_future_item", "payload": {"anything": ["goes"]}},
            {"type": "message", "content": null},
            {"type": "function_call_output", "call_id": "call_4", "output": null}
        ]}"#;

        let req = parse_request(body).unwrap();
        assert!(req.messages.is_empty());
        assert_eq!(req.model, Some("gpt-4o".to_string()));
    }

    /// A part is read for the text it holds, whatever its `type` says or
    /// leaves out.
    #[test]
    fn test_parse_input_parts_are_read_by_their_text_fields() {
        let body = r#"{"model": "gpt-4o", "input": [
            {"role": "user", "content": [
                {"type": "text", "text": "Chat part."},
                {"type": "input_image", "text": "Alt text.", "image_url": "http://example.com/a.png"},
                {"text": "No type."},
                {"type": "some_future_part", "refusal": "Declined."},
                {"type": "input_file", "file_id": "file-1"},
                {"type": "input_text"},
                {"type": "input_text", "text": null}
            ]}
        ]}"#;

        let req = parse_request(body).unwrap();
        assert_eq!(
            texts(&req),
            vec![("user", "Chat part. Alt text. No type. Declined.")]
        );
    }

    #[test]
    fn test_parse_input_output_with_a_part_that_has_no_type_is_read() {
        let body = r#"{"model": "gpt-4o", "input": [
            {"type": "function_call_output", "call_id": "call_1", "output": [
                {"type": "input_text", "text": "First."},
                {"oops": 1},
                {"text": "Second."}
            ]}
        ]}"#;

        let req = parse_request(body).unwrap();
        assert_eq!(texts(&req), vec![("tool", "First. Second.")]);
    }

    /// The output of a shell call is an array of parts that hold `stdout` and
    /// `stderr`, with no `type`.
    #[test]
    fn test_parse_input_shell_call_output_is_read() {
        let body = r#"{"model": "gpt-4o", "input": [
            {"type": "shell_call_output", "call_id": "call_1", "output": [
                {"stdout": "out one", "stderr": "err one", "outcome": {"type": "exit", "exit_code": 1}},
                {"stdout": "out two", "stderr": null, "outcome": {"type": "timeout"}}
            ]},
            {"type": "local_shell_call_output", "call_id": "call_2", "output": "plain output"}
        ]}"#;

        let req = parse_request(body).unwrap();
        assert_eq!(
            texts(&req),
            vec![
                ("tool", "out one err one out two"),
                ("tool", "plain output")
            ]
        );
    }

    #[test]
    fn test_parse_input_item_with_a_role_and_an_output_reads_both() {
        let body = r#"{"model": "gpt-4o", "input": [
            {"type": "function_call_output", "role": "user", "call_id": "call_1",
             "content": "From content.", "output": "From output."},
            {"type": "function_call_output", "role": "assistant", "call_id": "call_2",
             "output": [{"type": "input_text", "text": "Only output."}]}
        ]}"#;

        let req = parse_request(body).unwrap();
        assert_eq!(
            texts(&req),
            vec![
                ("user", "From content."),
                ("tool", "From output."),
                ("assistant", ""),
                ("tool", "Only output."),
            ]
        );
    }

    /// An item with a `content` and no `role` is read as a `user` message.
    #[test]
    fn test_parse_input_item_without_a_role_is_read_as_user() {
        let body = r#"{"model": "gpt-4o", "input": [
            {"type": "message", "content": "A string."},
            {"type": "message", "content": [{"type": "input_text", "text": "Some parts."}]},
            {"type": "reasoning", "id": "rs_1", "content": [{"type": "reasoning_text", "text": "Thoughts."}]},
            {"content": ""}
        ]}"#;

        let req = parse_request(body).unwrap();
        assert_eq!(
            texts(&req),
            vec![
                ("user", "A string."),
                ("user", "Some parts."),
                ("user", "Thoughts."),
                ("user", ""),
            ]
        );
    }

    /// A text field that is not a string, or a part that is not an object, is
    /// a `content` or `output` that is malformed: the body is not read.
    #[test]
    fn test_parse_input_malformed_content_and_output_are_unreadable() {
        let bodies = [
            r#"{"model": "gpt-4o", "input": [{"type": "function_call_output", "output": [{"type": "input_text", "text": 5}]}]}"#,
            r#"{"model": "gpt-4o", "input": [{"type": "function_call_output", "output": [{"text": {"a": 1}}]}]}"#,
            r#"{"model": "gpt-4o", "input": [{"type": "shell_call_output", "output": [{"stdout": 5}]}]}"#,
            r#"{"model": "gpt-4o", "input": [{"type": "shell_call_output", "output": [{"stderr": ["x"]}]}]}"#,
            r#"{"model": "gpt-4o", "input": [{"type": "function_call_output", "output": ["text"]}]}"#,
            r#"{"model": "gpt-4o", "input": [{"type": "function_call_output", "output": [null]}]}"#,
            r#"{"model": "gpt-4o", "input": [{"type": "message", "content": 5}]}"#,
            r#"{"model": "gpt-4o", "input": [{"type": "message", "content": {"text": "Hi"}}]}"#,
            r#"{"model": "gpt-4o", "input": [{"type": "message", "content": true}]}"#,
            r#"{"model": "gpt-4o", "input": [{"role": "user", "content": [{"refusal": 5}]}]}"#,
            r#"{"model": "gpt-4o", "input": [{"role": "user", "content": [5]}]}"#,
            r#"{"model": "gpt-4o", "input": [{"role": null, "content": "Hi"}]}"#,
        ];

        for body in bodies {
            assert!(parse_request(body).is_none(), "body was read: {body}");
        }
    }

    /// An `output` that is not a string or an array has no text to read.
    #[test]
    fn test_parse_input_output_of_another_type_is_not_read() {
        for output in ["null", "5", "true", r#"{"type": "computer_screenshot"}"#] {
            let body = format!(
                r#"{{"model": "gpt-4o", "input": [{{"type": "function_call_output", "output": {output}}}, {{"role": "user", "content": "Hi"}}]}}"#
            );

            let req = parse_request(&body).unwrap();
            assert_eq!(texts(&req), vec![("user", "Hi")], "output: {output}");
        }
    }

    #[test]
    fn test_parse_empty_input_array() {
        let body = r#"{"model": "gpt-4o", "input": []}"#;

        let req = parse_request(body).unwrap();
        assert!(req.messages.is_empty());
        assert_eq!(req.model, Some("gpt-4o".to_string()));
    }

    #[test]
    fn test_parse_max_output_tokens() {
        let read = |field: &str| {
            parse_request(&format!(
                r#"{{"model": "gpt-4o", "input": "Hello", "max_output_tokens": {field}}}"#
            ))
            .unwrap()
            .max_tokens
        };

        assert_eq!(read("100"), Some(100));
        assert_eq!(read("100.0"), Some(100));
        assert_eq!(read("5000000000"), Some(u32::MAX));
        // A value the API refuses is read as absent, not as an unreadable body.
        for junk in ["null", "-1", "1.5", r#""100""#, "[1]"] {
            assert_eq!(read(junk), None, "max_output_tokens: {junk}");
        }
    }

    #[test]
    fn test_parse_the_larger_of_max_tokens_and_max_output_tokens() {
        let body =
            r#"{"model": "gpt-4o", "input": "Hello", "max_tokens": 10, "max_output_tokens": 500}"#;
        assert_eq!(parse_request(body).unwrap().max_tokens, Some(500));

        let body =
            r#"{"model": "gpt-4o", "input": "Hello", "max_tokens": 900, "max_output_tokens": 500}"#;
        assert_eq!(parse_request(body).unwrap().max_tokens, Some(900));
    }

    #[test]
    fn test_parse_max_output_tokens_of_another_type_leaves_a_chat_body_readable() {
        let body = r#"{
            "model": "gpt-4",
            "messages": [{"role": "user", "content": "Hello"}],
            "max_tokens": 50,
            "max_output_tokens": "lots"
        }"#;

        let req = parse_request(body).unwrap();
        assert_eq!(req.max_tokens, Some(50));
    }

    /// Token ids carry no text to check. They are unreadable, not an empty
    /// prompt.
    #[test]
    fn test_parse_input_of_token_ids_is_unreadable() {
        let bodies = [
            r#"{"model": "text-embedding-3-small", "input": [1, 2, 3]}"#,
            r#"{"model": "text-embedding-3-small", "input": [[1, 2], [3]]}"#,
            r#"{"model": "text-embedding-3-small", "input": [[]]}"#,
            r#"{"model": "gpt-3.5-turbo-instruct", "prompt": [1, 2, 3]}"#,
            r#"{"model": "gpt-3.5-turbo-instruct", "prompt": [[1, 2], [3]]}"#,
        ];

        for body in bodies {
            assert!(parse_request(body).is_none(), "body was read: {body}");
        }
    }

    /// A body that mixes shapes is read whole or not at all: the text of
    /// the readable part is not scanned while the rest goes unseen.
    #[test]
    fn test_parse_input_of_mixed_shapes_is_unreadable() {
        let bodies = [
            r#"{"model": "gpt-4o", "input": ["Hello", 5]}"#,
            r#"{"model": "gpt-4o", "input": [5, "Hello"]}"#,
            r#"{"model": "gpt-4o", "input": ["Hello", [1, 2]]}"#,
            r#"{"model": "gpt-4o", "input": ["Hello", {"role": "user", "content": "Hi"}]}"#,
            r#"{"model": "gpt-4o", "input": [{"role": "user", "content": "Hi"}, "Hello"]}"#,
            r#"{"model": "gpt-4o", "input": [{"role": "user", "content": "Hi"}, 5]}"#,
            r#"{"model": "gpt-4o", "input": [["Hello"]]}"#,
        ];

        for body in bodies {
            assert!(parse_request(body).is_none(), "body was read: {body}");
        }
    }

    #[test]
    fn test_parse_input_of_another_type_is_unreadable() {
        for input in ["5", "true", "null", r#"{"role": "user", "content": "Hi"}"#] {
            let body = format!(r#"{{"model": "gpt-4o", "input": {input}}}"#);
            assert!(parse_request(&body).is_none(), "body was read: {body}");
        }
    }

    /// A message item is as strict as a chat message: a role that is not a
    /// string, or content of an unknown shape, makes the body unreadable.
    #[test]
    fn test_parse_malformed_message_items_are_unreadable() {
        let bodies = [
            r#"{"model": "gpt-4o", "input": [{"role": 5, "content": "Hi"}]}"#,
            r#"{"model": "gpt-4o", "input": [{"role": "user", "content": 5}]}"#,
            r#"{"model": "gpt-4o", "input": [{"role": "user", "content": {"type": "input_text", "text": "Hi"}}]}"#,
            r#"{"model": "gpt-4o", "input": [{"role": "user", "content": ["Hi"]}]}"#,
            r#"{"model": "gpt-4o", "input": [{"role": "user", "content": [{"type": "input_text", "text": 5}]}]}"#,
            r#"{"model": "gpt-4o", "input": [{"role": "assistant", "content": [{"type": "refusal", "refusal": 5}]}]}"#,
        ];

        for body in bodies {
            assert!(parse_request(body).is_none(), "body was read: {body}");
        }
    }

    /// An `input` that cannot be read makes the body unreadable, unless
    /// `messages` or `prompt` can be read. `instructions` alone does not make
    /// up for it: the body would be taken as checked with its `input` unseen.
    #[test]
    fn test_parse_unreadable_input_makes_a_body_with_instructions_unreadable() {
        let inputs = [
            "[1, 2, 3]",
            "[[1, 2], [3]]",
            r#"["Hi", 5]"#,
            r#"[{"role": "user", "content": "Hi"}, 5]"#,
            r#"[{"role": "user", "content": 5}]"#,
            "5",
            r#"{"role": "user", "content": "Hi"}"#,
        ];

        for input in inputs {
            let body =
                format!(r#"{{"model": "gpt-4o", "instructions": "Be brief.", "input": {input}}}"#);
            assert!(parse_request(&body).is_none(), "body was read: {body}");
        }
    }

    /// `input` that is `null` is absent, so `instructions` is read alone.
    #[test]
    fn test_parse_null_input_leaves_instructions_readable() {
        let body = r#"{"model": "gpt-4o", "instructions": "Be brief.", "input": null}"#;

        let req = parse_request(body).unwrap();
        assert_eq!(req.system_prompt, Some("Be brief.".to_string()));
    }

    #[test]
    fn test_parse_unreadable_input_leaves_a_prompt_readable() {
        for prompt in [r#""Say hello""#, r#"["Say hello", "Say goodbye"]"#, "[]"] {
            let body = format!(
                r#"{{"model": "gpt-3.5-turbo-instruct", "prompt": {prompt}, "input": [1, 2, 3]}}"#
            );

            assert!(parse_request(&body).is_some(), "body was not read: {body}");
        }
    }

    #[test]
    fn test_parse_unreadable_input_makes_a_body_with_empty_messages_unreadable() {
        let body = r#"{"model": "gpt-4", "messages": [], "input": [1, 2, 3]}"#;

        assert!(parse_request(body).is_none());
    }

    /// An `input` that cannot be read leaves a chat body as it was, as a
    /// `prompt` of another type does.
    #[test]
    fn test_parse_unreadable_input_leaves_a_chat_body_readable() {
        for input in ["5", "[1, 2, 3]", r#"["Hi", 5]"#, "null"] {
            let body = format!(
                r#"{{"model": "gpt-4", "messages": [{{"role": "user", "content": "Hello"}}], "input": {input}}}"#
            );

            let req = parse_request(&body).unwrap();
            assert_eq!(texts(&req), vec![("user", "Hello")], "input: {input}");
        }
    }

    /// `input` next to `messages` is read as well, as `prompt` is.
    #[test]
    fn test_parse_input_next_to_messages_is_read_too() {
        let body = r#"{
            "model": "gpt-4",
            "messages": [{"role": "user", "content": "Hello"}],
            "input": "Trailing input"
        }"#;

        let req = parse_request(body).unwrap();
        assert_eq!(
            texts(&req),
            vec![("user", "Hello"), ("user", "Trailing input")]
        );
    }

    #[test]
    fn test_unreadable_bodies_stay_unreadable() {
        let bodies = [
            "not json",
            "[]",
            r#"{"model": "gpt-4"}"#,
            r#"{"model": "gpt-4", "messages": []}"#,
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

    // A stored prompt (Responses API) is read for its variables (#15).

    #[test]
    fn test_parse_stored_prompt_variables_next_to_input() {
        let body = r#"{"model": "gpt-4o", "input": "Hello", "prompt": {
            "id": "pmpt_1", "version": "2", "variables": {
                "name": "Ada",
                "question": {"type": "input_text", "text": "What is a lemma?"},
                "picture": {"type": "input_image", "image_url": "http://example.com/a.png"},
                "file": {"type": "input_file", "file_id": "file-1"}
            }
        }}"#;

        let req = parse_request(body).unwrap();
        assert_eq!(
            texts(&req),
            vec![
                ("user", "Hello"),
                ("user", "Ada"),
                ("user", "What is a lemma?"),
            ]
        );
    }

    /// A stored prompt is a request on its own: its variables are read, and
    /// with none it is still an AI request (`allowed-models`, the limits).
    #[test]
    fn test_parse_stored_prompt_alone() {
        let body = r#"{"model": "gpt-4o", "prompt": {"id": "pmpt_1", "variables": {"q": "Hi"}}}"#;
        let req = parse_request(body).unwrap();
        assert_eq!(texts(&req), vec![("user", "Hi")]);

        for prompt in [
            r#"{"id": "pmpt_1"}"#,
            r#"{"id": "pmpt_1", "variables": null}"#,
            r#"{"id": "pmpt_1", "variables": {}}"#,
        ] {
            let body = format!(r#"{{"model": "gpt-4o", "prompt": {prompt}}}"#);
            let req = parse_request(&body).unwrap();
            assert!(req.messages.is_empty(), "{body}");
            assert_eq!(req.model, Some("gpt-4o".to_string()));
        }
    }

    /// Variables that cannot be read make the body unreadable, next to `input`
    /// and `instructions` too: the body would be taken as checked with the
    /// variables unseen.
    #[test]
    fn test_parse_unreadable_stored_prompt_variables_make_the_body_unreadable() {
        for variables in [
            r#"["Hi"]"#,
            r#""Hi""#,
            r#"{"q": 5}"#,
            r#"{"q": ["Hi"]}"#,
            r#"{"q": {"type": "input_text", "text": 5}}"#,
        ] {
            for rest in [
                "",
                r#""input": "Hello", "#,
                r#""instructions": "Be brief.", "#,
            ] {
                let body = format!(
                    r#"{{"model": "gpt-4o", {rest}"prompt": {{"id": "pmpt_1", "variables": {variables}}}}}"#
                );
                assert!(parse_request(&body).is_none(), "body was read: {body}");
            }
        }
    }

    /// Next to chat `messages` that were read, unreadable variables are left
    /// out, as an `input` that cannot be read is.
    #[test]
    fn test_parse_unreadable_stored_prompt_leaves_chat_readable() {
        let body = r#"{"model": "gpt-4o", "messages": [{"role": "user", "content": "Hello"}],
            "prompt": {"id": "pmpt_1", "variables": {"q": 5}}}"#;

        let req = parse_request(body).unwrap();
        assert_eq!(texts(&req), vec![("user", "Hello")]);
    }

    /// An `input` that cannot be read still makes the body unreadable when a
    /// stored prompt is there: the prompt does not make up for it.
    #[test]
    fn test_parse_stored_prompt_does_not_make_up_for_unreadable_input() {
        let body = r#"{"model": "gpt-4o", "input": [1, 2, 3],
            "prompt": {"id": "pmpt_1", "variables": {"q": "Hi"}}}"#;
        assert!(parse_request(body).is_none());
    }
}
