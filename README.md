<p align="center">
  <a href="https://zentinelproxy.io">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/zentinelproxy/design/main/marks/readme/zentinel-agent-ai-gateway-dark.webp">
      <img alt="Zentinel AI gateway agent: Inspects LLM requests on their way out." src="https://raw.githubusercontent.com/zentinelproxy/design/main/marks/readme/zentinel-agent-ai-gateway-light.webp">
    </picture>
  </a>
</p>

<h3 align="center">AI gateway agent</h3>

<p align="center">Pattern-based checks on OpenAI, Azure OpenAI and Anthropic API requests: prompt injection, jailbreaks, PII, model allowlist, token and rate limits, run on the request body.</p>

<p align="center">
  <a href="https://github.com/zentinelproxy/zentinel-agent-ai-gateway/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/zentinelproxy/zentinel-agent-ai-gateway/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-9b4d8a?style=flat&amp;labelColor=1f161e">
  <img alt="Rust 1.94.1+" src="https://img.shields.io/badge/rust-1.94.1%2B-f68d31?style=flat&amp;labelColor=1f161e&amp;logo=rust&amp;logoColor=white">
  <img alt="Agent protocol v2" src="https://img.shields.io/badge/agent%20protocol-v2-f68d31?style=flat&amp;labelColor=1f161e">
</p>

<p align="center">
  <a href="https://registry.zentinelproxy.io/ai-gateway/">Registry</a> &middot;
  <a href="https://docs.zentinelproxy.io">Docs</a> &middot;
  <a href="https://github.com/zentinelproxy">All repositories</a>
</p>

For teams that put an LLM API behind Zentinel and want a first, cheap filter in
front of it. The agent detects the provider from the request path, parses the
JSON body once it has all of it, and checks the messages, `input` and system
prompt against fixed regular expressions, the model against an allowlist and the
requested `max_tokens` (`max_output_tokens` for the Responses API) against a
limit. A failed check blocks with 403 (429 for rate limits, 400 for schema
errors); with `--block-mode` off, detections are only logged and tagged. A body
the agent cannot read as an AI request is not checked, so it is refused with 400
unless `--fail-open` is set (see [Bodies the agent cannot read](#bodies-the-agent-cannot-read)).
If the agent cannot be reached, the filter's `failure-mode` decides; the quick
start uses `closed`.

The detectors are regular expressions, not a model. They catch the well-known
phrasings and miss paraphrases, and some patterns over-match (see
[How it works](#how-it-works)). Start in detect-only mode and read the logs
before you block.

## Quick start

```bash
cargo install --git https://github.com/zentinelproxy/zentinel-agent-ai-gateway
zentinel-ai-gateway-agent --socket /tmp/zentinel-ai-gateway.sock
```

```kdl
system {
    worker-threads 0
}

listeners {
    listener "http" {
        address "0.0.0.0:8080"
        protocol "http"
    }
}

upstreams {
    upstream "llm" {
        target "127.0.0.1:3000"
    }
}

agents {
    agent "ai-gateway" type="custom" {
        unix-socket "/tmp/zentinel-ai-gateway.sock"
        events "request_headers" "request_body"
        request-body-mode "buffer"
        max-request-body-bytes 1048576
        timeout-ms 500
    }
}

filters {
    filter "ai-gateway" {
        type "agent"
        agent "ai-gateway"
        failure-mode "closed"
    }
}

routes {
    route "llm" {
        matches { path-prefix "/v1/" }
        upstream "llm"
        filters "ai-gateway"
    }
}
```

The agent decides on the request body, so `request_body` must be in `events`;
with `request_headers` alone it allows everything. `request_headers` must be in
it too: without the headers the agent refuses every body (see
[Bodies without request state](#bodies-without-request-state)).

This route sends everything under `/v1/` to the agent. From 0.4.0 a body the
agent cannot read as an AI request (a file upload to `/v1/files`, a JSON body of
another API, token ids) is refused with 400 unless `--fail-open` is set; see
[Bodies the agent cannot read](#bodies-the-agent-cannot-read).

## Install

In the Zentinel bundle from 26.10_8: `zentinel bundle install ai-gateway`
installs the `0.3.0` release the bundle lock pins, built from its tag and
smoke-tested behind a real Zentinel for `linux-x86_64`, `linux-aarch64` and
`darwin-aarch64`. Zentinel binaries up to 0.6.50 (26.10_7) keep a compiled-in
lock that does not list ai-gateway, so there the command fails.

### From source (recommended)

```bash
cargo install --git https://github.com/zentinelproxy/zentinel-agent-ai-gateway
```

Installs the `zentinel-ai-gateway-agent` binary. Needs Rust 1.94.1 or newer and
`protoc`. Or clone and build:

```bash
git clone https://github.com/zentinelproxy/zentinel-agent-ai-gateway
cd zentinel-agent-ai-gateway
cargo build --release   # target/release/zentinel-ai-gateway-agent
```

### Container image (build locally)

No image is published. The `Dockerfile` packages a binary you built first:

```bash
cargo build --release
cp target/release/zentinel-ai-gateway-agent .
docker build --target prebuilt -t zentinel-ai-gateway-agent .
```

The image sets `SOCKET_PATH`, which the agent does not read; pass `--socket`
or `AGENT_SOCKET`.

## Configuration

Every option is a flag with an environment variable. An `agent { config { ... } }`
block in the Zentinel configuration can override them; see
[Configuration from Zentinel](#configuration-from-zentinel).

| Option | Default | Meaning |
|---|---|---|
| `--socket` | `/tmp/zentinel-ai-gateway.sock` | Unix socket to listen on. Env `AGENT_SOCKET`. |
| `--grpc-address` | unset | Listen on gRPC at this address (e.g. `0.0.0.0:50051`) instead of the socket. Env `GRPC_ADDRESS`. |
| `--prompt-injection` | `true` | Prompt injection detection. Env `PROMPT_INJECTION`. |
| `--jailbreak-detection` | `true` | Jailbreak detection. Env `JAILBREAK_DETECTION`. |
| `--pii-detection` | `true` | PII detection. Env `PII_DETECTION`. |
| `--pii-action` | `log` | `block`, `redact` or `log`. `redact` masks the PII in the request body before it is forwarded (see [PII redaction](#pii-redaction)). Env `PII_ACTION`. |
| `--schema-validation` | `false` | Validate the body against the provider's request schema. Env `SCHEMA_VALIDATION`. |
| `--allowed-models` | empty (all) | Comma-separated model allowlist. A model is allowed when its name contains a listed name, so `gpt-4` also allows `gpt-4o`. A name that is only part of a listed name (`gpt` for `gpt-4o`) and an empty `model` are refused; a body without `model` (Azure OpenAI) is not checked. A value with no usable entry (`,`, a blank) stops the agent at startup, as it is refused in the `config` block. Env `ALLOWED_MODELS`. |
| `--max-tokens` | `0` (no limit) | Block requests whose `max_tokens` or `max_output_tokens` field exceeds this. Requests without the field pass. Env `MAX_TOKENS`. |
| `--add-cost-headers` | `true` | Add `X-AI-Gateway-Cost-Estimated`. Env `ADD_COST_HEADERS`. |
| `--block-mode` | `true` | Block on prompt injection, jailbreak, PII (with `block`) and schema errors. `false` logs and tags only; a body the agent cannot read is refused all the same. Env `BLOCK_MODE`. |
| `--fail-open` | `false` | Allow a body that is not valid UTF-8, or that the agent cannot read as an AI request, instead of answering 400 (see [Bodies the agent cannot read](#bodies-the-agent-cannot-read)). Env `FAIL_OPEN`. |
| `--rate-limit-requests` | `0` (off) | Requests per minute per client IP. Env `RATE_LIMIT_REQUESTS`. |
| `--rate-limit-tokens` | `0` (off) | Estimated tokens per minute per client IP. Env `RATE_LIMIT_TOKENS`. |
| `--verbose`, `-v` | `false` | Debug logging. Env `VERBOSE`. |

The boolean options are switches: passing the flag sets it to `true`, and
`--block-mode false` is rejected. To turn off one that defaults to `true`, use
its environment variable, e.g. `BLOCK_MODE=false` or `JAILBREAK_DETECTION=false`.

The model allowlist, the token limit and rate limits block even with
`--block-mode` off, and so does a body the agent cannot read (unless
`--fail-open` is set).

### Configuration from Zentinel

Zentinel 26.10_8 and later send the agent's `config { }` block on every
connection: once for each pooled connection at startup, and again on every
reconnect (releases up to 0.6.50 never delivered it). The agent must answer
each one; it applies the block by one rule:

- **Merge, don't replace.** The block overlays the flags and environment the
  agent was started with. A key the block leaves out keeps its flag value; the
  same block always yields the same settings.
- **Idempotent.** A block identical to the one already applied (compared by a
  hash of its canonical JSON) changes nothing. When a block does change
  settings, rate-limit usage carries over: clients keep what they have used in
  the current window, and only the limits change. A reconnect never hands a
  client a fresh allowance.
- **Strict.** An unknown key (a typo such as `rate-limit-request`), a value of
  the wrong type, an invalid `pii-action`, or an `allowed-models` value with no
  usable entries rejects the whole block: the agent answers the Configure with
  failure, keeps its current settings and logs the reason. The proxy then does
  not use the agent (the connection fails with an ERROR log and is retried;
  meanwhile its filters' `failure-mode` applies, `closed` answering 503).
- **No secrets in logs.** The agent logs the block's hash and the names of the
  keys whose value changed, never the block itself.

Keys (all optional): `prompt-injection-enabled`, `pii-detection-enabled`,
`pii-action`, `jailbreak-detection-enabled`, `schema-validation-enabled`,
`max-tokens-per-request` (`0` = no limit), `add-cost-headers`,
`allowed-models` (one string, comma-separated, or several arguments),
`block-mode`, `fail-open`, `rate-limit-requests`, `rate-limit-tokens`.

```kdl
agent "ai-gateway" type="custom" {
    unix-socket "/tmp/zentinel-ai-gateway.sock"
    config {
        pii-action "block"
        allowed-models "gpt-4o" "claude-3-5-sonnet"
        rate-limit-requests 60
    }
}
```

Full reference: <https://registry.zentinelproxy.io/ai-gateway/>

## How it works

On `request_headers` the agent detects the provider and stores it; on the last
body chunk it runs the checks in this order: schema validation, model
allowlist, `max_tokens` limit, rate limit, prompt injection, jailbreak, PII.

- **Provider detection** by path only: `/openai/deployments/` is Azure OpenAI;
  `/v1/chat/completions`, `/v1/completions`, `/v1/responses` and
  `/v1/embeddings` are OpenAI; `/v1/messages` and `/v1/complete` are Anthropic.
  Anything else is parsed as OpenAI, then Anthropic, and is refused with 400 if
  neither fits, unless `--fail-open` is set (see
  [Bodies the agent cannot read](#bodies-the-agent-cannot-read)).
- **What is read**: the text the checks run on comes from
  - `messages` (chat completions), where a message's `content` is a string or
    an array of parts and only the `text` parts are read;
  - `prompt`: in legacy completions a string or an array of strings; in a
    Responses request a stored prompt (`{"id", "version", "variables"}`),
    whose `variables` are read, each a `user` message: a value is a string,
    or a part read as the parts of `input` are. `variables` that are not an
    object, or a value of another shape, make the body unreadable as a
    malformed `input` does (a stored prompt does not make up for an `input`
    that is not read, nor the other way round). The stored prompt's own text
    is kept by the provider and is not seen here;
  - `input` (Responses API and embeddings): a string, an array of strings, or
    an array of items. Of an item, two fields are read:
    - `content` (a string or an array of parts) is read as a message of the
      item's `role`, or of `user` when the item has no `role`;
    - `output` (a string or an array of parts, as on `function_call_output`
      and `shell_call_output`) is read as a `tool` message. An `output` that
      is an object (a screenshot) or `null` has no text.

    An item with both is read as both. In an array of parts, every part must
    be an object, and the `text`, `refusal`, `stdout` and `stderr` of each
    are read whatever its `type` is, or whether it has one. A part with no
    such field (an image, a file) has no text. A part that is not an object,
    or a text field that is neither a string nor `null`, makes the `input`
    unreadable;
  - `instructions` (Responses API), a string, read as the system prompt;
  - `system` (Anthropic).

  Not read: any field of an item other than `content` and `output`, such as
  the arguments of a `function_call` or the `input` of a `custom_tool_call`, a
  `reasoning` item's `summary`, the `code` and `outputs` of a
  `code_interpreter_call`, the `queries` and `results` of a `file_search_call`,
  the `tools` of an `mcp_list_tools`. (The `tool_calls` of a chat message are
  not read either.) Also not read: the `tools` of a request.

  An `input` of token ids (`[1, 2, 3]` or `[[1, 2], [3]]`, which embeddings
  accept) has no text to check and is not read: it is not an empty prompt. An
  `input` that mixes strings, ids or items, or holds a malformed item, is not
  read either. When a body has an `input` that is not read, the body is not
  read at all, unless `messages` or `prompt` can be read: those are read as
  they are, and `instructions` alone does not make up for the `input`. The
  same holds for an `instructions` that is neither a string nor `null`. The
  limit compared with `max-tokens-per-request` is the larger of `max_tokens`
  and `max_output_tokens`; embeddings have neither.
- **Prompt injection**: phrases such as "ignore previous instructions",
  "you are now a", "system prompt:", `[INST]`, `<<SYS>>`, and requests to
  reveal the system prompt.
- **Jailbreak**: DAN and variants, "developer mode" and similar, "bypass your
  restrictions", "hypothetically speaking". The `STAN` and `DUDE` patterns have
  no word boundaries, so ordinary words such as "understand" or "standard" match
  them; expect false positives until that is fixed.
- **PII**: email, US SSN (`123-45-6789`), US phone numbers, 16-digit card
  numbers (no Luhn check), and IPv4 addresses outside `127.`, `10.`, `192.168.`
  and `0.` (172.16/12 is reported).
- **Schema validation**: OpenAI chat completions, OpenAI legacy completions,
  OpenAI Responses and embeddings, and Anthropic messages. A body with
  `messages` is validated as chat, else one with `input`, `instructions` or a
  stored `prompt` (an object) as Responses or embeddings, else one with
  `prompt` as a legacy completion. An
  OpenAI chat message needs a `content` (it may be `null`), except an assistant
  message with a non-empty `tool_calls` array, which may leave it out. A
  Responses or embeddings body needs a `model` and an `input` (or, without
  `input`, a string `instructions` or a stored `prompt`); `input` may be token
  ids, which are valid but not read, so the body is unreadable and
  follows `--fail-open`.
- **Token estimate**: about four characters per token, over the messages and
  system prompt. Cost estimates use a fixed per-model price table in
  `src/lib.rs` and are rough.
- **Rate limits**: a 60-second window per client IP, in memory, per agent
  process.

Headers the agent returns:

| Header | When |
|---|---|
| `X-AI-Gateway-Provider`, `X-AI-Gateway-Model`, `X-AI-Gateway-Tokens-Estimated`, `X-AI-Gateway-Cost-Estimated`, `X-AI-Gateway-PII-Detected`, `X-AI-Gateway-PII-Redacted`, `X-AI-Gateway-Schema-Valid` | Request headers on an allowed request |
| `X-RateLimit-Limit-Requests`, `X-RateLimit-Remaining-Requests`, `X-RateLimit-Limit-Tokens`, `X-RateLimit-Remaining-Tokens`, `X-RateLimit-Reset` | Response headers, when a rate limit is set |
| `X-AI-Gateway-Blocked`, `X-AI-Gateway-Blocked-Reason`, `X-AI-Gateway-Schema-Errors`, `Retry-After` | On a block |

Every decision is made in the request-body phase, so what the agent can do
depends on the proxy:

- Up to Zentinel 26.10_7 (0.6.50), request bodies reached agents only when
  the config had a `waf` block, and a `waf` block whose mode was not `off` was
  rejected. In practice the agent saw headers only and blocked nothing.
- From Zentinel 26.10_8, the body goes to every route agent subscribed to
  `request_body`, with or without a `waf` block (`inspect-request-body #false`
  keeps it away), and is held back from the upstream until the agent allows
  it; a block is acted on (status code, audit tags). The upstream still
  receives the request line and headers of a blocked request before the body
  decision (zentinelproxy/zentinel#608). Of the headers above, the response
  headers (`X-RateLimit-*`) reach the client on an allowed request; the
  request headers (`X-AI-Gateway-*`) are set on the body phase, after the
  upstream request's headers have gone out, so they are dropped with a
  warning.

The agent reports counters (`ai_gateway_requests_total`,
`ai_gateway_requests_blocked_total`, `ai_gateway_prompt_injection_detections_total`,
`ai_gateway_pii_detections_total`, `ai_gateway_jailbreak_detections_total`) and
an `ai_gateway_in_flight_requests` gauge over the protocol. A request counts as
in flight from its headers until its last body chunk or until the proxy reports
it complete, so a request without a body leaves the gauge when it finishes.

### Bodies the agent cannot read

From 0.4.0, a body the agent cannot read as an AI request is refused with 400,
unless `fail-open` is set. The agent is on a route to check AI requests, and a
body it could not read is a body it did not check, so it is not let through
because of that.

A body is unreadable when one of its chunks could not be decoded from base64
(the chunk is lost, so what is left is not the body that was sent; this is
refused even when nothing at all could be decoded, which is not the empty body
below), or when it is valid UTF-8 and none of the parsers above reads it:

- not JSON, or JSON of another shape: a file upload (`/v1/files`, a multipart
  body), a JSON body of another API, a JSON array or string, an object with no
  `messages`, `prompt`, `input` or `instructions`, an empty `messages`;
- token ids as `input` (embeddings, Responses) or as the legacy completions
  `prompt`: they carry no text to check;
- an `input` that mixes shapes or holds a malformed item, an `instructions`
  that is not a string or `null`, or a stored `prompt` whose `variables` cannot
  be read, unless `messages` or a legacy completions `prompt` can be read;
- a field the parser reads that has another type: a `model` that is not a
  string (`"model": 5`; `null` is no `model`, and the body is read), a
  `max_tokens` that is not a non-negative whole number, a `messages` of a shape
  it does not read, such as a message `content` that is a number. A `prompt` of a
  shape it does not read, or a `max_output_tokens` that is not a limit, is left
  out instead: the body is unreadable only when nothing else in it can be read;
- a body of only white space.

A body that is not valid UTF-8 follows `fail-open` the same way (400 `Invalid
request body` and the reason code `INVALID_UTF8`). A body of no bytes is not an
unreadable request: it is allowed, with the audit tag `ai-gateway` alone (with
`schema-validation` and `block-mode` on, the schema refuses it first, with its
400). A field that is not read (`tools`, the arguments of a `function_call`, see above)
does not make a body unreadable; the body is read and the field is left out.

| `fail-open` | Answer | Audit tags | Reason code |
|---|---|---|---|
| `false` (default) | 400 `Unrecognized request format` | `ai-gateway`, `blocked`, `unrecognized-format` | `UNRECOGNIZED_FORMAT` |
| `true` | the body is allowed, untouched: no check runs, no `X-AI-Gateway-*` header is set, and it does not count against the rate limits | `ai-gateway`, `unrecognized-format` | `UNRECOGNIZED_FORMAT` |

Both outcomes are tagged, so they show up in the audit log either way. The agent
logs each one, without the body: a warning when it is refused, and an `info`
line when `fail-open` lets it through.

- `block-mode` does not change this: with `--block-mode` off the body is refused
  all the same, as a body that is not valid UTF-8 is. Only `fail-open` lets one
  through.
- Schema validation runs first. With `schema-validation` and `block-mode` on, a
  body the schema refuses gets the schema's 400 (`SCHEMA_VALIDATION_FAILED`). A
  body the schema accepts that the agent still cannot read, such as token ids,
  gets the answer above.
- The answer is given on the last chunk of the body. With
  `request-body-mode "stream"` the earlier chunks have gone upstream by then, so
  the 400 does not keep them from the upstream; use `"buffer"` (the default) or
  `"inspect-first"` on routes where that matters.
- `pii-action "redact"` does not apply to a body that is not read: with
  `fail-open true` it goes upstream as it is, PII included.
- `fail-open` is the agent's setting for a body it reached and could not read.
  It is not the filter's `failure-mode`, which decides what happens when the
  agent cannot be reached at all.

What to look at when you upgrade:

- If the route also carries bodies that are not AI requests (uploads to
  `/v1/files`, another JSON API behind the same `path-prefix`), those are now
  refused. Narrow the route to the AI endpoints, or set `fail-open true`, which
  lets every unreadable body through, AI or not.
- `fail-open true` switches off every check for a body the agent cannot read,
  and that includes an AI request: a client that sends a body the agent cannot
  read but the upstream can (`"model": 5`, `"max_tokens": "100"`, where the
  upstream accepts them) skips the allowlist, the token and rate limits, and
  the prompt injection, jailbreak and PII checks. Use it only on a route
  narrowed to endpoints where that is acceptable.
- Embeddings with token ids are refused by default too. They hold no text, so
  `fail-open true` is the only way to let them pass.
- To see which requests this concerns before refusing them, run with
  `fail-open true` (on a route where that is acceptable, see above) and search
  the audit log for `unrecognized-format` (or `UNRECOGNIZED_FORMAT`).

### Bodies without request state

The agent stores what it needs for the checks when it gets the request headers.
A body chunk of a request it knows nothing about cannot be checked, and follows
`fail-open` as an unreadable body does. This happens when

- `events` lists `request_body` without `request_headers`;
- the agent was restarted, or told to shut down, in the middle of the request;
- several agent processes share one `--grpc-address`, and the body reached
  another one than the headers did.

| `fail-open` | Answer | Audit tags | Reason code |
|---|---|---|---|
| `false` (default) | 400 `Request could not be checked`, on the first such chunk | `ai-gateway`, `blocked`, `no-request-state` | `NO_REQUEST_STATE` |
| `true` | every chunk is allowed; no check runs | `ai-gateway`, `no-request-state`, on the first and last chunk | `NO_REQUEST_STATE` |

A refusal is logged as a warning, a body let through at `info`. A body of no
bytes is allowed. So is a body the agent allowed before that the proxy sends
again because it retries the request on another upstream.

### PII redaction

With `pii-action "redact"`, an allowed request whose body holds PII is
forwarded with the PII masked. Every string value of the JSON body is
searched, not only the prompt (a `user` field holding an email address is
masked too); object keys are left alone. Each match is overwritten in place
with a mask of the same length: the type's label padded with `*`
(`john@example.com` becomes `[EMAIL]*********`), or only `*` when the match is
shorter than the label. The body keeps its length and its JSON structure, so
it can be forwarded under the request's `Content-Length` in Zentinel's
default `request-body-mode "buffer"`. The request carries
`X-AI-Gateway-PII-Redacted` with the types masked, and the audit tag
`pii-redacted`.

The agent never forwards a body it could not redact. In block mode it refuses
the request with 403 (`PII_UNREDACTABLE`) when

- PII is still found after masking, for example an address written with JSON
  escapes (`john\u0040example.com`), which the masks do not see, or
- the body came in more than one chunk, as with `request-body-mode "stream"`:
  the earlier chunks have already gone upstream.

Use `request-body-mode "buffer"` (the default) or `"inspect-first"` on routes
that redact. HTTP responses are not redacted.

### As a library

```rust
use zentinel_agent_ai_gateway::{AiGatewayAgent, AiGatewayConfig, PiiAction};
use zentinel_agent_protocol::v2::UdsAgentServerV2;

let config = AiGatewayConfig {
    pii_action: PiiAction::Block,
    allowed_models: vec!["gpt-4o".to_string()],
    rate_limit_requests: 60,
    ..Default::default()
};

let agent = AiGatewayAgent::new(config);
let server = UdsAgentServerV2::new("ai-gateway", "/tmp/ai.sock", Box::new(agent));
server.run().await?;
```

## Development

```bash
cargo build
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

Minimum toolchain: Rust 1.94.1 (`rust-version` in `Cargo.toml`). Building needs
`protoc` (CI installs `protobuf-compiler`).

`scripts/smoke-test.sh` runs the release binary behind a real Zentinel with
the shared harness (`agent-smoke/smoke.py` from
[zentinelproxy/.github](https://github.com/zentinelproxy/.github)): the
handshake, an ordinary request and a benign chat completion are forwarded,
and stopping the agent changes the answer. CI runs it on every push; a
release runs it on every platform before anything is published. The
prompt-injection case runs only with `SMOKE_BODY_CASES=1`: no Zentinel
release passes it yet (see above).

```bash
AGENT_SMOKE=../.github/agent-smoke/smoke.py scripts/smoke-test.sh target/release/zentinel-ai-gateway-agent ./zentinel
```

## Related

- [Registry page](https://registry.zentinelproxy.io/ai-gateway/)
- [Agent configuration](https://docs.zentinelproxy.io/configuration/agents/)
- [Agent protocol v2](https://docs.zentinelproxy.io/agents/v2/)
- [Zentinel](https://github.com/zentinelproxy/zentinel)

## License

Apache-2.0, see [`LICENSE`](LICENSE).

---

<p align="center">
  <sub>Part of <a href="https://zentinelproxy.io">Zentinel</a>, the security-first reverse proxy. The shisa guards the gate.</sub>
</p>
