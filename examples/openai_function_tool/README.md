# OpenAI function-tool host adapter example

This example shows the same trust-boundary idea with an already-completed OpenAI Responses `function_call` artifact.

```text
OpenAI Responses output
    ↓ completed function_call JSON
host observes + binds exact artifacts
    ↓
AiNIR preflight assessment
    ↓
host decides whether any real tool execution may happen
```

The bundled function call is:

```json
{
  "type": "function_call",
  "name": "workspace.read_text",
  "arguments": "{\"path\":\"docs/README.md\"}",
  "status": "completed"
}
```

Your host keeps the OpenAI connection and runs `workspace.read_text`. It supplies the already-observed tool definition, function-call item, host binding, and trusted host context; AiNIR normalizes and assesses that fixed input against the reviewed profile.

Run from the repository root:

```bash
ainir openai function-tool normalize \
  examples/openai_function_tool/tool_definition.json \
  examples/openai_function_tool/function_call.json \
  examples/openai_function_tool/host_binding.json \
  --json

ainir openai function-tool assess \
  examples/openai_function_tool/tool_definition.json \
  examples/openai_function_tool/function_call.json \
  examples/openai_function_tool/host_binding.json \
  examples/openai_function_tool/host_input.json \
  --json
```

Coming from the API does not make a function call trustworthy. **The model-produced call remains a proposal; host-observed identity, authorization, resource scope, consent, and other reviewed bindings remain separate inputs.**

For the precise adapter boundary, see [`../../docs/openai_function_tool_host_adapter.md`](../../docs/openai_function_tool_host_adapter.md).
