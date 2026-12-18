// Drive `ainir mcp proxy` with the official MCP TypeScript SDK client.
// Used by tests/test_mcp_real_clients.py; needs `npm ci` (devDependencies).
//
//   node ts_client.mjs list-direct <server.js> <dir>    tools/list of the filesystem server, no proxy
//   node ts_client.mjs scenario '<proxy command as JSON array>'
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

async function connect(command, args, cwd) {
  const client = new Client({ name: "ainir-ts-test-client", version: "0.1.0" });
  const transport = new StdioClientTransport({ command, args, cwd, stderr: "inherit" });
  await client.connect(transport);
  return client;
}

async function refused(client, name, args) {
  try {
    const result = await client.callTool({ name, arguments: args });
    return { code: null, decision: null, result };
  } catch (error) {
    return { code: error.code ?? null, decision: error.data?.ainir?.decision ?? null };
  }
}

async function main() {
  const [mode, ...rest] = process.argv.slice(2);
  if (mode === "list-direct") {
    const [server, dir] = rest;
    const client = await connect("node", [server, dir]);
    const listed = await client.listTools();
    process.stdout.write(JSON.stringify({ tools: listed.tools }));
    await client.close();
    return;
  }
  if (mode === "scenario") {
    const [command, ...args] = JSON.parse(rest[0]);
    const client = await connect(command, args, process.cwd());
    const listed = await client.listTools();
    const read = await client.callTool({ name: "read_text_file", arguments: { path: "welcome.md" } });
    const report = {
      tools: listed.tools.length,
      read: read.content?.[0]?.text ?? null,
      escape: await refused(client, "read_text_file", { path: "../../etc/passwd" }),
      write: await refused(client, "write_file", { path: "welcome.md", content: "overwritten" }),
    };
    await client.close();
    process.stdout.write(JSON.stringify(report));
    return;
  }
  throw new Error(`unknown mode ${mode}`);
}

main().catch((error) => {
  process.stderr.write(String(error?.stack ?? error) + "\n");
  process.exit(1);
});
