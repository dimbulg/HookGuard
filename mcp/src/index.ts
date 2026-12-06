#!/usr/bin/env node
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { HookGuardMcpClient } from './client.js';
import { createHookGuardMcpServer } from './server.js';

async function main() {
  const client = new HookGuardMcpClient({
    baseUrl: process.env.HOOKGUARD_URL ?? 'http://localhost:3000',
    apiKey: process.env.HOOKGUARD_API_KEY,
  });

  const server = createHookGuardMcpServer(client);
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((error) => {
  console.error('[hookguard-mcp] fatal startup error:', error);
  process.exit(1);
});
