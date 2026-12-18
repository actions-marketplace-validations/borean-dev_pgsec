import { createInterface } from 'node:readline';
import { pathToFileURL } from 'node:url';
import { audit, type Source } from './engine/index.ts';

const tools = [
  { name: 'audit_postgres_security', description: 'Check PostgreSQL configuration and SQL migrations. Returns findings and proposed hardened files in input order.', inputSchema: {
    type: 'object', required: ['files'], properties: { files: { type: 'array', minItems: 1, items: { type: 'object', required: ['path', 'content'], properties: { path: { type: 'string' }, content: { type: 'string' } } } } }
  } },
  { name: 'harden_pg_hba', description: 'Review and rewrite pg_hba.conf. Broad networks are reduced to loopback for review.', inputSchema: {
    type: 'object', required: ['content'], properties: { content: { type: 'string' } }
  } }
];
export function serveMcp() {
  const input = createInterface({ input: process.stdin, crlfDelay: Infinity });
  input.on('line', line => {
    let id: number | string | null = null;
    const error = (code: number, message: string) => process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id, error: { code, message } }) + '\n');
    let request;
    try { request = JSON.parse(line); } catch { error(-32700, 'Parse error'); return; }
    if (request?.jsonrpc !== '2.0' || typeof request.method !== 'string') { error(-32600, 'Invalid request'); return; }
    if (request.id === undefined) return;
    id = request.id;
    const { method, params } = request;
    let result;
    if (method === 'initialize') {
      const versions = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
      result = { protocolVersion: versions.includes(params?.protocolVersion) ? params.protocolVersion : versions[0], capabilities: { tools: {} }, serverInfo: { name: 'pgsec', version: '1.0.0' } };
    } else if (method === 'ping') result = {};
    else if (method === 'tools/list') result = { tools };
    else if (method === 'tools/call') {
      const args = params?.arguments;
      let files: Source[];
      if (params?.name === 'harden_pg_hba') files = [{ path: 'pg_hba.conf', content: args?.content }];
      else if (params?.name === 'audit_postgres_security') files = args?.files;
      else { error(-32602, 'Unknown tool'); return; }
      if (!Array.isArray(files) || !files.length || files.some(f => typeof f?.content !== 'string' || typeof f.path !== 'string')) { error(-32602, 'Invalid file input'); return; }
      try {
        result = { content: [{ type: 'text', text: JSON.stringify(audit(files)) }] };
      } catch (err) { result = { isError: true, content: [{ type: 'text', text: (err as Error).message }] }; }
    } else { error(-32601, 'Method not found'); return; }
    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id, result }) + '\n');
  });
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) serveMcp();
