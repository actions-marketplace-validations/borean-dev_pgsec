#!/usr/bin/env bun
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { audit, levels, type Severity } from './engine/index.ts';
import { format, formats } from './engine/reports.ts';
import { serveMcp } from './mcp.ts';

const usage = `pgsec check <files...> [--root directory] [--format ${formats.join('|')}] [--fail-on medium|high|critical|none]\npgsec mcp`;
try {
  const { positionals: [command, ...paths], values } = parseArgs({ args: process.argv.slice(2), allowPositionals: true,
    options: { root: { type: 'string' }, format: { type: 'string', default: 'text' }, 'fail-on': { type: 'string', default: 'high' }, help: { type: 'boolean' } } });
  if (values.help) console.log(usage);
  else if (command === 'mcp') serveMcp();
  else {
    const mode = values.format!, threshold = values['fail-on']!;
    if (command !== 'check' || !paths.length || !formats.includes(mode) || !(threshold === 'none' || Object.hasOwn(levels, threshold))) throw new Error(usage);
    const { findings, hardened } = audit(paths.map(path => ({ path, content: readFileSync(values.root ? resolve(values.root, path) : path, 'utf8') })));
    console.log(mode === 'patch' ? hardened.map(f => paths.length === 1 ? f.content : `--- ${f.path}\n${f.content}`).join('\n') : format(findings, mode));
    if (threshold !== 'none' && findings.some(f => levels[f.severity] >= levels[threshold as Severity])) process.exitCode = 1;
  }
} catch (err) {
  console.error('pgsec:', (err as Error).message);
  process.exitCode = 2;
}
