// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';

const pkg = new URL('../pkg/', import.meta.url);
const file = (name) => new URL(name, pkg);
const types = file('passband_web.d.ts');
assert(existsSync(types), 'the production reader must ship generated web bindings');
const declarations = readFileSync(types, 'utf8').split('export type InitInput')[0];
const functions = [...declarations.matchAll(/^export function (\w+)\(/gm)].map((m) => m[1]);
const classes = [...declarations.matchAll(/^export class (\w+) \{/gm)].map((m) => m[1]);
const reader = declarations.match(/^export class Reader \{([^}]*)\}/m)?.[1] ?? '';
const methods = [...reader.matchAll(/^\s+(\w+)\(/gm)].map((m) => m[1]);
assert.deepEqual(functions, ['open_space']);
assert.deepEqual(classes, ['Reader']);
assert.deepEqual(methods.filter((m) => m !== 'free').sort(), ['get_thread', 'list_board_posts', 'search']);
assert(!/\bset\s|\breadonly\s|\bconstructor\(/.test(reader.replace(/private constructor\(\);/, '')),
  'the reader has no writable properties or public constructor');
const bytes = readFileSync(file('passband_web_bg.wasm'));
const js = await import(`data:text/javascript;base64,${readFileSync(file('passband_web.js')).toString('base64')}`);
assert.deepEqual(Object.keys(js).sort(), ['Reader', 'default', 'initSync', 'open_space']);
assert.deepEqual(Object.getOwnPropertyNames(js.Reader.prototype).sort(),
  ['__destroy_into_raw', 'constructor', 'free', 'get_thread', 'list_board_posts', 'search']);
// No SQLite query, outbox, OPFS registration, ingest, or shared signer API at
// the raw WASM layer either. The C library's host callbacks are linker ABI.
const runtime = new Set([
  'memory', '__wbg_reader_free', '__abort_handler', '__instance_terminated',
  '__wbindgen_exn_store', '__externref_table_alloc', '__wbindgen_externrefs',
  '__wbindgen_destroy_closure', '__wbindgen_malloc', '__wbindgen_realloc',
  '__wbindgen_free', '__externref_table_dealloc', '__wbindgen_start',
  'sqlite3_os_init', 'sqlite3_os_end',
  ...['abort', 'assert_fail', 'calloc', 'malloc', 'free', 'getentropy', 'localtime', 'realloc',
    'host_epoch_timestamp_in_ms', 'host_sleep', 'host_random', 'host_fill_entropy', 'host_localtime']
    .map((name) => `rust_sqlite_wasm_${name}`),
  ...['calloc', 'free', 'malloc', 'memcmp', 'memcpy', 'memmove', 'memset', 'qsort']
    .map((name) => `rust_zstd_wasm_shim_${name}`),
]);
const application = WebAssembly.Module.exports(new WebAssembly.Module(bytes)).map(({ name }) => name)
  .filter((name) => !runtime.has(name) && !/^wasm_bindgen_[a-f0-9]+___convert__closures_____invoke___/.test(name));
assert.deepEqual(application.sort(), ['open_space', 'reader_get_thread', 'reader_list_board_posts', 'reader_search']);
// The shipped bytes must not carry the builder's filesystem. Panic/refusal
// location strings embed absolute paths unless `trim-paths` sanitizes them
// (RFC 3127); this guards the profile setting so it cannot be dropped silently.
const embedded = bytes.toString('latin1');
for (const prefix of ['/Users/', '/home/', '/root/', '/nix/store/']) {
  assert(!embedded.includes(prefix), `shipped WASM embeds an absolute path: ${prefix}`);
}
assert(!/worktrees\/|\.cargo\/registry\//.test(embedded), 'shipped WASM embeds the builder worktree or registry path');
const gz = gzipSync(bytes, {level: 9}).length;
assert(gz <= 1.5 * 1024 * 1024, `shipped WASM exceeds the gzip budget: ${gz} bytes`);
console.log(`Shipped reader: ${bytes.length} raw bytes, ${gz} gzip-9 bytes; four read functions, no absolute paths.`);
