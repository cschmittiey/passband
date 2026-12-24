#!/usr/bin/env python3
"""Regression tests for `check-exports.py` (the read-only reader surface gate).

The gate's job is to fail when the default `passband_browser` artifact exports
anything outside the read-only allow-list. wasm-bindgen emits class members in
several shapes — `static name(`, `async name(`, `get name(): T;`, `set name(v)`,
`readonly name: T;` — and a parser that only matched bare `name(` would let a
write or diagnostic entry point through while the gate printed "ok".

Each test writes a minimal `.d.ts` to a temp dir and runs the checker as a
subprocess, so it exercises the same path CI does.

Usage: python3 browser/scripts/test_check_exports.py
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "check-exports.py"

BASE_DTS = """\
/* tslint:disable */
export class Reader {
  private constructor();
  free(): void;
  list_board_posts(sort: string): string;
  get_thread(node: string): string;
  search(q: string): string;
}
export function get_thread(reader: Reader, node: string): string;
export function install_opfs(directory?: string | null, capacity?: number | null): Promise<void>;
export function list_board_posts(reader: Reader, sort: string): string;
export function open_space(path: string, space: string): Reader;
export function search(reader: Reader, q: string): string;
export default function __wbg_init (module_or_path?: any): Promise<any>;
"""


def run_checker(dts: str) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "passband_browser.d.ts").write_text(dts)
        return subprocess.run(
            [sys.executable, "-I", str(SCRIPT), tmp],
            capture_output=True,
            text=True,
            check=False,
        )


class ReadOnlySurfaceGate(unittest.TestCase):
    def test_clean_reader_surface_passes(self) -> None:
        result = run_checker(BASE_DTS)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_static_method_on_reader_fails(self) -> None:
        dts = BASE_DTS.replace(
            "  free(): void;",
            "  free(): void;\n  static ingest_wire_batch(path: string, batch: Uint8Array): Reader;",
        )
        result = run_checker(dts)
        self.assertEqual(result.returncode, 1, "a static method must be caught")
        self.assertIn("ingest_wire_batch", result.stderr)

    def test_any_other_export_form_fails(self) -> None:
        for line in [
            "export let journal: any;",
            "export var journal: any;",
            "export const journal: any;",
            "export declare function journal(): void;",
            "export abstract class journal {}",
            "export async function journal(): Promise<void>;",
            "export enum journal {}",
            "export { journal };",
            'export * from "./journal";',
        ]:
            with self.subTest(line=line):
                result = run_checker(BASE_DTS + line + "\n")
                self.assertEqual(result.returncode, 1, line)
                self.assertIn("journal", result.stderr)

    def test_init_types_pass(self) -> None:
        result = run_checker(
            BASE_DTS
            + "export type InitInput = string;\n"
            + "export interface InitOutput {\n  readonly memory: WebAssembly.Memory;\n}\n"
            + "export type SyncInitInput = BufferSource;\n"
            + "export function initSync(module: SyncInitInput): InitOutput;\n"
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_public_constructor_on_reader_fails(self) -> None:
        dts = BASE_DTS.replace("  private constructor();", "  constructor(secret: string);")
        result = run_checker(dts)
        self.assertEqual(result.returncode, 1, "a public constructor is extra surface")
        self.assertIn("constructor", result.stderr)

    def test_static_write_alongside_allowed_instance_method_fails(self) -> None:
        # An allow-listed instance `search` must not hide a `static search`.
        dts = BASE_DTS.replace(
            "  free(): void;", "  free(): void;\n  static search(q: string): string;"
        )
        result = run_checker(dts)
        self.assertEqual(result.returncode, 1, "a static member is not the instance one")
        self.assertIn("static search", result.stderr)

    def test_getter_on_reader_fails(self) -> None:
        dts = BASE_DTS.replace(
            "  free(): void;", "  free(): void;\n  get raw_connection_path(): string;"
        )
        result = run_checker(dts)
        self.assertEqual(result.returncode, 1, "a getter must be caught")
        self.assertIn("raw_connection_path", result.stderr)

    def test_setter_on_reader_fails(self) -> None:
        dts = BASE_DTS.replace(
            "  free(): void;", "  free(): void;\n  set visibility_override(value: number);"
        )
        result = run_checker(dts)
        self.assertEqual(result.returncode, 1, "a setter must be caught")
        self.assertIn("visibility_override", result.stderr)

    def test_async_method_on_reader_fails(self) -> None:
        dts = BASE_DTS.replace(
            "  free(): void;", "  free(): void;\n  async post_message(body: string): void;"
        )
        result = run_checker(dts)
        self.assertEqual(result.returncode, 1, "an async method must be caught")
        self.assertIn("post_message", result.stderr)

    def test_readonly_field_on_reader_fails(self) -> None:
        dts = BASE_DTS.replace(
            "  free(): void;", "  free(): void;\n  readonly raw_handle: number;"
        )
        result = run_checker(dts)
        self.assertEqual(result.returncode, 1, "a field must be caught")
        self.assertIn("raw_handle", result.stderr)


if __name__ == "__main__":
    unittest.main()
