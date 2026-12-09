// Worker for spikes/wasm-reader-probe.
//
// SQLite runs here, not on the page: OPFS sync-access handles require a
// dedicated worker in a secure context, and the VFS reports that requirement
// instead of degrading to memory.
import init, { install_opfs, run_phase } from './wasm_reader_probe.js';

const DB = 'passband-probe.db';

self.onmessage = async (event) => {
  const phase = event.data.phase;
  try {
    await init();
    await install_opfs();
    self.postMessage({ result: run_phase(DB, phase) });
  } catch (error) {
    self.postMessage({ error: String((error && error.message) || error) });
  }
};
