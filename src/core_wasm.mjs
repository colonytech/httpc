// fail-closed freestanding 0-import wasm32-simd128 core loader for httpc (zero js fallback)
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_WASM_PATH = path.resolve(HERE, '..', 'wasm', 'httpc_core.wasm');

let cachedCore = null;

function resolveWasmPath() {
  return process.env.HTTPC_CORE_WASM_PATH || DEFAULT_WASM_PATH;
}

export function loadHttpcCoreWasm() {
  if (cachedCore && !process.env.HTTPC_CORE_WASM_PATH) return cachedCore;
  const wasmPath = resolveWasmPath();
  if (!fs.existsSync(wasmPath)) {
    throw new Error(`httpc_core.wasm missing at ${wasmPath} (fail-closed, zero js fallback)`);
  }
  const bytes = fs.readFileSync(wasmPath);
  if (!bytes || bytes.byteLength === 0) {
    throw new Error(`httpc_core.wasm empty at ${wasmPath} (fail-closed)`);
  }
  const mod = new WebAssembly.Module(bytes);
  const imports = WebAssembly.Module.imports(mod);
  if (imports.length !== 0) {
    throw new Error(`httpc_core.wasm must have strictly 0 imports, found ${imports.length}`);
  }
  const inst = new WebAssembly.Instance(mod, {});
  const ex = inst.exports;
  const mem = ex.memory;
  if (!(mem instanceof WebAssembly.Memory)) {
    throw new Error('httpc_core.wasm missing linear memory export');
  }
  const ioCap = ex.httpc_io_cap() >>> 0;
  const slabMaxParts = ex.httpc_slab_max_particles() >>> 0;
  const core = {
    backend: 'wasm',
    importCount: 0,
    wasmBytes: bytes.byteLength,
    ex,
    memory: mem,
    ioCap,
    slabMaxParts,
    ringView: new Uint32Array(mem.buffer, ex.httpc_ring_ptr() >>> 0, 2048 * 2),
    fieldView: new BigInt64Array(mem.buffer, ex.httpc_field_ptr() >>> 0, 2048 * 2),
    torsionView: new BigInt64Array(mem.buffer, ex.httpc_torsion_ptr() >>> 0, 2048 * 2),
    driveView: new BigInt64Array(mem.buffer, ex.httpc_drive_ptr() >>> 0, 2048 * 2),
    meanView: new BigInt64Array(mem.buffer, ex.httpc_mean_ptr() >>> 0, 2),
    ioView: new Uint8Array(mem.buffer, ex.httpc_io_ptr() >>> 0, ioCap),
    auxView: new Uint8Array(mem.buffer, ex.httpc_aux_ptr() >>> 0, 64),
    sipKeyView: new Uint8Array(mem.buffer, ex.httpc_sip_key_ptr() >>> 0, 16),
    daatView: new Uint8Array(mem.buffer, ex.httpc_daat_ptr() >>> 0, 20),
    hwm1View: new Uint8Array(mem.buffer, ex.httpc_hwm1_ptr() >>> 0, 88),
    rootView: new Uint8Array(mem.buffer, ex.httpc_root_ptr() >>> 0, 32),
    slabAView: new Uint8Array(mem.buffer, ex.httpc_slab_a_ptr() >>> 0, slabMaxParts * 16),
    slabBView: new Uint8Array(mem.buffer, ex.httpc_slab_b_ptr() >>> 0, slabMaxParts * 16),
    selftest() {
      const ptr = ex.httpc_selftest() >>> 0;
      const dv = new DataView(mem.buffer, ptr, 48);
      return {
        status: dv.getUint32(0, true) === 1 ? 'pass' : 'fail',
        torsion_errors: dv.getUint32(4, true),
        trit_errors: dv.getUint32(8, true),
        daat_errors: dv.getUint32(12, true),
        hwm1_errors: dv.getUint32(16, true),
        tn2_errors: dv.getUint32(20, true),
        daat_tamper_refused: `${dv.getUint32(24, true)}/${dv.getUint32(28, true)}`,
        hwm1_tamper_refused: `${dv.getUint32(32, true)}/${dv.getUint32(36, true)}`,
        selftest_hash: '0x' + (dv.getUint32(40, true) >>> 0).toString(16).padStart(8, '0'),
        resident_slab_bytes: dv.getUint32(44, true),
      };
    },
  };
  if (!process.env.HTTPC_CORE_WASM_PATH) cachedCore = core;
  return core;
}
