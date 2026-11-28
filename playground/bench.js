// bench.js times the playground engine in-process: the module is compiled once
// (as the Worker does), then every operation is run N times on fresh Go
// instances. It separates what internal/wasmbench cannot: the per-run cost of an
// instance (no node start, no compile) from the throughput of the conversion.
//
//	node bench.js WASM_EXEC.JS FWIMG.WASM [rounds]
//
// Prints a Markdown table of medians, in ms. Not a gate.
"use strict";
const fs = require("fs");
const path = require("path");

const [execJS, wasmFile, roundsArg] = process.argv.slice(2);
if (!wasmFile) {
  console.error("usage: node bench.js WASM_EXEC.JS FWIMG.WASM [rounds]");
  process.exit(2);
}
const rounds = Number(roundsArg || 7);
require(path.join(__dirname, "engine.js")); // BEFORE wasm_exec.js
require(path.resolve(execJS));
const E = globalThis.FwimgEngine;

// elf builds a little-endian ELF32 ARM file with two PT_LOAD segments of n/2
// bytes each, the shape internal/wasmbench uses.
function elf(n) {
  const half = n / 2, ph = 52, phsz = 32, off = 0x1000;
  const b = new Uint8Array(off + n);
  const v = new DataView(b.buffer);
  b.set([0x7f, 0x45, 0x4c, 0x46, 1, 1, 1], 0);
  v.setUint16(16, 2, true); v.setUint16(18, 40, true); v.setUint32(20, 1, true);
  v.setUint32(24, 0x08000000, true); v.setUint32(28, ph, true);
  v.setUint16(40, 52, true); v.setUint16(42, phsz, true); v.setUint16(44, 2, true);
  let x = 12345;
  for (let i = 0; i < n; i++) {
    x ^= x << 13; x ^= x >>> 17; x ^= x << 5; x >>>= 0;
    b[off + i] = i % 4 === 0 ? x & 255 : i & 255;
  }
  for (let s = 0; s < 2; s++) {
    const o = ph + s * phsz, addr = s ? 0x0c000000 : 0x08000000;
    v.setUint32(o, 1, true); v.setUint32(o + 4, off + s * half, true);
    v.setUint32(o + 8, addr, true); v.setUint32(o + 12, addr, true);
    v.setUint32(o + 16, half, true); v.setUint32(o + 20, half, true);
    v.setUint32(o + 24, 5, true); v.setUint32(o + 28, 4, true);
  }
  return b;
}

const med = (a) => a.slice().sort((p, q) => p - q)[a.length >> 1];
const ms = (t0) => Number(process.hrtime.bigint() - t0) / 1e6;

(async () => {
  let t = process.hrtime.bigint();
  const mod = await E.compile(fs.readFileSync(wasmFile));
  console.log("compile (once per Worker): " + ms(t).toFixed(1) + " ms\n");
  console.log("| input | operation | one run (ms) | convert: output ready (ms) | convert: all done (ms) |\n|---|---|---:|---:|---:|");
  // The playground refuses an input above 32 MiB, file headers included.
  for (const [name, n] of [["1 KiB", 1 << 10], ["4 MiB", 4 << 20], ["32 MiB", (32 << 20) - (16 << 10)]]) {
    const input = elf(n);
    for (const fmt of ["binary", "srec", "uimage"]) {
      const one = [], conv = [], early = [];
      for (let r = 0; r < rounds + 1; r++) {
        t = process.hrtime.bigint();
        const x = await E.run(mod, ["-O", fmt, "--max-size=134217728", "-o", "/out", "/in"], { "/in": input });
        const d1 = ms(t);
        if (x.code !== 0) throw new Error(fmt + ": " + x.stderr);
        t = process.hrtime.bigint();
        let first = 0;
        const c = await E.convert(mod, input, { format: fmt }, "in", () => { first = ms(t); });
        const d3 = ms(t);
        if (!c.ok) throw new Error(fmt + ": " + c.stderr);
        if (r > 0) { one.push(d1); conv.push(d3); early.push(first); } // round 0 warms the compiled code
      }
      console.log("| " + name + " | -O " + fmt + " | " + med(one).toFixed(1) + " | " + med(early).toFixed(1) + " | " + med(conv).toFixed(1) + " |");
    }
  }
})().catch((e) => { console.error(e); process.exit(1); });
