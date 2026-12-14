import fs from 'node:fs';
const m = await WebAssembly.compile(fs.readFileSync(process.argv[2]));
const inst = await WebAssembly.instantiate(m, {});
const e = inst.exports;
for (let i = 0; ; i++) {
  let more;
  const t = performance.now();
  try { more = e.probe_step(i); } catch (err) { console.log(JSON.stringify({ step_index: i, trap: err.message })); continue_or_stop: { if (i > 20) break; } continue; }
  if (!more) break;
  const s = Buffer.from(e.memory.buffer, e.probe_out_ptr(), e.probe_out_len()).toString();
  console.log(s.slice(0, 300), `wall_ms=${(performance.now() - t).toFixed(0)}`);
}
console.log('memory bytes', e.memory.buffer.byteLength);
