import fs from 'node:fs'; import zlib from 'node:zlib';
for (const f of process.argv.slice(2)) {
  const b = fs.readFileSync(f);
  const gz = zlib.gzipSync(b, { level: 9 }).length;
  const br = zlib.brotliCompressSync(b, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 11, [zlib.constants.BROTLI_PARAM_LGWIN]: 24 } }).length;
  const mb = n => (n / 1048576).toFixed(2) + ' MiB';
  console.log(`${f.split('/').slice(-3).join('/')}  raw=${b.length} (${mb(b.length)})  gzip-9=${gz} (${mb(gz)})  brotli-11=${br} (${mb(br)})`);
}
