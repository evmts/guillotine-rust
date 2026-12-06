#!/usr/bin/env node
// Upload a file to a cfbox signed R2 URL (single PUT for <= 48 MiB, multipart PUT above).
import { openSync, readSync, closeSync, statSync } from "node:fs";

const [file, url] = process.argv.slice(2);
if (!file || !url) {
  console.error("Usage: node r2_put.mjs <file> <signed-url>");
  process.exit(2);
}

const PART = 32 * 1024 * 1024;
const size = statSync(file).size;
const fd = openSync(file, "r");
const readChunk = (offset, len) => {
  const buf = Buffer.allocUnsafe(len);
  let pos = 0;
  while (pos < len) {
    const n = readSync(fd, buf, pos, len - pos, offset + pos);
    if (n === 0) break;
    pos += n;
  }
  return pos === len ? buf : buf.subarray(0, pos);
};

async function req(method, target, body, headers = {}) {
  for (let i = 1; ; i++) {
    try {
      const r = await fetch(target, { method, body, headers });
      if (r.ok) return r;
      const txt = await r.text();
      if (i >= 4) throw new Error(`${method} ${r.status}: ${txt}`);
    } catch (e) {
      if (i >= 4) throw e;
    }
    await new Promise((ok) => setTimeout(ok, 1000 * i));
  }
}

try {
  const t0 = Date.now();
  if (size <= PART) {
    const r = await req("PUT", url, readChunk(0, size));
    console.log(`Uploaded ${(size / 1048576).toFixed(1)} MiB in ${((Date.now() - t0) / 1000).toFixed(1)}s: ${await r.text()}`);
  } else {
    const sep = url.includes("?") ? "&" : "?";
    const { uploadId } = await (await req("POST", `${url}${sep}mpu=create`)).json();
    const total = Math.ceil(size / PART);
    const done = [];
    let next = 0;
    await Promise.all(
      Array.from({ length: Math.min(4, total) }, async () => {
        while (next < total) {
          const idx = next++;
          const offset = idx * PART;
          const len = Math.min(PART, size - offset);
          const r = await req(
            "PUT",
            `${url}${sep}mpu=${encodeURIComponent(uploadId)}&part=${idx + 1}`,
            readChunk(offset, len),
          );
          done.push(await r.json());
        }
      }),
    );
    done.sort((a, b) => a.partNumber - b.partNumber);
    const fin = await req(
      "POST",
      `${url}${sep}mpu=${encodeURIComponent(uploadId)}&complete`,
      JSON.stringify(done),
      { "content-type": "application/json" },
    );
    console.log(`Uploaded ${(size / 1048576).toFixed(1)} MiB (${total} parts) in ${((Date.now() - t0) / 1000).toFixed(1)}s: ${await fin.text()}`);
  }
} finally {
  closeSync(fd);
}
