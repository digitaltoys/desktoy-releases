import { createHash, verify } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import assert from "node:assert/strict";

const version = process.argv[2];
assert(/^\d+\.\d+\.\d+$/.test(version));
const pubkey =
  "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IDY2MDhCMTZCN0NEQjJFNUYKUldSZkx0dDhhN0VJWmpKM2VBamRpMklRYlZWMmlnVHFtZmtHVHFMb0hnVUN4WGNETzBVTWtrTUgK";
const decode = (value) => Buffer.from(value, "base64");
const lines = (value) => decode(value).toString().split(/\r?\n/);

// Tauri CLI가 만든 Minisign 서명과 서명된 버전을 모두 확인한 뒤에만 공개한다.
function inspect(file, signature) {
  const key = decode(lines(pubkey)[1]);
  const [, encoded, comment, global] = lines(signature);
  const packet = decode(encoded);
  assert.equal(packet.subarray(0, 2).toString(), "ED");
  assert.deepEqual(packet.subarray(2, 10), key.subarray(2, 10));
  const publicKey = {
    key: Buffer.concat([
      Buffer.from("302a300506032b6570032100", "hex"),
      key.subarray(10),
    ]),
    type: "spki",
    format: "der",
  };
  const sig = packet.subarray(10);
  assert(
    verify(
      null,
      createHash("blake2b512").update(readFileSync(file)).digest(),
      publicKey,
      sig,
    ),
    "파일 서명 오류",
  );
  assert(comment.startsWith("trusted comment: "));
  const metadata = comment.slice(17);
  assert(
    verify(
      null,
      Buffer.concat([sig, Buffer.from(metadata)]),
      publicKey,
      decode(global),
    ),
    "버전 서명 오류",
  );
  assert(metadata.split("\t").includes("version:" + version), "버전 불일치");
}

const file = "DeskToy-setup.exe";
const signature = readFileSync(file + ".sig", "utf8").trim();
inspect(file, signature);
const url = `https://github.com/digitaltoys/desktoy-releases/releases/download/v${version}/${file}`;
writeFileSync(
  "latest.json",
  JSON.stringify(
    { version, platforms: { "windows-x86_64": { signature, url } } },
    null,
    2,
  ),
);
