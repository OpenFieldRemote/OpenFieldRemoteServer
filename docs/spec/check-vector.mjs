// Recompute the test vector in 03-session-security.md with Node's own
// cryptography, following only the text of that document.
//
//     node docs/spec/check-vector.mjs
import assert from "node:assert/strict";
import {createCipheriv, createDecipheriv, createECDH, createHash, createPrivateKey, createPublicKey, hkdfSync, sign, verify} from "node:crypto";
import {readFileSync} from "node:fs";

const text = readFileSync(new URL("03-session-security.md", import.meta.url), "utf8").split("\n## Test vector\n")[1];
const row = name => {
  const line = text.split("\n").find(l => l.startsWith(`| ${name} |`));
  assert(line, `no row ${name}`);
  return line.split("|")[2].match(/`([^`]+)`/)[1];
};
const blocks = [...text.matchAll(/```text\n([0-9a-f]+)\n```/g)].map(m => Buffer.from(m[1], "hex"));

const session = "session-vector", device = "device-vector", viewer = "viewer-vector";
const nonce = Buffer.alloc(32, 0x33).toString("base64url");
const expiry = "1800000000", capabilities = "screen,control";
const sha256 = data => createHash("sha256").update(data).digest();
const payload = (...fields) => Buffer.from(fields.join("\n"));

const identity = byte => {
  // PKCS#8 header of an Ed25519 key, then the seed.
  const key = createPrivateKey({key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.alloc(32, byte)]), format: "der", type: "pkcs8"});
  return {key, id: createPublicKey(key).export({format: "jwk"}).x};
};
const viewerIdentity = identity(0x11), agentIdentity = identity(0x22);
assert.equal(viewerIdentity.id, row("viewer identity key"));
assert.equal(agentIdentity.id, row("Agent identity key"));
assert.equal("SHA256:" + sha256(Buffer.from(viewerIdentity.id, "base64url")).toString("base64url"), row("viewer fingerprint"));

const ephemeral = name => {
  const ecdh = createECDH("prime256v1");
  ecdh.setPrivateKey(row(name), "hex");
  return {ecdh, id: ecdh.getPublicKey().toString("base64url")};
};
const viewerKey = ephemeral("viewer P-256 private key"), agentKey = ephemeral("Agent P-256 private key");
assert.equal(viewerKey.id, row("viewer ephemeral key"));
assert.equal(agentKey.id, row("Agent ephemeral key"));

const signed = (name, {key}, data) => {
  assert.equal(sign(null, data, key).toString("base64url"), row(name), name);
  assert(verify(null, data, createPublicKey(key), Buffer.from(row(name), "base64url")));
};
signed("grant signature", agentIdentity, payload("openfield-session-grant-v3", session, device, viewer, viewerIdentity.id, "assistance", "true", capabilities, expiry, nonce));
signed("viewer ephemeral-key proof", viewerIdentity, payload("openfield-viewer-session-key-v1", session, device, viewer, viewerIdentity.id, viewerKey.id));
const proof = payload("openfield-session-key-v2", session, device, viewer, viewerIdentity.id, viewerKey.id, agentKey.id);
signed("Agent key proof", agentIdentity, proof);

const secret = viewerKey.ecdh.computeSecret(Buffer.from(agentKey.id, "base64url"));
assert.equal(secret.toString("hex"), row("ECDH shared secret"));
assert.equal(sha256(proof).toString("hex"), row("salt"));
const keys = Buffer.from(hkdfSync("sha256", secret, sha256(proof), "openfield-session-keys-v7", 416));
const streams = ["screen", "control",
  ...["clipboard", "metadata", "files", "terminal", "ports"].flatMap(s => [`${s}, Viewer to Agent`, `${s}, Agent to Viewer`]),
  "audio, Agent to Viewer"];
assert.equal(streams.length * 32, keys.length);
streams.forEach((name, i) => assert.equal(keys.subarray(i * 32, i * 32 + 32).toString("hex"), row(name), name));

const open = (record, key, aad) => {
  assert.equal(record.subarray(0, 4).toString(), "OFC1");
  const cipher = createDecipheriv("aes-256-gcm", key, record.subarray(12, 24));
  cipher.setAAD(Buffer.concat([Buffer.from(`${aad}\n${session}`), record.subarray(4, 12)]));
  cipher.setAuthTag(record.subarray(-16));
  return Buffer.concat([cipher.update(record.subarray(24, -16)), cipher.final()]).toString();
};
assert.equal(blocks.length, 2);
assert.equal(open(blocks[0], keys.subarray(0, 32), "openfield-screen-v2"), "vector-screen");
assert.equal(open(blocks[1], keys.subarray(128, 160), "openfield-metadata-viewer-to-agent-v1"),
  '{"type":"screen_demand","sessionId":"session-vector","demand":"active","revision":1}');

const aad = payload("openfield-assistance-code-v1", session, device, viewer, viewerIdentity.id, "assistance", "true", "control",
  capabilities, nonce, agentKey.id, expiry);
const codeKey = Buffer.from(hkdfSync("sha256", secret, sha256(aad), "openfield-assistance-code-key-v1", 32));
assert.equal(codeKey.toString("hex"), row("derived key (hex)"));
const seal = createCipheriv("aes-256-gcm", codeKey, Buffer.alloc(12));
seal.setAAD(aad);
const sealed = Buffer.concat([Buffer.alloc(12), seal.update("123456"), seal.final(), seal.getAuthTag()]);
assert.equal(sealed.toString("base64url"), row("`assistanceCiphertext`"));
console.log("The test vector matches the text.");
