import assert from "node:assert/strict";
import {execFileSync} from "node:child_process";
import {mkdtempSync, readFileSync, rmSync, writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join, resolve} from "node:path";

const helper = resolve(process.argv[2] ?? "build/linea-encryption-test");
const nodeProcess = globalThis.process;
globalThis.self = globalThis.window = globalThis;
globalThis.process = undefined;
const {default: sodium} = await import("../public/vendor/sodium.mjs");
await sodium.ready;
globalThis.process = nodeProcess;

const phrase = "fixture passphrase only";
const encoded = value => sodium.to_base64(value, sodium.base64_variants.URLSAFE_NO_PADDING);
const derive = salt => sodium.crypto_pwhash(32, phrase, salt, 2, 64 * 1024 * 1024, sodium.crypto_pwhash_ALG_ARGON2ID13);
const directory = mkdtempSync(join(tmpdir(), "linea-web-crypto-"));
try {
    const source = join(directory, "native.key");
    const expected = execFileSync(helper, ["--write-fixture", source], {encoding: "utf8"}).trim();
    const file = new Uint8Array(readFileSync(source));
    assert.equal(new TextDecoder().decode(file.slice(0, 12)), "LINEA-KEY-1\n");
    const secret = sodium.crypto_secretbox_open_easy(file.slice(52), file.slice(28, 52), derive(file.slice(12, 28)));
    assert.equal(encoded(sodium.crypto_scalarmult_base(secret)), expected);

    const web = sodium.crypto_box_keypair();
    const destination = join(directory, "browser.key");
    const salt = sodium.randombytes_buf(16), nonce = sodium.randombytes_buf(24);
    const wrapped = sodium.crypto_secretbox_easy(web.privateKey, nonce, derive(salt));
    writeFileSync(destination, Buffer.concat([file.slice(0, 12), salt, nonce, wrapped]), {mode: 0o600});
    assert.equal(execFileSync(helper, ["--read-fixture", destination], {encoding: "utf8"}).trim(), encoded(web.publicKey));

    const messageNonce = sodium.randombytes_buf(24);
    const text = "Linea E2E v1\n1\n2\ndemo\nПривет";
    const packet = sodium.crypto_box_easy(sodium.from_string(text), messageNonce, web.publicKey, secret);
    assert.equal(sodium.to_string(sodium.crypto_box_open_easy(packet, messageNonce,
        sodium.crypto_scalarmult_base(secret), web.privateKey)), text);
    packet[0] ^= 1;
    assert.throws(() => sodium.crypto_box_open_easy(packet, messageNonce,
        sodium.crypto_scalarmult_base(secret), web.privateKey));
    console.log("Native and browser key files are compatible; browser encryption authenticates messages.");
} finally {
    rmSync(directory, {recursive: true, force: true});
}
