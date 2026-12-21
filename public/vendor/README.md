`sodium.mjs` is the browser ESM bundle of the upstream libsodium.js packages
`libsodium-wrappers-sumo@0.7.15` and `libsodium-sumo@0.7.16`, with no app code.

To regenerate in a temporary directory, install those exact packages and
`esbuild@0.25.12` from npm, then bundle an entry containing
`export { default } from "libsodium-wrappers-sumo";` with
`esbuild entry.js --bundle --minify --format=esm --platform=browser`.
The code is embedded as a Qt resource and is served from the same HTTPS origin.
See `libsodium-LICENSE.txt` for the upstream license.
