# Changelog

All notable changes to the npm package and the crate, which share a version.
Wire protocol versions are tracked in [PROTOCOL.md](PROTOCOL.md).

## 0.1.9 (2026-12-27)

Protocol v1, one new error code. Security fixes.

- **Impersonated sessions cannot authorize the app.** With Better Auth's
  `admin()` plugin, an admin impersonating a user could complete a desktop
  sign-in and get an ordinary session: full lifetime, no `impersonatedBy`.
  `/tauri/authorize` now answers `403 IMPERSONATED_SESSION`.
- **App headers added after startup are protected.** The bridge read the names
  of your `headers()` callback once, so the webview could override a header the
  callback only returned later. Names are now checked on every request.
- `SECURITY.md` corrects the entry on phishing for the copy-paste code: whoever
  started the sign-in can redeem the code if the user gives it to them.
- Dependencies: the crate's minimum versions move to the current releases, so
  apps get the security fixes in `serde_json` 1.0.157. Tauri 2.11+, Rust 1.88
  and the npm peer ranges are unchanged. Tested with Better Auth 1.7.32.
  Development: Bun 1.5.0.

## 0.1.8 (2026-12-04)

Protocol v1, unchanged. Security fixes and dependency updates.

- **`openApp()` parses its target.** It used a prefix match, so a URL with
  userinfo such as `http://127.0.0.1:80@evil.example/` passed for loopback. It
  now accepts only the app's scheme or a literal loopback host, with no
  userinfo.
- **Startup warning when `authorizeOrigins` is unset.** Without it, every
  origin in `trustedOrigins` may call `/tauri/authorize`. With `handoffPage`,
  `authorizeOrigins: []` allows only the built-in page.
- **The cached profile file is private.** On Unix it is created with mode
  `0600` instead of the umask default.
- **The app's rustls provider is used when it installed one.** HTTPS calls
  use the process default provider (for example aws-lc-rs, for post-quantum
  key exchange) and fall back to `ring` only when the app chose none. rustls
  0.23.48 deprecates `ring` for lacking post-quantum algorithms; the fallback
  stays because it builds without a C toolchain, and the crate builds without
  deprecation warnings on 0.23.48.
- Dependencies: the lockfile moves to `cookie` 0.18.3 (RUSTSEC-2026-0594) and
  `url` 2.5.9 (RUSTSEC-2026-0592). The `url` stack overflow is in
  `Url::origin()` on `blob:` URLs; the bridge refuses non-HTTP(S) URLs before
  that call, so it was not reachable.
- Dependencies: the crate moves to `android-native-keyring-store` 2. Its storage
  format is unchanged (AES-GCM in the same `keyring-default` store), so
  sessions saved by earlier versions on Android are read as before.
- Tauri 2.13 support: the lockfile, CI and the example move to Tauri 2.13,
  whose Linux stack uses `glib` 0.22. Apps on Tauri 2.13 no longer resolve
  `glib` 0.18 (RUSTSEC-2024-0429) or `proc-macro-error`. The crate still
  supports Tauri 2.11+ and Rust 1.88 (Tauri 2.13 itself needs Rust 1.92).
- Example: `tauri-plugin-deep-link` 2.6.3 compiles against current `rust-ini`,
  so the `rust-ini = "=0.21.1"` pin is gone. Apps that copied it can drop it.
- Tested with Better Auth 1.7.4, 1.7.29 and 1.8.0-beta.12, and Rust 1.100.
  Development: Better Auth 1.7.29, `@tauri-apps/api` 2.13, tsdown 0.23.8,
  Vitest 5.1.2, oxlint 1.96, oxfmt 0.81.

## 0.1.7 (2026-11-20)

Protocol v1, unchanged. Everything new is opt-in or backward compatible.

- **Built-in hand-off page.** `tauri({ handoffPage: { appName, scheme } })`
  serves a ready-made consent page at `GET /tauri/handoff`, so an app no longer
  has to build one with `tauriProxyClient`. Signed-in users see "Continue to
  <app>"; signed-out users get a button per social provider and, with
  `signInURL`, a link to your own sign-in page. `requestAuth({ provider })`
  starts that provider directly. The page sends a nonce CSP, cannot be framed,
  is never cached, and its own origin may always call `/tauri/authorize`.
- **Session re-check on window focus.** When a window gains focus, the Rust
  plugin re-checks the session with the server, at most every 30 seconds, so a
  session revoked on another device ends as soon as the user returns.
  `Builder::recheck_on_focus(Some(interval))` changes the interval (5 s to
  60 min); `recheck_on_focus(None)` turns it off.
- **`signIn.social()` in the webview.** With `withTauri`,
  `authClient.signIn.social({ provider })` opens the system browser like
  `requestAuth({ provider })` and resolves with `{ url, redirect: false }`.
  `asTauriClient` keeps `signIn.social` in the types. New export:
  `tauriAuthFetch`, the `fetch` that `withTauri` installs.
- Docs: the hand-off page section offers the built-in page first, and a
  "Migrating from another package" guide covers `@daveyplate/better-auth-tauri`
  and `@dreamshive/better-auth-tauri`.
- Tested with Better Auth 1.7.4, 1.7.26 and 1.8.0-beta.10, and Rust 1.100.
- CI: `scripts/pin-oldest-tauri.sh` also pins `tauri-runtime-wry` (2.11.4).
  Since `tauri-runtime-wry` 2.12.3 the script stopped early, and the MSRV job
  built Tauri's 2.12 build crates, which need Rust 1.90.

## 0.1.6 (2026-11-13)

Protocol v1, unchanged.

- iOS (experimental): the sign-in page opens in an
  `ASWebAuthenticationSession`, which returns the callback to the plugin
  without `tauri-plugin-deep-link` or an `Info.plist` URL scheme. Closing the
  sheet ends the sign-in with `ACCESS_DENIED`; `cancelAuth()` closes the sheet.
  The session is stored in the iOS Keychain. The loopback transport is refused
  on iOS. See "Platform notes" in the README.
- Android (experimental): the sign-in page opens in a Custom Tab and returns
  through `tauri-plugin-deep-link` (list the scheme under
  `plugins.deep-link.mobile`). Closing the tab keeps the sign-in open for a
  pasted code; `cancelAuth()` closes the tab. The session is stored encrypted
  with an Android Keystore key. HTTPS uses the bundled Mozilla roots there.
  The loopback transport is refused.
- Mobile: the plugin installs `ring` as the default rustls provider when the
  app has not chosen one. Without it, Tauri's own dev-server client panicked
  at startup under `tauri ios dev` and `tauri android dev`.
- The crate no longer depends on `open` on mobile. For the `keyring` feature it
  uses `apple-native-keyring-store` on iOS and `android-native-keyring-store`
  on Android.

## 0.1.5 (2026-11-11)

Protocol v1, unchanged. No API changes.

- Dependencies: the crate moves to `base64` 0.23 and `getrandom` 0.4. Rust 1.88
  and Tauri 2.11 stay supported.
- Docs: a "Streaming responses" section with examples (AI SDK chat, Server-Sent
  Events, cancelling, timeouts, buffered fetch), and streaming on the npm and
  crates.io pages.
  These README changes landed after the 0.1.4 tag, so the npm and crates.io
  pages show them from this release.
- Development: tested against Better Auth 1.7.20 (`better-call` 1.4.5), with
  tsdown 0.23.7, Vitest 5.1, oxlint 1.93 and oxfmt 0.78. Working on the repo
  now needs Node 26; the published package still supports Node 22.

## 0.1.4 (2026-11-11)

Protocol v1, unchanged.

- Security: the bridge refuses other spellings of the auth base path on the
  auth origin (`/api/%61uth/…`, `/api//auth/…`, `/API/AUTH/…`, `..%2f`,
  `;parameters`) with `403 FORBIDDEN_URL`. Before, an `api_routes` prefix such
  as `/api/` let them through as app API requests, with the bearer token added
  and the response unscrubbed, and a proxy or framework that normalizes paths
  could route them to Better Auth (e.g. `list-sessions`). Upgrade if your
  `api_routes` cover the auth path.
- Tested with Better Auth 1.7.4, 1.7.20 and 1.8.0-beta.7.

## 0.1.3 (2026-11-04)

Protocol v1, unchanged.

- Security: `/tauri/token` now refuses a code whose authorizing browser session
  has ended (signed out, revoked or expired) since `/tauri/authorize`, with
  `INVALID_OR_EXPIRED_CODE`. Better Auth 1.8 makes the same change for its
  Electron sign-in. Codes issued before the upgrade are refused once; the user
  signs in again.
- The peer ranges admit the Better Auth 1.8 prereleases
  (`>=1.7.4 <2 || >=1.8.0-0 <2`): npm refused to install the plugin next to
  `better-auth@1.8.0-beta.x`. Tested with 1.7.4, 1.7.16 and 1.8.0-beta.5.
- CI tests Better Auth's `beta` tag too, and checks that npm accepts the peer
  ranges for each tested version.

## 0.1.2 (2026-10-28)

**Streaming responses.** Protocol v1, unchanged.

- `tauriFetch` streams app API responses (`api_routes`): it resolves when the
  headers arrive and the body follows chunk by chunk over a Tauri channel. SSE
  and AI SDK streams work. Auth responses are still read whole and scrubbed.
- New command `fetch_stream`, included in `better-auth:default`. A capability
  that lists permissions one by one needs `better-auth:allow-fetch-stream`;
  without it `tauriFetch` falls back to buffered responses.
- `timeout` now covers a streamed response until its headers. New
  `Builder::stream_idle_timeout` (60 s by default) ends a stream that sends
  nothing for that long. Streamed bodies have no total size cap.
- `abort()` and cancelling the body stop the request in Rust and close the
  connection.
- `createTauriFetch({ stream: false })` creates a buffered `fetch` for clients
  that should read every response whole. `tauriFetch` is `createTauriFetch()`.
- Fix: in-flight requests are tracked per window, so an abort in one window
  can no longer cancel another window's request with the same id.
- The npm package depends on `zod ^4.5.4` (Better Auth's own range) instead of
  exactly `4.6.7`, so apps share one zod copy with Better Auth.
- README: a Limitations section (platforms, streaming, sign-in methods in the
  webview, the route and origin allowlists, redirects). The old "mobile is
  planned for 0.2" note is corrected: mobile is not supported on either line.
- README: a Roadmap section (streaming next, then Tauri 3 stable, mobile
  later) and what is not planned by design.

## 0.1.1 (2026-10-27)

Maintenance release. Protocol v1, unchanged.

- Security: the crate now requires `rustls` 0.23.46+ and `rustls-webpki`
  0.103.16+, the patched releases for RUSTSEC-2026-0285, RUSTSEC-2026-0346 to
  0349, and RUSTSEC-2026-0382. Apps get them with
  `cargo update -p tauri-plugin-better-auth`.
- Tested with Better Auth 1.7.14. Peer ranges are unchanged.
- Linux build note (not this crate): `tauri-plugin-deep-link` 2.6.2 does not
  compile against `rust-ini` 0.21.2+. If your app fails there, run
  `cargo update -p rust-ini --precise 0.21.1`.
- The READMEs say which line to install: `0.1.x` for Tauri 2, `0.2.x` (npm
  tag `next`) for Tauri 3.
- Internal: the controller is split into flow and session modules, route
  matching uses `strip_prefix` instead of slicing, and the repo is checked
  with Rust Doctor. No behaviour change.

## 0.1.0 (2026-10-20)

First release. Protocol v1.

- `Transport::Auto` on macOS treats an `.app` under a cargo `target/` directory
  as a dev build and uses the loopback redirect (deep links only reach bundles
  macOS has registered).

**Server** (`tauri()`):
- `POST /tauri/authorize`: a database-checked session, an origin allowlist,
  single-use codes bound to PKCE S256.
- `POST /tauri/token`: atomic consumption, constant-time checks, and session
  creation in the app's request, so host hooks can reject or tag the session.

**Hand-off page** (`tauriProxyClient()`):
- request capture with URL cleanup
- the `redirect_uri` loopback allowlist
- `handoff()` and `cancelLink()`

**Webview** (`/client`):
- `tauriFetch`, a request bridge that adds the token in Rust
- `withTauri()`, which disables JS redirects and refreshes the session
- `asTauriClient()` tokenless types
- typed commands and events

**Rust plugin:**
- deep link, loopback and paste transports, with `Auto` selection
- the `SessionController`: generations and serialized commits
- an OS keychain store with a revision-matched profile and tombstones
- the auth bridge allowlist with response projections
- rustls with the OS certificate verifier, no redirects

**Platforms:** macOS, Windows and Linux.
