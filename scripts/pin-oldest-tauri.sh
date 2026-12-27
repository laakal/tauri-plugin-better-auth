#!/usr/bin/env sh
# Pins the lockfile to the oldest Tauri 3 the crate supports (3.0.0-alpha.5),
# for CI's compat job. The example app tracks the latest pre-release, so it
# leaves the workspace first. The Tauri pre-releases require each other too
# closely for one `cargo update --precise` at a time: the crate asks for the
# exact versions, and all of them move at once.
set -eu
crate=crates/tauri-plugin-better-auth/Cargo.toml
sed -i.bak '/examples\/basic\/tauri-app\/src-tauri/d' Cargo.toml && rm Cargo.toml.bak
sed -i.bak \
  -e 's/^tauri = { version = "3/tauri = { version = "=3/' \
  -e 's/^tauri-plugin = { version = "3/tauri-plugin = { version = "=3/' \
  "$crate" && rm "$crate.bak"
cargo update -p tauri -p tauri-build -p tauri-codegen -p tauri-macros \
  -p tauri-plugin -p tauri-runtime -p tauri-utils
# alpha.5 satisfies `tauri` alpha.5's requirement but does not compile with it.
cargo update -p tauri-runtime --precise 3.0.0-alpha.4
grep -A1 '^name = "tauri"$' Cargo.lock | grep -q '"3.0.0-alpha.5"'
