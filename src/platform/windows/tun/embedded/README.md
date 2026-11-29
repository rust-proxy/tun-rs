# Embedded Wintun backend

The Rust adapter, driver and packet ring implementations were adapted from
`wintun-rs` 0.0.6, commit `6d46317a73f078d1422e9cf7ff04cd7930737f0c`.
They share tun-rs's existing TUN interface, session lifetime and Windows helpers.
[Upstream source](https://github.com/abc15018045126/wintun-rs/tree/6d46317a73f078d1422e9cf7ff04cd7930737f0c/api) · [MIT license](LICENSE-MIT)

The files in `driver/` come from `Release/amd64/driver/` in the published
`wintun-rs-0.0.6.crate` archive, SHA-256
`1223e7503f972c4b4eec92ca03f17c468ddcb652560eb8232dffde61ba8b892e`.
The catalog covers the original INF bytes, including CRLF line endings.
Keep the binary Git attributes on all three files when updating them.
[Published archive](https://crates.io/crates/wintun-rs/0.0.6) · [Upstream prebuilt binary notice](driver/LICENSE.txt)
