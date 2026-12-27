# Switchback

Switchback is a clean-room, open-source desktop client that backs up and restores Samsung phones. It talks to the stock Smart Switch phone app (`com.sec.android.easyMover`) over USB, using the same MTP and Samsung vendor channel the official PC app uses. No root is needed, no ADB debugging session is needed, and no Samsung binaries are included or required.

The phone app is the privileged endpoint. That is what lets Switchback reach the same deep settings categories the official app reaches, on a stock, unrooted phone.

![Switchback desktop app](docs/screenshot.png)

## Status

Alpha. Backup and restore are live-verified on a Galaxy S23 (SM-S911B), including selective category backup, full backup, and restore to the phone with install of restored apps. Linux GUI and CLI and Windows CLI and GUI all build. Runtime driver binding on real Windows and macOS builds are still untested.

## Downloads

Prebuilt binaries are on the [GitHub Releases](https://github.com/blazebsc/switchback/releases) page, with SHA-256 checksums in `checksums.txt`.

## Windows cross-build from Linux

The Windows CLI cross-builds with `cargo build --release --target x86_64-pc-windows-gnu`. The Windows GUI needs the HLSL shaders compiled with `fxc.exe`. On Linux you can run `fxc.exe` under Wine once per shader entry point to produce the 16 `.cso` files for the 8 shader modules (`quad`, `opaque_quad`, `shadow`, `path_tile`, `underline`, `monochrome_sprite`, `subpixel_sprite`, `polychrome_sprite`), named `<module>_vs.cso` and `<module>_ps.cso` with profiles `vs_4_1` and `ps_4_1`. Then build with:

```sh
GPUI_SHADERS_DIR=/path/to/cso_dir cargo build --release --target x86_64-pc-windows-gnu --features gui
```

## Features

- Full and selective backup into the stock-compatible encrypted layout (category folders plus `backupHistoryInfo.xml`), so backups stay readable by tools that understand the Samsung format.
- Restore from a Switchback or stock-format backup, with a dry-run validation mode that decrypts and checks files first.
- GUI (GPUI) with a transfer desk layout: phone section with a category checklist showing phone-reported counts and sizes, backup location, backups list with per-backup file browsing, and an activity log.
- Phone file explorer over MTP. Browse folders on the phone and pull a single photo or video to this computer.
- Backup browser. Open one backup, browse its files, and pull a single decrypted file out without restoring everything.
- Verify all files in a backup, with per-file progress.
- CLI for every operation, useful for scripting and debugging.

## Build

Rust is required. The CLI builds on stable. The GUI needs nightly because GPUI does.

```sh
# CLI only, stable Rust
cargo build --release

# GUI, nightly Rust
cargo +nightly build --release --features gui
```

The libusb dependency is vendored through rusb, so no system USB libraries are needed at build time. The GUI talks to your normal desktop session (Wayland or X11 on Linux).

## Usage

1. Connect the phone by USB cable.
2. On the phone, pull down the USB notification and choose File Transfer. The phone resets to charging-only on replug, so this step is needed each time.
3. Unlock the phone. When Switchback starts the phone app session, tap the prompt on the phone if one appears.
4. Run `switchback gui`, or use the CLI:

```sh
switchback devices                 # list connected Samsung devices
switchback categories              # categories and sizes from the phone
switchback backup --out ~/backups/phone1
switchback backup --categories ALARM,CONTACT --out ~/backups/alarms
switchback restore ~/backups/phone1            # dry run, decrypts and validates
switchback restore --execute ~/backups/phone1  # restore to the connected phone
switchback ls Pictures                         # browse folders on the phone
switchback pull Pictures/photo.jpg ~/photo.jpg # download one file from the phone
switchback pull-backup ~/backups/phone1 PHOTO/IMG_0001.jpg ~/IMG_0001.jpg
```

## How it works

Protocol details, category lists, and the live verification history are written up in [REVERSE_NOTES.md](REVERSE_NOTES.md). Short version: MTP is the retail transport, the 0x95xx vendor channel carries encrypted JSON commands to the stock phone app, and backup files use the same AES-128-CBC layout with IV prefix as the official app.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE). The vendored libusb copy ships under its own LGPL license, included with the rusb crate.

This project is not affiliated with Samsung. Samsung, Smart Switch, and Kies are trademarks of Samsung Electronics. Protocol behavior was reimplemented from observation of the public wire behavior and the phone app's observable responses.
