# Switchback

[![CI](https://github.com/blazebsc/switchback/actions/workflows/ci.yml/badge.svg)](https://github.com/blazebsc/switchback/actions/workflows/ci.yml)

Switchback is a clean-room, open-source desktop client that backs up and restores Samsung phones. It talks to the stock Smart Switch phone app (`com.sec.android.easyMover`) over USB, using the same MTP and Samsung vendor channel the official PC app uses. No root is needed, no ADB debugging session is needed, and no Samsung binaries are included or required.

The phone app is the privileged endpoint. That is what lets Switchback reach the same deep settings categories the official app reaches, on a stock, unrooted phone.

![Switchback desktop app](docs/screenshot.png)

## Status

Alpha. Backup and restore are live-verified on a Galaxy S23 (SM-S911B), including selective category backup, full backup, and restore to the phone with install of restored apps. CI builds and tests Linux CLI, Linux GUI, Windows CLI, Windows GUI (cross-compiled with precompiled D3D11 shaders), and macOS GUI. Runtime driver binding on real Windows has not been verified yet.

## Downloads

Prebuilt binaries are on the [GitHub Releases](https://github.com/blazebsc/switchback/releases) page, with SHA-256 checksums in `checksums.txt`. Each release is built by CI and includes:

- `switchback-linux-x86_64-cli`: Linux CLI, stable Rust.
- `switchback-linux-x86_64-gui`: Linux GUI with both CLI and GUI.
- `switchback-macos-arm64-gui`: macOS (Apple Silicon) GUI with both CLI and GUI.
- `switchback-windows-x86_64-cli.exe`: Windows CLI.
- `switchback-windows-x86_64-gui.exe`: Windows GUI with both CLI and GUI (double-click to launch).

## Windows cross-build from Linux

The Windows CLI cross-builds with `cargo build --release --target x86_64-pc-windows-gnu`. The Windows GUI needs the GPUI D3D11 HLSL shaders compiled to `.cso` files. Precompiled copies live in `shaders/` (16 files, 8 shader modules, `vs_4_1` and `ps_4_1`), so the GUI cross-build works out of the box:

```sh
GPUI_SHADERS_DIR="$PWD/shaders" cargo +nightly build --release --target x86_64-pc-windows-gnu --features gui
```

To regenerate `shaders/`, compile `shaders.hlsl` from `gpui_renderer_d3d11` with `fxc.exe` (it runs under Wine on Linux) for entry points `<module>_vertex` and `<module>_fragment`, output name `<module>_vs.cso` and `<module>_ps.cso`.

## Features

- Full and selective backup into the stock-compatible encrypted layout (category folders plus `backupHistoryInfo.xml`), so backups stay readable by tools that understand the Samsung format.
- Restore from a Switchback or stock-format backup, with a dry-run validation mode that decrypts and checks files first.
- Password-protected backups using the stock Smart Switch "Encrypt backup data" format: PBKDF2-HMAC-SHA1 PIN key derivation, level-3 AES-256-CBC payloads with per-file salts, and an encrypted `Manifest.exml` authenticator. Enter the same 4 to 16 digit PIN on the phone when prompted. Encrypted backups are marked in the app and need the PIN for verify, pull, and restore. `restore --phone-decrypt` restores the encrypted files as-is and lets the phone validate the PIN and decrypt them; the default path decrypts locally first.
- GUI (GPUI) with dark and light themes: phone section with a category checklist showing phone-reported counts and sizes, backup location, backups list with per-backup file browsing, and an activity log with expand, copy, and clear.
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

## Windows driver note

On Linux, libusb talks to the phone's MTP interface directly and no driver changes are needed. On Windows, the phone is normally bound to Samsung's `dg_ssudbus` / Microsoft's WPD MTP driver, which libusb cannot use. Switchback on Windows needs the WinUSB driver bound to the phone's `SAMSUNG_Android` composite device:

1. Connect the phone and choose File Transfer mode.
2. Run Zadig as administrator, enable Options > List All Devices, select `SAMSUNG_Android`, pick `WinUSB` and press Replace Driver.
3. Replug the phone and choose File Transfer mode again.
4. Run `switchback.exe` for the GUI or `switchback.exe <command>` for the CLI.

While WinUSB is bound to the composite device, Windows' own MTP/WPD view of the phone is replaced (it shows as a `USBDevice`). To go back to Windows MTP/ADB, uninstall the device in Device Manager or revert the driver with Zadig and replug the phone.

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
switchback backup --password 1234 --out ~/backups/phone1  # enter 1234 on the phone too
switchback restore ~/backups/phone1            # dry run, decrypts and validates
switchback restore --execute ~/backups/phone1  # restore to the connected phone
switchback restore --password 1234 --execute ~/backups/phone1
switchback ls Pictures                         # browse folders on the phone
switchback pull Pictures/photo.jpg ~/photo.jpg # download one file from the phone
switchback pull-backup ~/backups/phone1 PHOTO/IMG_0001.jpg ~/IMG_0001.jpg
switchback pull-backup --password 1234 ~/backups/phone1 ALARM/ALARM.zip ~/ALARM.zip
```

## How it works

Protocol details, category lists, and the live verification history are written up in [REVERSE_NOTES.md](REVERSE_NOTES.md). Short version: MTP is the retail transport, the 0x95xx vendor channel carries encrypted JSON commands to the stock phone app, and backup files use the same AES-128-CBC layout with IV prefix as the official app.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE). The vendored libusb copy ships under its own LGPL license, included with the rusb crate.

This project is not affiliated with Samsung. Samsung, Smart Switch, and Kies are trademarks of Samsung Electronics. Protocol behavior was reimplemented from observation of the public wire behavior and the phone app's observable responses.
