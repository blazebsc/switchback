# Smart Switch / Kies, reverse-engineering notes (v2)

Goal (user): backup **everything**, down to the smallest settings, the thing
third-party/ADB tools cannot do. That constraint drives the architecture below.

## Inventory (this dir)

| File | What it is | Version |
|---|---|---|
| `Smart.Switch.PC_Setup.exe` | Smart Switch PC (Windows), InstallShield 21 (`ISSetupStream` payload `[0]`, compressed, not yet unpacked; strings yield nothing) | 4.3.24062.1 (2024) |
| `SmartSwitch4Mac_setup.dmg` | Smart Switch Mac: `.pkg` (XAR) → gz-cpio `Payload` → `SmartSwitch.app` | 5.0.75.1 |
| `com.sec.android.easyMover_3.7.75.2-…apk` | **Phone-side Smart Switch Mobile** (`com.sec.android.easyMover`) | 3.7.75.2, minAPI 23, ~1900 own classes |
| `com.sec.android.easyMover_1.1.03.1-…apk` | Wear companion (`SmartSwitchWearApplication`), not the PC-protocol endpoint | 1.1.03.1, minAPI 33 |
| `Kies3Setup.exe` | Kies 3 (Windows) | 3.2.16084.2 (2016) |
| `KiesSetup.exe` | Kies 2 generation (Windows) | 2.6.4.17113 |
| `KiesMacSetup.dmg` | Kies Mac: same extraction route → `Kies.app` + old `ssuddrv.kext` drivers (SamsungComposite/Serial/MTP/ACM 1.4.32) | 3.1.0.15094_7 (2015) |

Extracted work in `work/` (never commit/redistribute Samsung binaries):
`mac_payload/` (SS Mac), `kies_payload/` (Kies Mac), `apktool37/`, `apktool11/`,
`jadx37/` (phone decompile), `sspc/[0]` (Win payload blob).

## System architecture

```
PC: SmartSwitch.app/.exe
  DeviceCenter.framework   session/device orchestration, AccessoryPacket + ACK/NAK layer
  ssudAoaSdk.framework     USB-Accessory (AOA) transport, raw bulk read/write only
  SamsungMTPSdk/ssudmtpsdk MTP + Samsung vendor-extension ops (fallback/media/firmware)
  KMBase.framework         backup/restore engine (.sbu / folder), Rijndael/AES,
                           DeviceCenter also carries legacy Kies project type
        │  USB AOA (primary, cable to PC)        │ USB MTP + vendor ext (fallback)
Phone: com.sec.android.easyMover  (PREINSTALLED, Samsung system-signed)
  AccessorySenderActivity ← USB_ACCESSORY_ATTACHED, filter manufacturer="Samsung" type="SmartSwitch"
  CableLauncherActivity   ← USB_DEVICE_ATTACHED, VID 0x04E8 (0x6860 MTP, 0x6865/66 PTP, 0x6870 MIDI…)
  AccessoryDeviceService / OtgConnectService / connectivity/otg/*  = SSM session handler
  osmosis/* (≈920 classes) = phone↔phone + iOS-OTG engine (not needed for PC client)
  ~250 category exporters/importers (see "What gets backed up")
```

Kies vs Smart Switch: **same engine, successive generations.** Mac Kies 3.1 and
Smart Switch Mac 5.0 ship the same `DeviceCenter`/`KMBase` lineage (headers:
`ProjectType {SUA, SmartSwitch, Kies}`, `Device_{Obex,Modem,SSM}`; model table lists
Wave/Bada-era devices). Kies 2.x (`.sbu`/`.smm` files, see prior art below) is the
older feature-phone dialect. Build one desktop engine; Kies = legacy profile + `.sbu` reader.

## Wire protocol (PC ↔ phone, cable), now understood from both ends

Three stacked layers. Evidence: phone `v7/w.java`, `v7/f.java`, `w7/j.java`, `x7/a.java`,
`t0/d.java` (jadx); Mac `DeviceCenter` ObjC symbols (`AccessoryPacket`, `AOADeviceManager`,
`addAccessoryPacket:`, `createSSM_AOACommand:…`).

### L1, Android Open Accessory handshake (standard Google AOA)
PC (DevGuru `ssudAoaSdk`, also on Windows in some form): get protocol version →
send identify strings (0=manufacturer, 1=model, …; PC binary contains `Samsung` /
`SmartSwitch` literals) → start accessory mode. Phone re-enumerates as accessory;
`AccessorySenderActivity` launches. No Samsung-secret step at this layer.

### L2, Reliable packet layer ("AccessoryPacket")
All traffic after handshake is framed packets over the AOA bulk stream:

```
offset 0  int16  BE  startTag   = 0xFBFC
offset 2  int16  BE  type       1 = DATA, 2 = ACK, 4 = NAK
offset 4  int32  BE  seqNum     (negotiation packet uses 0)
offset 8  int32  BE  totalSize  = 18 + dataLen (+2 if padded)
offset 12 int16  BE  hasPadding (1 when (18+dataLen) % 512 == 0 → exact-512 USB ZLP avoidance)
offset 14 int16  BE  reserved = 0
offset 16       …    payload
end             int16 BE endTag = 0xFDFA        (+ int16 0xFEDD if padded)
```
Sender chunks payload to negotiated `acc_packet_size` (phone default 32767,
receiver buffer 307272), keeps a retransmit queue, ACK/NAK by seqNum
(NAK packet = 1-byte dummy payload, type 4). Identical class exists Mac-side
(`-[AccessoryPacket initWithData:type:sequnceNumber:]`, `_nakSequenceNumber`).

### L3, Negotiation, then SSM JSON commands
First DATA packet: negotiation JSON
`{acc_ver, acc_type, acc_app_ver, acc_support_ver, acc_device_type, acc_packet_size,
acc_status, acc_sub_status}` (+ `acc_auth_message`/`acc_hmac` **only for wireless
phone↔phone D2D**, cable/PC mode omits them: phone `g8.b.a()` returns null unless
serviceType==D2D, and receiver skips auth when key is null. **No shared-secret barrier
for the PC cable protocol.**)

Then SSM session: JSON objects `{"command": "<snake_case>", …}`, replies echo
`command` + `code`. Phone dispatch (`connectivity/otg/w.java`, `getCommand(str)`):

| command | phone handler semantics | key fields |
|---|---|---|
| `check_version` | reply own easyMover versionCode + type SEP/SEPLITE/OEM | req `version` |
| `share_dummy` | exchange per-session random hex `dummy` (see crypto) | `dummy_mine`, `dummy_yours` |
| `check_app_status` | SSM state machine status | `status`, `substatus`, `has_permission`, `dummy` |
| `launch_ssm` | start backup/restore session on phone (user taps through UI) | n/a |
| `get_transferable_items` / `get_updated_items` | catalog of backupable items per category | `data` |
| `make_folder` / `delete_file` | create/remove dirs/files under backup sandbox (path-validated) | `path[]`, reply `count` |
| `send_file` | **PC→phone**: save JSON-embedded content (`json` field) to `path` (manifests/small files) | `path`, `json` |
| `receive_file` | **phone→PC**: read file at `path`, return content inline as JSON | `path` |
| `post_install` | after APK restore, trigger installs | n/a |
| `enhance_transfer`, `secure_folder`, `make_more_space`, `send_simple_message`, `install_ios_apps` | extras (boost mode, Secure Folder, iOS-app install on restore) | n/a |
| `get_fus_info`, `enter_fus_mode` | firmware-update (FUS server) info / enter download mode | n/a |

Large media/file payloads move as packet-layer DATA streams initiated by these
commands (exact app-level chunking/encryption of raw files = confirm on capture);
manifests and category payloads ride inline JSON.

## Backup format & crypto (corroborated by public prior art)

PC backup = folder tree, one subfolder per category; each payload file is
`IV(16) ‖ AES-128-CBC ciphertext (PKCS#7)`. Some categories are `ZIP` containers
whose entries are themselves encrypted (`<CAT>/<CAT>.zip` pattern).
Container types in `KMArchiver`: `.sbu` (legacy Kies/SmartSwitch single-file) or folder.

Key chain (local evidence: `share_dummy`, `exchangeDummyAoA:`; spec confirmed
against the public [SmartSwitch-Backup-Analyzer](https://github.com/mauronofrio/SmartSwitch-Backup-Analyzer)
project, AGPL, use the *facts*, don't copy its code):

1. Session generates random hex `dummy` (32–128 hex chars).
2. `backupHistoryInfo.xml` in the backup stores `<Dummy>` = AES-128-ECB encryption
   of the dummy hex string under fixed ASCII key **`0b1e96db05d64ea4`**, hex-encoded.
3. Payload key = `SHA256(dummy_hex_utf8)[:16]`. For password-protected
   backups see the 2026-12-29 password section below: PIN-derived dummy
   (PBKDF2) plus level-3 payloads (IV16 || salt16 || AES-256-CBC) and
   encrypted `Manifest.exml`.
Extra local finds: phone `d6/x.java` static AES key `imissyouhangeena` + fixed IV,
phone↔phone osmosis file encryption, not the PC backup chain. Mac `KMBase` uses
Rijndael (AES) + `GetMTPSerialKey/IV` helpers for the MTP-extension path.

## What gets backed up (why third-party tools can't match it)

`KMContentsCategoryEnums.h`: **~250 `BACKUP_TYPE` categories**, e.g.
contacts/messages/calllog/calendar/Samsung Notes, media, APK list/files,
**GlobalSettings, PhoneSettings, AppSettings, WiFi/Bluetooth settings,
HomeScreen layout, QuickPanel, Display/Font, Accessibility, Languages,
Notifications, Camera, Clipboard, DefaultApps, RuntimePermissions,
SecureFolder, certificates, blocked list, alarms/world-clock**, written by the
phone app, which holds 248 permissions incl. Samsung-signature/privileged ones
(`INSTALL_PACKAGES`, `WRITE_SECURE_SETTINGS`, `com.samsung.*` providers,
`com.sec.android.permission.*` backup/restore grants) because it is **preinstalled
and Samsung-platform-signed**.

Honest limits (even official Smart Switch): third-party app *private data* and
authenticator secrets are sandbox-blocked for everyone; "everything" = everything
Samsung exposes to its own system app across those ~250 categories. That is still
far beyond ADB/ContentProvider reach, and beyond any clean-room phone app, which
cannot obtain those signature permissions without Samsung's platform key (or root).

## Prior art online

- **[KSwitch](https://github.com/Zyren-Lab/KSwitch)** (GPL-3, Kotlin, Linux GUI),
  agentless **ADB** alternative: ContentProvider queries + file pull, needs USB
  debugging. Proves demand; by design cannot do deep settings/Samsung-private
  restore, i.e. it does *not* meet our goal. Useful as UX reference only.
- **[SmartSwitch-Backup-Analyzer](https://github.com/mauronofrio/SmartSwitch-Backup-Analyzer)**
  (AGPL-3, Python), offline decryptor/exporter for PC backup folders (key recovery
  in §crypto above). Our backup *writer* should target this exact format so backups
  are readable by stock-restore and this tool. Don't copy AGPL code; reimplement from spec.
- **SBU-Extractor** (MIT, C#) + Smartphone-Backup-Data-Extractor (C++), legacy
  Kies `.sbu`/`.smm` exporters; reference if we add Kies-era file support.
- **SamFetch**, FUS firmware-download API (the `get_fus_info` path); separate subsystem.

## Decision

**Desktop client ↔ stock phone app. No replacement phone app.**

- The deep-backup goal *requires* the privileged stock endpoint. A clean-room
  phone app gets degraded permissions forever; an ADB client (KSwitch-style)
  never had them. The only way to “backup everything” is to speak SSM/AOA to
  `com.sec.android.easyMover` exactly like Samsung's PC client does.
- No auth barrier found on the cable path (HMAC negotiation is wireless-D2D only);
  identify strings and packet framing are now spec'd from both binaries.
- Building both sides would be ~2×90% of Samsung's code (phone side alone: osmosis
  engine, iOS-OTG native lib, Wear, cloud) to reach a *worse* result.

Risks: Samsung updates easyMover/SSM version (`check_version` negotiation exists);
non-Samsung phones w/o easyMover (sideloaded APK works degraded); password-backed
backups use an unpublished key derivation (skip v1).

## Plan

0. **Live capture to confirm** (needs Galaxy phone + cable): usbmon/Wireshark capture
   of stock Mac/Win client session → verify AOA identify strings (expect
   manufacturer `Samsung`, model `SmartSwitch`), negotiation values, ACK/NAK timing,
   and large-file chunking. Everything else above is already binary-proven.
1. **Linux CLI v1**: libusb AOA (no driver needed on Linux) → AccessoryPacket layer →
   negotiation → `check_version`/`share_dummy`/`check_app_status` → `launch_ssm` →
   `get_transferable_items` → category backup into the standard encrypted folder
   format (dummy-key chain above), readable by stock restore too.
2. **Restore**: reverse flow (`send_file` manifests, `post_install`), category by category.
3. **Backup reader/exporter**: standalone `.sbu`/folder decryptor (Kies legacy included).
4. **MTP fallback + FUS firmware** (`get_fus_info`/`enter_fus_mode`, SamFetch-style).
5. **Windows/macOS transports**: WinUSB binding / DriverKit dext around the same core.
6. Only if a gate appears: minimal companion app, with evidence of exactly which
   category needs it.

## Root / companion-app alternatives (assessed)

| Capability | Stock easyMover | Own app, no root | Own app, root (Magisk su) |
|---|---|---|---|
| Contacts/call log/calendar | yes | yes (runtime perms) | yes |
| SMS/MMS | yes (privileged) | no, only as default-SMS app (invasive hack) | yes |
| Media, files, APK list | yes | yes | yes |
| Secure/global settings (read+restore) | yes | read subset only; restore blocked (`WRITE_SECURE_SETTINGS` = signature) | yes (`su settings put` / DB) |
| Wi-Fi passwords | yes | no (redacted since Android 10) | yes (`WifiConfigStore.xml`) |
| Homescreen/widgets, Samsung Notes/Internet, call/message settings | yes | no (signature providers / launcher-private DB) | yes (direct DB reads; fragile across versions) |
| Accounts, default apps, runtime perms | yes | partial read, no restore | mostly yes |
| Bluetooth pairings | metadata+ | names only | mostly (bt config files) |
| 3rd-party app private data | **no** (even Smart Switch PC) | no | **yes** (tar `/data/user/0/…`), exceeds Smart Switch, restore compatibility caveats |
| Samsung Pass / Knox / blockchain keys | metadata / re-vault only | no | no, hardware-backed (TrustZone/KeyMint), root can't extract |

- Root companion ≈ Smart Switch fidelity on unlocked devices, and beyond it for app data,
  best realized by reading DBs/files directly (no SSM needed). Costs: Knox fuse blown on
  Samsung (Pay/Pass/Health die, irreversible), Play Integrity failures, wipe on bootloader
  unlock, bootloop risk writing system DBs, CE storage unavailable before first unlock.
- No-root companion ceiling = KSwitch/ADB tier: public-data backup only. Shizuku (shell-uid
  binder) raises it somewhat (some settings writes, pm installs) but still not signature
  providers or other apps' private data. The wall is Android's permission model, not effort.
- Implication: root-companion is a viable *optional phase-2 mode* for rooted phones, with a
  divergent backup format (root tar/SQLite dumps, restore needs root too). Desktop↔stock
  remains primary: works unrooted, format-compatible with official restore.

## Live-device findings (S23 SM-S911B, temporary KernelSU root for diagnostics only)

Product requirement: **non-rooted phones, ADB debugging OFF**, that's the stock
Smart Switch model (AOA/MTP to easyMover). Root/adb below is only a diagnostic
shortcut and must never become a runtime dependency.

- Phone: Android 17, `easyMover` 3.7.74.7 (versionCode 377407130) installed as
  updated priv-app; `INSTALL_PACKAGES: granted=true`, Samsung signature
  permissions granted, corroborates §privileged endpoint.
- USB gadget (configfs `/config/usb_gadget/g1`): functions include
  `accessory.gs2`, `ffs.mtp`, `ffs.adb`, serial/ACM (`ss_acm.0`), `ss_mon`.
  Active compositions tested bind only `ffs.adb`+`ss_mon`, resp.
  `ffs.mtp`+`ss_acm.0`+`ffs.adb`+`ss_mon.mtp`, **accessory.gs2 is not linked
  in either**, and a plain AOA `START_ACCESSORY` handshake against
  `04e8:6860` does not re-enumerate the device as `18d1:2d00`.
  So on modern Samsung, switching to AOA needs whatever stock PC does first
  (`AOADeviceManager ChangetoAoADeviceMode:` / ACM-serial or MTP-vendor-ext
  trigger, possibly after the user picks a USB mode), **confirm by usbmon
  capture of a stock client session; no adb/root needed for that capture.**
- AOSP composition reference on-device (`init.usb.configfs.rc`):
  `sys.usb.config=accessory` / `accessory,adb` binds `accessory.gs2` as f1,
  the composition a host AOA start can actually switch from. The adb/mtp
  compositions never bind it, hence our handshake no-op. (Root-assisted
  diagnostic: temporarily set `accessory,adb`, run probe, restore `adb`;
  retail trigger still TBD via capture.)

Phase-1 desktop code (Rust, `desktop/`): AOA handshake, AccessoryPacket +
ACK/NAK session, negotiation + SSM `check_version`/`share_dummy`/
`check_app_status`, backup crypto. 10 unit tests pass (mock transport).
`samswitch devices` correctly finds the S23 (`04e8:6860 SAMSUNG_Android`);
`probe` currently stops at the accessory-switch step above.

Follow-up tests (same session):
- In Samsung (`04e8:6860`) mode our AOA handshake reaches the kernel
  (`ACCESSORY=GETPROTOCOL/SENDSTRING/START` uevents in `dumpsys usb`), yet
  the device never re-enumerates as `18d1:2d00` within 20s.
- Forcing composition `accessory,adb` (root prop) *does* present
  `18d1:2d01` and ADB stays up, but `AccessorySenderActivity` does not
  auto-launch (no permission prompt observed; launcher remains foreground),
  so nobody opens the accessory FD and our negotiation bulk-write stalls
  until timeout. Manual `am start` of the activity without the system
  `EXTRA_ACCESSORY` parcel lands on the help/wireless UI, not PC mode.
- Conclusion: retail trigger is not plain AOA-start-then-open; stock PC
  must do an additional step (ACM serial `/dev/ttyGS*` ss_acm channel or
  MTP vendor-ext) and/or rely on the system accessory-permission prompt
  flow. Definitive next step: usbmon/USBPcap capture of a *stock* session
  (Windows/VM with USB passthrough, the Wine-installed SmartSwitchPC
  can't see the phone from Linux Wine). Windows install inspected:
  native MFC/VC90 C++ (`mfc90u.dll`, ToolkitPro, `SmartSwitchPC.pdb`),
  AOA/MTP transport in the DevGuru `ssud*` driver stack
  (`dgderapi.dll`, `ss_*` .sys/.inf) rather than the main exe.
- Phone restored to `sys.usb.config=adb` after tests; ADB stable.

## Stock Windows session capture (2026-12-19, usbmon bus 5 via WinBoat passthrough)

Stock Smart Switch PC 4.3.24094.1 in the WinBoat VM, phone in File Transfer
(MTP) mode. Captures: `/tmp/samswitch-stock.pcapng` (1,084 pkts, detection),
`/tmp/samswitch-stock2.pcapng` (222,702 pkts / 26MB, connect + transfer start).

- **No AOA at all in the Windows session**: zero control transfers with
  bRequest 51/52/53; device stays `04e8:6860` MTP mode throughout
  (interfaces: MTP EP1, ACM modem EP2, ADB). Windows uses **MTP + ACM**.
- MTP opcodes seen (tshark `usb-ptp`): standard `1001` OpenSession,
  `1002` GetObjectHandles, `1004/1005` storage info/IDs, `1007` GetObject,
  `1008` GetObjectInfo, `1009/100b` prop desc/value, `1014` GetPartialObject,
  `1016` GetObjectPropList; Samsung vendor-ext `0x9501/9502/9503`,
  `0x9801/9802/9805` (semantics TBD from DeviceCenter disasm).
  Session preamble in capture: `1002, 1001, 1016, 9801×…` at connect.
- Strings in bulk data: `SmartSwitch`, `OtgBackupTemp`,
  `cat_back_dummy.xml`, `microsoft.com: 1.0; samsung.com/kies: 6.0;
  samsung.com/devicestatus: 0;` (Kies MTP vendor-extension handshake),
  app icon/catalog files, i.e. PC enumerates/downloads phone files and
  the `SmartSwitch/OtgBackupTemp` staging area over MTP objects.
- Implication: **primary retail desktop path = MTP** (user selects File
  Transfer; no accessory switch, no root, no ADB). AOA/SSM remains the
  Mac-style path (already implemented in Rust `probe` up to negotiation)
  and phone↔phone path. Next implementation step: Rust `mtp.rs`,
  OpenSession, storage/object enumeration, vendor-ext device-info,
  GetObject/SendObject over the existing bulk transport; map the
  0x95xx/0x98xx vendor ops from DeviceCenter (Ghidra) as needed.

### MTP probe working on SM-S911B (2026-12-19, `samswitch mtp`)

- Full flow works unrooted over libusb (no ADB involved): OpenSession →
  GetDeviceInfo (Samsung, vendor ext `0x6` Kies) → SetDevicePropValue
  SessionInitiatorInfo (`Windows/10.0.19044 MTPClassDriver/…`) →
  0x9801 props-supported → GetDevicePropDesc(DeviceFriendlyName) →
  GetStorageInfo(`0x10001`) → GetStorageIDs → GetObjectHandles
  (assoc=`0xFFFFFFFF` for root; assoc=0 → response `0x2009`).
  Result: `Internal storage 111346135040 B total / ~25.5 GB free`,
  116 root-level objects. StorageInfo dataset is the canonical PTP
  layout (type/filesystem/access u16s, max/free u64 @6/@14, desc @26).
- Gotchas found: (a) fresh sessions returned zero storage IDs until the
  stock initiation sequence was replicated (exact trigger among
  initiator/propdesc/storage-info-first not isolated); (b) KDE
  `kiod6`/gvfs watcher claims the MTP interface on this desktop
  (`Resource busy` for libusb), kill it during sessions; retail
  desktops without gvfs-mtp watchers won't hit this;
  (c) `GetStorageIDs` count=0 also reproduces in libmtp on this phone
  when storage isn't mounted in the responder.
- GetObjectInfo/GetObject proven live: parser handles Samsung's 64-bit
  ObjectSize dataset variant (libmtp heuristic); downloaded sample
  `s14.xml` (14,608 B, size+SHA256 verified, saved to `work/sample-s14.xml`).
  14 unit tests pass.
- SendObjectInfo/SendObject proven live (sent `samswitch-probe.txt` to
  storage root, read back byte-identical; file left on phone). Key
  details from stock capture: command params are only
  `[StorageID, ParentHandle]` (format is in the dataset; parent
  `0xFFFFFFFF` = root, `0x201A` otherwise), dataset is the full
  52-byte-header ObjectInfo layout with dataset StorageID/Parent = 0.
- Vendor-ext sequence in stock capture (right after GetStorageIDs):
  `0x9503` ×2 (params 2, 3; host sends 272 zero bytes data phase), then
  repeating `0x9501` (host→device data = Base64 text blobs, ~90–220 B
  chunks, decoded = high-entropy binary) interleaved with `0x9502`
  (no-data command/response pairs), then standard ops resume
  (GetObjectHandles assoc=`0xFFFFFFFF`, GetObject downloads, and
  SendObjectInfo folder creation e.g. `SmartSwitch` at tid 0x13a).
  `0x9501/9502/9503` are the Samsung vendor-ext transport phases
  (SendCommand/SendData/SendResponse in `SamsungMTPSdkCore`
  `libSendCommand`/`libSendData`/`libRecvData`, opcode itself is
  caller-supplied, so semantics live in the upper `SamsungMTPSdk`
  layer's `VendorExtTransactionRun`; core .o extracted to
  `/tmp/opencode/mtpcore/` for disasm). `0x98xx` are standard MTP
  extension ops (9801 GetObjectPropsSupported, 9802/9803 prop
  desc/value, 9805 GetObjPropList, 9811 SetObjectReferences).
- Vendor dispatcher decoded (`-[MTPExtAccessManager send:isControl:withTimeout:]`
  @0x4483d1 in DeviceCenter x86_64): wire opcode =
  `0x9501 + 2*isControl` (9501 data / 9503 control); then
  `vendorMTPExtSendCommand` (params=[paramArray, &totalLen], stack
  Direction=4) → `vendorMTPExtSendData` (Direction=`0x10004`) →
  `vendorMTPExtSendResponse` (24-byte zeroed param struct, resp code
  u16). Selref VA for the SendCommand selector = `0x53c718`
  (methname VA 0x46af91). Pre-processing loop before the opcode select
  (0x448515–0x448603) converts the input into the int parameter array,
  Base64/encryption transform for 9501 payloads likely there.
- Next: read that preprocessing loop + `recv:` path (0x448cd1,
  opcode 0x9502 fixed) to recover blob encoding/crypto, then
  category backup writer.
- Vendor session replicated live end-to-end (Rust `vendor` command):
  9503 controls [2],[3] → encrypted `check_version` (9501, retry on
  DeviceBusy while polling 9502) → `launch_ssm` (returns session dummy,
  deterministic per device/connection) → wrapped `receive_file`
  DeviceInfo.json → `make_folder` signals (DeviceInfoAck,
  GetBigFolderMax, MakeMediaList, RequestBackup) with generated files
  landing directly in `OtgBackupTemp/` (`BigFolderMax.json` 42 B,
  `Media_List.json` ~19.5 MB, both downloaded via standard MTP and
  size-verified) → `check_app_status` (IDLE/DEV_CONNECTED) →
  `get_updated_items` (~20 KB JSON after ~118 polls).
  Crypto: AES-128-CBC, key/IV = hex-decoded Secured MTPSerialKey/IV
  (`imissyouhangeena` / phone d6.x constants), plaintext = JSON+NUL,
  PKCS7, Base64 MIME. Poll responses: 4-byte status while pending,
  then one encrypted data phase with `[status u32][len u32][payload]`
  framing stripped by `vendor_recv`.
- Remaining: SmartSwitchBackup.json manifest format + category export
  trigger after RequestBackup. Definitive source = longer stock capture
  (VM SmartSwitch, one-category backup), host usbmon via pkexec tshark,
  decrypt all 9501 chunks. Then: send_file manifest → phone exports to
  staging → download categories → encrypt to backup folder with
  launch_ssm dummy key → BnRDone signal.
- **Full backup achieved (2026-12-20)**: `samswitch backup` replays the
  stock sequence (controls → check_version → launch_ssm (dummy) →
  receive_file DeviceInfo → staging signals → RequestBackup → status
  poll → BnRDone), downloads every staged category over standard MTP,
  encrypts each file (dummy key) into a Samsung-format backup folder
  with `backupHistoryInfo.xml`. Verified live on SM-S911B:
  `work/backup-full1` = 14 GB, 523 files, 75 categories, history dummy
  decrypts to the launch dummy, category files decrypt to valid ZIPs.
  (Run used `--skip-export` because the phone had already generated
  staging from the manifest left by the VM stock session; the
  RequestBackup+poll path is implemented but its status polling can
  stall while the phone is busy generating, see vendor.rs polls.)
  Remaining: GUI, Windows/macOS transports. Selective export implemented
  (next bullet).
- **Selective export proven**: stock sends ReqItemsInfo.json (2,924 B in
  capture: `{ListItems:[{Type,ViewCount,Size,FileListCount:0,
  FileListSize:0}…], SecurityLevel}`) via standard MTP SendObject to
  `OtgBackupTemp/` before RequestBackup. Our `backup --categories …`
  builds the same document from the `get_updated_items` inner JSON
  (filtered + stripped fields), uploads it, and the phone exports only
  the selected categories (verified: `--categories ALARM` → 1-item
  ReqItemsInfo, staging stability at 2,553 B, encrypted backup written
  and independently decrypt-verified). Backup completion detection now
  uses staging-size stability over selected categories (status stays
  BACKUP/BACKUP_START until BnRDone, so SSM status alone never flips).
- **Restore proven live (ALARM)**: `samswitch restore [--execute]
  [--categories A,B] <backup_dir>`, dry-run validates/decrypts the
  backup locally; execute replays stock initiation, fetches
  `get_updated_items`, uploads its inner JSON back as
  `OtgBackupTemp/ReqItemsInfo.json` (required: phone's
  `updateRestoreDataInfoToMainDataModel` fails with “files do not
  exist” without it), uploads decrypted category files to staging
  (deleting same-name staging copies first), signals `RequestRestore`,
  polls substatus transitions (`TRANSFER_END` is entered at restore
  *start*; completion = later `DEV_CONNECTED`), then `BnRDone`.
  Verified on SM-S911B: phone shows “All done”, logcat `_doRestore …
  All Done` + `SMART_SWITCH_COMPLETED` broadcast. Backup poll loop was
  replaced with staging-size-stability detection in the same pass
  (full-flow ALARM backup re-verified).
- Restore hardening + transports: `post_install` vendor command wired
  after restore poll (phone handler installs staged APKs, returns
  status=true; ALARM restore re-verified live with “All done” screen).
  Restore completion now breaks after 10 TRANSFER_END polls (state
  persists until BnRDone, so DEV_CONNECTED may never be observed).
  Windows build proven: `cargo build --target x86_64-pc-windows-gnu`
  (vendored libusb) produces a working 1.1 MB PE binary, remaining
  Windows work is runtime WinUSB driver binding only. macOS target
  check fails only at the libusb C cross-compile step (no Apple
  SDK/clang on this Linux host); the Rust code has no OS-specific
  cfg branches (rusb/libusb is the transport on all platforms).
- **GUI shell (GPUI)**: `switchback gui` (feature `gui`, gpui-kit 1.0 /
  GPUI 0.3, requires nightly Rust). Session operations refactored into
  library `session_api` with a log callback (CLI and GUI share them).
  Window shows device list (auto-refresh on launch), category/output
  inputs, Backup / Dry-run restore / Restore workers feeding a live
  log pane. Verified launching on this desktop listing the connected
  SM-S911B (`04e8:6860 SAMSUNG_Android`). Project renamed from SamSwitch
  to Switchback and licensed GPL-3.0-or-later on 2026-12-20.
- **GUI friendly pass (2026-12-21)**: auto-refreshing device list with
  File Transfer steps when no phone is found, category checkboxes with
  phone reported counts and sizes (`fetch_item_categories` in
  session_api, `parse_item_categories` in backup.rs, also exposed as
  `switchback categories`; live verified against the S23), structured
  ProgressEvent plus a cancellable AtomicBool through backup/restore
  (checked between files and status polls), a determinate GPUI progress
  bar, a backup picker that scans a folder with `load_backup`, a
  two-step restore confirmation, plain English error hints, a completion
  summary with an Open backup location button, and sane defaults (no
  more ALARM or test folder defaults in the GUI). Unit tests 22 pass.
  GUI click through of Load categories still needs a human mouse click,
  since Wayland has no screenshot click automation here. The same
  session_api fetch path is live verified through the CLI.
- **GUI light redesign (2026-12-21)**: dropped the dark slate theme after
  it read as generic AI output. Now flat light panels with hairline
  borders and small corner radius on a gray window background, plain
  status text instead of a pill badge, theme default progress color,
  light blue selected backup row, pale yellow restore confirmation, and
  a light inset Activity log that grows with the window. Layout is now
  a Phone card on top, Back up and Restore cards side by side, and
  Activity below. Verified by screenshot with the S23 connected and the
  backup picker listing the existing test backups.
- **GUI blueprint redesign (2026-12-21)**: user asked for something
  insane that does not read as AI output, so the light theme above was
  replaced the same day with a patent blueprint look. Deep blueprint
  blue with a faint white grid drawn from absolute divs, Liberation Mono
  set as the theme font for every component, sharp cornered translucent
  sheets with white hairline borders, surveyor yellow reserved for the
  primary action, progress, and selection, numbered sections (01 BACK
  UP, 02 RESTORE, 03 ACTIVITY), and a FIG. 01 phone outline on the left
  whose screen shows connection state, current status, live percent,
  and the home bar. Verified by focused screenshot with the S23
  connected. The light palette is a constants swap away if this ever
  needs dialing back.
- **GUI Fluent redesign (2026-12-21)**: user still read the blueprint
  version as AI output, so the layout was rebuilt from Microsoft's
  Windows app design guidance (learn.microsoft.com/windows/apps/design:
  design principles, typography, color, app silhouettes, navigation
  basics). Changes: left navigation silhouette with Backup, Restore,
  and Activity pages and the phone status pinned in the pane footer;
  theme tokens for every color (background, secondary, border,
  muted foreground, selection, primary) with no hardcoded palette;
  platform default font with the Liberation Mono override removed;
  sentence case on all UI text; semibold titles, regular body text,
  left aligned; accent color only on the primary button, selection,
  and progress. Verified by focused screenshot of the Backup page.
- **GUI standards redesign (2026-12-21)**: rebuilt again to the user's
  written UI/UX standards (Zed/Linear grade, dark sophisticated theme).
  One Tokens struct built from GPUI theme colors, no hardcoded palette
  outside it; 4px based spacing; flat sections separated by hairline
  dividers instead of cards; sidebar with vector icon navigation
  (Download, ArchiveRestore, Activity, Smartphone, FolderOpen from
  gpui-kit assets); reusable RenderOnce components NavItem, PageHeader,
  and BackupRow with hover states; sentence case throughout. QA loop
  per the standards: built, screenshotted Backup, Restore, and Activity
  pages (SWITCHBACK_PAGE env var picks the start page for screenshots),
  found five issues (empty Backup page body, wrapping phone hint, rows
  wrapping to three lines, oversized window bounds, weak Activity empty
  state), fixed them (Recent backups section on Backup reusing
  BackupRow, shorter hint, two line backup rows, 960x800 bounds, empty
  state text), and re-screenshotted all three pages at the tiled window
  size. Remaining gap: button clicks still need a human mouse, since
  there is no Wayland click automation in this environment.
- **GUI transfer desk layout (2026-12-21)**: user asked for a completely
  different style and layout under the same standards. Sidebar and
  pages deleted. One screen now: a top toolbar with connection state,
  a phone checklist column on the left (centered empty state until
  categories load), a narrow center rail holding the live percent,
  progress bar, and the primary Back up action, a computer column on
  the right with backup location and the selectable backups list plus
  restore actions under it, and an Activity strip along the bottom.
  Same Tokens, dark theme, BackupRow component, buttons with icons,
  and all session logic. Two screenshot QA rounds: first pass had an
  empty phone column void, redundant status text in the center rail,
  restore buttons stranded at the column bottom by a flex spacer, and
  a cluttered toolbar device string. Fixed with a centered empty
  state, Ready headline in the rail, natural height backup list with
  actions under it, and the VID/PID stripped from the toolbar name.
  Final screenshot verified at the tiled window size. Page enum and
  the SWITCHBACK_PAGE screenshot hook from the previous layout are
  gone, single screen needs neither.
- **GUI explorer, backup browser, activity revamp (2026-12-21)**: user
  reported the lists would not scroll. Root cause was GPUI scroll
  containers having no visible scrollbar by default. All scroll areas
  (categories, backups, explorer, backup browse, log) now use
  gpui-component Scrollbar via ScrollableElement.vertical_scrollbar,
  the same pattern gpui-component uses in its own settings page and
  dialogs. Log auto-scroll switched from scroll_to_bottom (applies
  against the previous layout and landed short) to scroll_to_item on
  the last line from render when the line count changes. Activity
  strip revamped: expand/collapse between 150px and 320px, Clear
  button, correct line count pluralization, error lines in danger
  color, Tip lines in accent color. Left column gained a Checklist /
  Files segmented toggle. Files tab browses the phone over plain MTP
  (new list_device_folder and pull_device_file in session_api, no
  vendor session needed): Up and Refresh controls, folder and file
  rows with sizes, Pull to this computer downloads the selected file
  plain to Documents/Switchback/pulled. Right column gained Browse:
  selecting a backup and pressing Browse lists its decrypted file
  names per category, and Pull selected file from backup decrypts one
  entry to pulled, so a single photo or video can be recovered from a
  backup without a full restore. Backup browse panel and activity
  colors verified by screenshot. Phone file pull still needs a live
  click through once the phone enumerates again in File Transfer mode;
  it shares the get_object path already proven live by backup
  downloads. SWITCHBACK_START_FILES and SWITCHBACK_AUTOBROWSE env
  hooks exist for screenshot QA of these panels.
- **Cleanup and UI features pass (2026-12-21)**: compiler warnings
  brought to zero (dead read_chunks field and its VecDeque import
  removed from session.rs, unused transport import in session_api,
  unused mut in transport, unused rgb import and dead Tokens.selection
  field in gui.rs, ignored close() result in main.rs mtp_probe).
  New UI features: filter text boxes for the category checklist and
  the backup file browser (case insensitive, with a no-match line),
  Verify all files on the right column which decrypts every file in
  the selected backup with progress and a pass or fail count (the
  decrypt path itself live verified through the CLI restore dry run,
  which decrypts all files), and Copy button in Activity which puts
  the full log on the clipboard through GPUI ClipboardItem. Tests
  still 22 pass. Screenshot shows the filter box in the browse panel,
  Verify all files button, and Copy in the Activity header.
- Full-flow (non-skip) backup also verified with `--categories ALARM`:
  RequestBackup → status stays `BACKUP/BACKUP_START` for the whole
  export+download phase (it only leaves that state after BnRDone /
  disconnect, so status-change completion detection never fires, the
  loop exhausts its poll budget, then downloads successfully;
  `work/backup-test2` ALARM.zip decrypts correctly). Product fix:
  detect completion via staging-size stability, not SSM status.
- Vendor descriptor/callers update: descriptor class (alloc via classref
  `0x53c9f0`) has `info` (KMTPVendorInfo-like) with `data` (NSData),
  `messageID`, `messageString`; descriptor itself carries `opParams`
  (NSArray<NSNumber> → wire params). `startUpdateBulkFiles` sends
  control opParams=`[2]`, messageID=2 (matches first capture 9503
  param=2; second control = param 3). `showProfile:` (0x4148d) forwards
  its argument as messageString with opParams=`[2]`, messageID=1;
  `openSerialMTP:` builds descriptors with opParams=`[4]`,
  messageID=0, messageString=nil. Remaining unknown: who builds the
  messageString/data payloads (Base64 of encrypted JSON?), trace
  callers of `showProfile:` / the descriptor `info.data` setters.
- Descriptor/callers decoded: `send:` wrappers convert the descriptor's
  `opParams` (NSArray<NSNumber>) to the uint32 wire params and send its
  `data` (NSData) via SendData. Callers are in
  `-[MTPService startUpdateBulkFiles]` (4 sites: ~0x38000, 0x41500,
  0x1eb800, 0x1f4c00 in x86_64 slice) building descriptors via
  `setOpParams:` (e.g. `[2]`), `setMessageID:` (1 or 2),
  `setMessageString:` (NSString payload, Base64/crypto likely applied
  when constructing that string/data before the call), then
  `+[MTPExtAccessManager sendControl:toDevice:]`. `recv:` uses opcode
  `0x9502` fixed. Next: read those 4 call sites from their function
  starts to recover messageString construction (Base64 of encrypted
  JSON?), that is the last unknown before implementing vendor send/recv
  and the category backup writer.
- Vendor-ext disasm status: `SamsungMTPSdkCore` (core .o extracted to
  `/tmp/opencode/mtpcore/`): `libSendCommand` at 0x1a4a is generic
  (opcode caller-supplied, stored at ctx+0xc2c); `9501/9502/9503`
  constants are *not* in the SDK, they are passed by DeviceCenter
  callers (`-[MTPExControl vendorMTPExtSendCommand:…]` 0x1499d8 /
  `-[MtpControl …]` 0x20c26 are thin objc_msgSend wrappers to
  `mtpDextVendorExtSendCommand`). Next: find selref VA for selector
  `vendorMTPExtSendCommand:OperationCode:pParameter:pTotalDataLength:Direction:`
  in DeviceCenter x86_64 slice (`/tmp/opencode/devicecenter_x64`),
  grep disasm for call sites, read the 0x950x immediates + parameter
  struct (9503's 272-byte zeroed data phase) and the Base64/encryption
  applied to 9501 payloads (likely in the same callers).

### Live vendor success (2026-12-19)

- Stock-style sequence works live on SM-S911B: 9503 control `[2]` + poll
  9502, 9503 control `[3]` + poll 9502, then 9501 encrypted `check_version`
  chunk. 9502 decrypts to:
  `{"result":"success","reason":"none","data":{"command":"check_version","code":0,"version":"377407130","type":"SEP"}}`.
- Wire crypto: AES-128-CBC with key `imissyouhangeena`, IV hex-decoded
  `26c7d1d26c142de0a3b82f7e8f90860a`; 9501 plaintext is SSM JSON with
  trailing NUL/PKCS7, MIME Base64 (captured 76-char lines). 9502 response
  framing verified: `[status=1 u32][payload length u32][payload bytes]`
  for live data; `[3 u32]` means no data yet.
- Unit tests: 18 pass. Live probe command: `samswitch mtp-vendor`.

## Open unknowns (updated 2026-12-21 with the installed Windows build)

Basis: `SmartSwitchPC/` in the workdir is the installed Smart Switch PC
4.3.24062_1 (`SmartSwitchPCVer.txt` in that folder). A byte scan of
every exe and dll there for protocol strings found all of them in
`SmartSwitchPC.exe` only (13.7 MB PE32 MFC binary). There is no
`acc_packet_size`, `packet_size`, or `seqNum` text in any installed
binary, ascii or UTF-16.

Resolved or narrowed by the Windows build:

- **Windows internals**: the installed payload is unpacked in
  `SmartSwitchPC/`, so the InstallShield installer no longer blocks
  study. Protocol code, including the SSM command dispatch, is
  statically linked into `SmartSwitchPC.exe` (command name registry
  pushes `send_file` at VA 0x630C7D, `receive_file` compare at
  0x60E9E1). The `External/` dlls are Outlook/MAPI components
  (Redemption, Msfdb) unrelated to the phone protocol. The
  `pc_info.BigFolderMax` value is hard-coded 25000 (`mov $0x61a8` at
  0x60D7B7 in the launch_ssm builder), matching what we send. Job
  strings confirm the stock flow we replicated:
  `SFolderTransferToPCJob` driving `GetBigFolderMax`,
  `BigFolderMax.json`, `MakeMediaList`, `Media_List.json` signals
  under `SmartSwitch/OtgBackupTemp`.
- **Large-file framing**: the Windows `receive_file` handler builds a
  `{path}` JSON request, then writes received content to a local file
  opened with CreateFile GENERIC_WRITE and CREATE_ALWAYS in a
  WriteFile loop (0x60EA80+). `send_file` and `receive_file` JSON are
  the small manifest channel (DeviceInfo.json, Media_List.json,
  BigFolderMax.json). Bulk media moves as staged folders under
  OtgBackupTemp downloaded over plain MTP GetObject, which is the
  live-verified path Switchback uses. Encryption direction is also
  settled by live tests: staged backup files decrypt with the
  session dummy key, so the phone encrypts when staging for backup,
  and restore uploads plaintext into staging which the stock phone
  accepts. Imported helpers `SUtil.MakeLargeFile` and
  `UncompressLargeFileToFolder` (single callers near 0x707DFD) split
  and join large files on disk for the .sbu container path. The exact
  vendor-channel chunk buffer size inside the PC receive helper
  (function at 0x5F5690) is not yet isolated. The header tot/cur/off
  framing for wrapped JSON already implemented in vendor.rs stands.
- **acc_packet_size**: absent from the Windows binary because the
  Windows client does not use the AOA AccessoryPacket layer at all
  (MTP plus vendor 9501 only, as live-verified). Phone side resolved
  from jadx (no phone needed): negotiation JSON field is parsed at
  `t0/d.java:162`; when the peer value is 0 or missing the phone
  uses its own `d()` value. In `v7/j.java` (AccessoryHostManager) and
  `v7/f.java` (device manager) the received value becomes
  `f17150c`; sender max = `min(f17150c, d())` via `v7/r.java.a()`.
  `d()` comes from `q8/a.java` case 4: SDK < 28 gives 16383; else if
  the 32K buffer flag is on gives 32767; else PC connection gives
  491518 and non-PC gives 153636. The phone's own negotiation default
  in `v7/v.java` is `f = 32767`. Receiver fixed buffer is
  `byte[307272]` (`w7/j.java`). AOA read errors with EINVAL at
  > 16383 bytes lower the read length to 16383 and retry once
  (`w7/j.java.H`). Remaining unknown is only the exact value the Mac
  host sends in its negotiation JSON. The "negotiated size" is the
  peer value clamped by the phone's own `d()`.
- **Password-protected backups**: the feature is real in the Windows
  build. UI strings include MSG_PasswordDesc, MSG_EnterPassword2,
  MNU_Password, and password backup and restore guide messages. The
  backup header field names appear in order `password`, `superKey`,
  `zipType` (UTF-16 at file offset 0x9DF560), serialized at code
  references 0x6EF5D1 (password) and 0x6EF600 (superKey), parsed at
  0x705F3D and 0x705F8A. HeaderData layout from the tiny getters:
  password CString at struct offset +4 (getter 0x8BFF50 adds 4),
  superKey CString at offset +8 (getter 0x429680 adds 8), zipType
  next. Crypto helpers are imported SUtil functions implemented in
  `SCommon.dll` (statically linked CryptoPP, AES sbox present): the
  single GetHashValue caller (0x5A54A0) builds log dump file names
  (`pcsw#%s#Unknowned#Kies4#%s#%s#%s.txt`), not password hashing, so
  that lead is closed. GetHashValue itself is plain MD5 hex (standard
  IV constants 0x67452301/0xEFCDAB89/0x98BADCFE/0x10325476 at
  0x10017CD9, %02x expansion). EncryptionString (SCommon 0x1001D8A0)
  is Rijndael encrypt of the input string to hex, key schedule from
  its const char* key argument. Its four exe callers pass an empty
  string constant (VA 0xDBFA34) as a key argument in the sampled
  sites, which reads as config string obfuscation, not backup
  password derivation. The file crypto is now fully traced:
  `SUtil::EncryptFileW` and `DecryptFileW` (SCommon 0x1001E690 and
  0x1001DFE0, REA decompiles) convert the key CStringW to an ANSI
  string, run CryptoPP SHA256 over it into a 16-byte ArraySink, so
  payload key is SHA256(keystring)[:16]. Encrypt generates a 16-byte
  IV with a loop calling srand(time64) then rand() per byte (same
  seed per iteration, so IV bytes repeat within one second), writes
  the IV as the file prefix, then AES-CBC encrypts in 0x1000 chunks
  with a padding flush at the end. DecryptFileW mirrors this with
  the CBC decryptor setup at 0x10021200. This matches the known
  non-password chain when the key string is the session dummy hex.
  EncryptFileW has two exe callers (0x70EC8D, 0x710308). The second
  passes a job struct CString at frame offset +0x100 as the key arg
  and a path CString at +0xEC, so the key string flows
  HeaderData.superKey into the job struct, but the assignment into
  that field (and what string superKey holds: password itself,
  SHA256 hex of it, or an EncryptionString output) is not yet
  located. The job key field has only the one lea reference in that
  function, so it is filled through a pointer set earlier. One
  consumer is located: the function around 0x881C2E reads both
  fields (password getter at 0x881C2E, superKey getter at 0x881C50,
  34 bytes apart). If superKey is empty it copies the password temp
  directly into the derived key destination at 0x881D1A. If a flag
  at object +0x2FC is zero it first runs the superKey value through
  a helper at 0x402870 with a single-space string argument, which
  reads as CString space stripping. Otherwise it copies the
  processed superKey. So superKey most likely stores a pre-derived
  key string (possibly the password with spaces removed, or a hash
  hex computed at backup creation), and EncryptFileW then SHA256s
  whatever string it receives. Who writes the superKey field at
  backup creation is still not located.

### Password-protected SSM backups resolved (2026-12-29, phone jadx + Ghidra)

The modern Smart Switch folder backup password feature is separate from
the legacy `HeaderData` (`password`, `superKey`, `zipType`) jobs
(`SEncryptionJob`, `SDecryptionJob`, old `.data`/`.edata` Kies paths).
The SSM folder path was recovered from the phone app decompile and
Windows PC Ghidra batch decompiles:

- **PIN entry lives on the phone.** PC sends the SSM command
  `enhance_transfer` with `type: "BACKUP"` or `"RESTORE"` (phone
  `w.c` / `x.f`, PC `SEnhanceTransfer::Do` at 0x70bd90 polls status
  READY -> SUCCESS). Phone opens `PasswordActivity` in PC mode
  (`PwServiceType=PC`, `PwBnrType=Backup/Restore`); PC interface is
  4 to 16 digits (`^[0-9]{4,16}$` for PC service). The phone sends
  only READY/SUCCESS, never the PIN. Phone stores the PIN in
  `d6.p0` (`PEncryptionManager.f6786a`). `share_dummy` is sent by PC
  via `SShareDummyByMtpCmdJob` (0x70c840); phone handler stores
  `dummy_mine` in peerDevice.f17550x.
- **Key derivation (`d6.p0`).** `PBKDF2WithHmacSHA1` with 1000
  iterations (or `PBKDF2WithHmacSHA512` with 220000 iterations when
  the server flag `PBKDF2_V2` is enabled), 256-bit output, password =
  PIN bytes (UTF-8), salt = session `Dummy` string UTF-8. Output is
  hex-encoded uppercase (64 chars) to produce the effective dummy
  key string (`p0.e`/`p0.g`). `p0.b()` picks SHA1 unless the remote
  flag enables SHA512. `d6.p0.l` verifies a restore password by
  decrypting `Manifest.exml` (PBKDF2-HMAC-SHA1 with the session
  dummy, 32 bytes raw, AES-256-ECB/PKCS5) and checking for
  `<Enc_level>high</Enc_level>`. If no manifest exists it falls back
  to the `EncodedCode` verifier path (`p0.c`: AES-256-CBC of
  `SmartSwitchMobileTestText0192837465)(*&^%$#@!` with random IV,
  Base64), which stock PC does not use (PC has no EncodedCode /
  KdfAlgorithm JSON keys).
- **Encryption level selection.** PC `SSMJsonWriter` sets
  ReqItemsInfo `SecurityLevel` to `LEVEL_3` when encrypted backup is
  selected and `LEVEL_1` otherwise (0x7bcf35, also SmartSwitchBackup
  JSON 0x7c4059). Phone `d1.E` copies ReqItemsInfo SecurityLevel to
  device via `ve.t.h0()`, and `DummyKeyResolver.getDummyLevel()`
  returns 1 for LEVEL_3. Stock PC device info JSON has no
  `KdfAlgorithm`, so the phone peer defaults to
  `PBKDF2WithHmacSHA1`; `DummyKeyResolver.getDummy()` derives the
  effective dummy from PIN + phone device Dummy and
  `peerDevice.t()`.
- **Payload file format (`d6.x.p` / `d6.x.j`).** LEVEL_1/2: IV(16) ||
  AES-128-CBC(PKCS7) keyed by SHA256(dummy_string)[:16] (the existing
  basic chain). LEVEL_3: IV(16) || per-file random salt(16) ||
  AES-256-CBC(PKCS7) keyed by PBKDF2(dummy_string, salt16, SHA1/1000
  or SHA512/220000, 32 bytes). Phone `x0.setDummyLevel` sets level 1
  when `p0.j()` is true, meaning sender device security level >=
  LEVEL_2, so password backups encrypt non-media category files on
  the phone; multimedia files are excluded from password encryption.
- **Backup folder metadata.** `backupHistoryInfo.xml` gets
  `<EncBackupVersion>1.0</EncBackupVersion>` inside BundleInfo when
  encrypted (GetBundleInfoElement 0x6b9490 gates on virtual
  encryption-enabled method; `CreateBackupHistoryDataXml` 0x6cb050
  checks the phone profile's EncBackupVersion against "1.0").
  `<Dummy>` is `SUtil::EncryptionString` of the stored session dummy
  (same fixed-key ECB encoding as basic backups); `<RawDummy>` is a
  debug fallback when that result is empty. `Manifest.exml` sits in
  the backup folder root; PC checks its existence to log "Backup data
  is encrypted" (0x6cab90), requires phone profile
  `Deviceinfo/Support/EncBackupVersion == 1.0` (else "device doesn't
  support encrypted backup/restore", 0x6df..., 0x6dde...), and on
  restore adds `SShareDummyByMtpCmdJob`, checks
  `SmartSwitchBackup_back.json` and renames it to
  `SmartSwitchBackup.json` on the phone, then queues
  `SEnhanceTransfer` with type RESTORE (AddRestoreJob 0x747210).
  `HostDeviceInfo.json` is sent with `send_file` (`w.m`); phone parses
  it via `i0.D` / `ve.t.j` into peerDevice, requiring at least
  ModelName, OsVer, OsType, Dummy, SecurityLevel, ConnectType.
  `Manifest.exml` is read by phone at
  `/SmartSwitch/OtgBackupTemp/Manifest.exml` (`rg.j.H`) during
  password validation.
- **Switchback implementation.** `backup --password PIN` validates
  4 to 16 digits, sends HostDeviceInfo (SecurityLevel LEVEL_3), sends
  `enhance_transfer` BACKUP and waits for the phone PIN prompt,
  uploads ReqItemsInfo with SecurityLevel LEVEL_3, and during
  download either keeps phone-staged encrypted files or encrypts
  plaintext non-media category files locally in LEVEL_3 format. It
  writes `Manifest.exml`, sets EncBackupVersion 1.0, copies root
  metadata (`SmartSwitchBackup.json` / `_back.json`,
  `ReqItemsInfo.json`), and updates `backupHistoryInfo.xml` to the
  stock `BatchInfomationItem` schema. `restore` / `verify` /
  `pull-backup` accept `--password`, verify `Manifest.exml`, decrypt
  LEVEL_3 files with SHA1 or SHA512 PBKDF2 fallback, keep media
  category files plaintext, and restore through the normal plaintext
  staging path. Unit tests cover PBKDF2 vectors, Manifest encryption,
  LEVEL_3 round trip, and encrypted backup load/decrypt.
- **Live password validation (2026-12-29, SM-S911B).** `backup
  --categories ALARM --password 482913` succeeded after entering PIN
  482913 on the phone's `PasswordActivity` (PC syntax prompt "Set a
  password"). Phone `AdminManager` reported
  `isEnablePBKDF2V2FromServer result: true`, so `p0.b()` is SHA512 on
  this device. Despite HostDeviceInfo SecurityLevel LEVEL_3 and
  ReqItemsInfo SecurityLevel LEVEL_3, phone staged `ALARM.zip`
  plaintext; Switchback detected plaintext, encrypted it PC-side in
  LEVEL_3 SHA1 format, wrote `Manifest.exml` (PBKDF2-SHA1 PIN +
  session dummy authenticator) and stock-schema
  `backupHistoryInfo.xml` with `<EncBackupVersion>1.0</EncBackupVersion>`
  plus the fixed-key encrypted Dummy; root SmartSwitchBackup files
  copied. Dry-run
  verify and pull with correct PIN passed; wrong PIN rejected.
  Default restore (local decrypt + plaintext staging) completed with
  `SMART_SWITCH_COMPLETED`. Stock-phone-decrypt restore
  (`restore --phone-decrypt`, now a CLI flag) sent HostDeviceInfo
  LEVEL_3 with backup Dummy, uploaded encrypted ALARM.zip and
  Manifest.exml, phone PasswordActivity accepted 482913
  (`p0.l` Manifest check passed), phone decrypted and restored:
  logcat `DataFlow: Category : ALARM, isSuccess : true` and
  `PCOtgClientService: _doRestore ... All Done`. This confirms the
  Manifest, HostDeviceInfo, and LEVEL_3 file crypto are compatible
  with the stock phone password restore path.

Legacy `HeaderData` password/superKey notes (kept as history; these
belong to the older `SEncryptionJob`/`SDecryptionJob` Kies file path,
not the modern SSM folder password chain):

- Password to payload key derivation: file layer is solved (payload
  key is SHA256(keystring ANSI)[:16], IV prefix, AES-CBC), and the
  consumer at 0x881C2E falls back to the password string itself when
  superKey is empty. Still open: who writes HeaderData.superKey at
  backup creation, and whether it holds a hash hex or a space
  stripped password. Next step is finding writes to the +8 field on
  a HeaderData object in the 0x56/0x59/0x88 getter clusters.
  Follow-up: both getters are int3 isolated with no neighbouring
  setter functions. The 0x59 cluster reads superKey into JSON and log
  builders (values pass through helper 0x48ADB0 then a CString
  assign), and the 0x56 cluster builds JSON objects with a lea +8
  member insertion, so those clusters are serialization and dump
  paths, not the creator. The writer is most likely a direct CString
  assignment on the field inside the backup creation job once the
  HeaderData object pointer is known.

- **REA retry on SmartSwitchPC.exe (2026-12-28)**: REA's Ghidra provider
  timed out at 330 s importing the 13.7 MB exe. Raising the startup
  deadline in `rea-agents/dist/ghidra/GhidraDefaults.js` (330_000 ->
  1_500_000) let `rea decompile ... 0x705e36` finish in about 13
  minutes. Result: function 0x705E30 is the HeaderData XML builder.
  It creates a Kies.Common.Data / Kies4 document, and for each field
  name `version`, `password`, `superKey`, `zipType` creates a child
  node and appends it (calls 0x83FE30 node alloc, 0x8BFD20, 0x840DD0
  append, then 0x8418C0 / 0x841A00 finalize with the output path from
  param_1). That confirms HeaderData fields serialize in this order
  and that `superKey` is a stored string field, not computed during
  XML output. The assignment that fills superKey before this builder
  is still not located; decompiling each helper costs a full reimport
  because REA's snapshot file does not keep the Ghidra program.

- Mac-sent acc_packet_size exact value from a Mac capture (phone side
  is fully mapped, see acc_packet_size above).
- Vendor channel chunk buffer size in the Windows receive helper.
- Password superKey writer (see above).

## AOA AccessoryPacket layer from the phone decompile (2026-12-27)

All from jadx of easyMover 3.7.75.2, cross-checked against the
protocol already in packet.rs. Classes: `t0/d.java` builds frames,
`w7/n.java` is the base sender, `w7/d.java` the host sender,
`w7/b.java` the device sender, `w7/j.java` the base receiver,
`w7/a.java` device receiver, `w7/c.java` host receiver, `m` the
retransmit map, `k` a queued packet, `n.i` queue selection, `v7.h`
plus `connectivity/otg/c0.java` the handler timers, `j8/a0.g(int)`
the timer actions.

Frame layout confirmed by `t0/d.I`: startTag 0xFBFC (-1028), type at
+2 (1 DATA, 2 ACK, 4 NAK), seqNum 32-bit BE at +4, totalSize BE at
+8 = 18 + len (+2 if padded), hasPadding at +12, reserved at +14,
payload at +16, endTag 0xFDFA (-518) right after payload, pad tag
0xFEDD (-291) when padded. Padding applies when (18 + len) % 512 ==
0. A 1-byte dummy payload is used for ACK/NAK frames
(`t0/d.I(new byte[1], seq, (short) type)`).

seqNum rules: single `AtomicInteger` (`v7/y.f17164a`) shared by
sender. `w7/d.x()` and `w7/b.x()` do incrementAndGet(); if result >=
Integer.MAX_VALUE it resets to 1. So sequence starts at 1, wraps to
1 at 2^31 (not 2^32). The writer is `w7/n.u()`: writes the seq as
BE int at offset +4. Receiver maintains last valid seq in
`w7/j.f17898q.a`; `A()` returns last+1 or 1 when last >= MAX. An
incoming invalid or out-of-order packet triggers NAK.

Retransmit timing (phone receiver): `N(seq)` sends NAK:
- if same seq as previous NAK and elapsed < 100 ms, skip send, then
  schedule delayed handler msg 2 after 500 ms (last NAK resend).
- otherwise update last NAK seq/time, send NAK immediately and
  schedule nothing else; handler msg 2 calls `j8/a0.g(2)` which
  resends NAK with current `A()`.
- valid full packet (`w7/j.t`): last seq updated; if not PC
  connection, schedules handler msg 1 after 500 ms to send last ACK
  (`j8/a0.g(1)` sends ACK for current last seq when state is
  transferring; skipped on PC connection).
- ACK received (`w7/j.u`): clears sender cache up to ack seq
  (`w(seq)`), then schedules handler msg 1 with arg1=ackSeq after
  600 ms. Handler calls `F(seq+1)` (or `F(1)` when seq == MAX) to
  resend every cached packet from that seq upward. This is the ACK
  timeout path: 600 ms after the last ACK, missing packets get
  resent.
- NAK received (`w7/j.u`): `w(seq <= 1 ? MAX : seq-1)` prunes cache,
  then `F(seq)` resends from seq upward.
- `F(seq)` loop in `w7/a.F` / `w7/c.F`: look up cached packet in
  sender map `n.k`; `k.a()` increments delivery counter (starts at 1,
  fails when <= 0), then `n.C(k)` enqueues on resend queue; loop
  advances seq+1 (wrap MAX→1) while packets exist.
- send-side low level retry (`w7/d.G`): up to 10 attempts, sleep
  (attempt * 5) ms between attempts (5,10,...,50 ms), then IOException
  "sent fail". A zero-length packet is sent when total sent %
  endpoint max packet size == 0 to terminate a transfer.
- write timeout (`w7/n.H`): future.get with timeout in seconds from
  `q8/a` case 10: 600 if `n.i` else 300 when `f0.p0()` or 180
  otherwise. `w7/n.i` is false by default (queue/capacity mode).
- resend queue backlog: `J()` waits in 10 ms steps while the
  indexed send queue is full.

Sequence gap rule (`w7/j.s`): expected = A(). If seq >= expected:
duplicates are seq < expected (return true, drop). A gap where
incoming seq >= expected + 5000 logs "impossible to recover status"
and reports OUT_OF_SEQUENCE disconnect. Otherwise sends NAK.

Packet size rules: see acc_packet_size above. The phone's own
sender max size is min(negotiated peer value, d()).

Still unknown for this layer: whether the Mac host uses the same
values (needs a Mac capture); our Rust packet.rs treats negotiated
size as u32 and chunks accordingly, which matches the phone
receiver's expectations (`a()` clamp is phone-side).

- **Transport root cause fix (2026-12-27)**: phone was enumerating as
  `04e8:6860` with `bNumInterfaces=1` and only an ADB interface
  (`class 0xff, subclass 0x42, protocol 0x01`), so it was in ADB-only
  mode, not File Transfer. `open_claim_endpoints_class` previously fell
  back to `candidates.first()` when no class 6 interface existed, which
  claimed the ADB interface and sent MTP OpenSession to an ADB endpoint,
  producing a cryptic bulk I/O error. Now when `prefer_class` is
  `Some(6)` it fails up front with a plain instruction to choose File
  Transfer on the phone, and the GUI maps it to the File Transfer tip.
  Verified live on the phone while in ADB mode.
- **Windows GUI cross-build works from Linux (2026-12-27)**: GPUI's
  `gpui_renderer_d3d11` needs 16 `.cso` files from `fxc.exe` for release
  Windows builds. `fxc.exe` plus `d3dcompiler_47.dll` already on disk
  (tModLoader's FXC folder) run under Wine. Set `GPUI_SHADERS_DIR` to
  the folder of `.cso` files and build with `cargo build --release
  --target x86_64-pc-windows-gnu --features gui` (nightly or stable
  Rust for GPUI here is nightly because GPUI 0.3 uses nightly std
  features). Output is a 26 MB PE32+ binary that embeds the compiled
  shaders and includes both CLI subcommands and the GUI (`switchback gui`
  or double-click with no args). Runtime on real Windows still untested.


## Windows runtime verified in WinBoat (2026-12-28)

The Windows 10 guest in the existing WinBoat container was used with the
phone passed through via `/dev/bus/usb` (USB 04e8:6860). Stock Windows
bound the composite device to Samsung's `dg_ssudbus` driver, with child
functions WPD "S67" (MTP), ADB Interface, and Modem. In that state
Switchback.exe devices listed the phone, and MTP opens failed with I/O
Error because libusb could not use the WPD-owned interface.

Zadig 2.9.788 (run elevated in the guest) was used with Options > List
All Devices, device SAMSUNG_Android, target driver WinUSB
(v6.1.7600.16385), and Replace Driver. After the install the phone
re-enumerated and the host/VM USB passthrough dropped it until a cable
replug; after replug Windows PnP showed a single `USBDevice`
`SAMSUNG_Android` under `USB\VID_04E8&PID_6860`. Note that replacing
the composite parent driver removes the WPD/ADB child functions while
WinUSB is bound; revert from Device Manager or Zadig for normal MTP use.

Verified in the Windows guest with the released v0.1.1 GUI exe:
- `switchback.exe devices` listed `04e8:6860 SAMSUNG_Android`.
- `switchback.exe mtp` read Internal storage, model SM-S911B, vendor
  ops set, 117 root objects, and downloaded the 14,608-byte s14.xml
  sample with matching SHA-256.
- `switchback.exe ls` listed storage root; `pull Slay.txt` downloaded
  656 bytes with SHA-256 matching the host pull.
- `switchback.exe gui` rendered the GPUI window on the FreeRDP desktop
  showing SAMSUNG_Android connected Idle.

Polish from this test: the Windows GUI build is now built with the
`windows` subsystem (`#![cfg_attr(all(windows, feature = "gui"),
windows_subsystem = "windows")]`) so no console window appears behind
the GUI on Windows; the separate Windows CLI exe remains console
subsystem for terminal use.

## Tools / hygiene

`jadx 1.5.6` → `work/jadx37/`, `apktool 3.0.3` → `work/apktool37/`, `7z`, `strings`
(Ghidra available for `ssudAoaSdk` if capture contradicts). Keep Samsung binaries
out of git; repo = clean-room code + this spec.
