//! L1 USB transport: Android Open Accessory handshake + bulk endpoints.
//! Equivalent of Samsung's ssudAoaSdk role. Linux needs no driver for this;
//! Windows needs a WinUSB binding, macOS may need a DriverKit shim (later).

use crate::session::Transport;
use crate::Result;
use rusb::{Context, DeviceHandle, Direction, Error, TransferType, UsbContext};
use std::io;
use std::time::{Duration, Instant};

pub const VID_SAMSUNG: u16 = 0x04E8;
pub const VID_GOOGLE: u16 = 0x18D1;
const PID_ACCESSORY: u16 = 0x2D00;
const PID_ACCESSORY_ADB: u16 = 0x2D01;
// Samsung MTP/PTP PIDs (from the phone app's device_filter_samsung.xml).
const SAMSUNG_PIDS: &[u16] = &[0x6860, 0x6865, 0x6866, 0x6870, 0x686C, 0x685E, 0x685B, 0x685C];

fn timeout_err(msg: &str) -> Box<dyn std::error::Error + Send + Sync> {
    Box::new(io::Error::new(io::ErrorKind::TimedOut, msg.to_string()))
}

pub struct RusbTransport {
    handle: DeviceHandle<Context>,
    ep_in: u8,
    ep_out: u8,
}

impl Transport for RusbTransport {
    fn write_all(&mut self, data: &[u8]) -> Result<()> {
        let mut sent = 0;
        while sent < data.len() {
            let n = self
                .handle
                .write_bulk(self.ep_out, &data[sent..], Duration::from_secs(10))
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?;
            if n == 0 {
                return Err(timeout_err("bulk write returned 0"));
            }
            sent += n;
        }
        Ok(())
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        match self.handle.read_bulk(self.ep_in, buf, Duration::from_secs(30)) {
            Ok(n) => Ok(n),
            Err(Error::Timeout) => Err(timeout_err("bulk read timeout")),
            Err(e) => Err(Box::new(e)),
        }
    }
}

pub fn list_devices() -> Result<Vec<(u16, u16, String)>> {
    let ctx = Context::new()?;
    let mut out = Vec::new();
    for dev in ctx.devices()?.iter() {
        let Ok(desc) = dev.device_descriptor() else { continue };
        let (vid, pid) = (desc.vendor_id(), desc.product_id());
        if vid == VID_SAMSUNG || vid == VID_GOOGLE {
            let name = dev
                .open()
                .ok()
                .and_then(|h| h.read_product_string_ascii(&desc).ok())
                .unwrap_or_default();
            out.push((vid, pid, name));
        }
    }
    Ok(out)
}

fn open_claim_endpoints(handle: DeviceHandle<Context>) -> Result<RusbTransport> {
    open_claim_endpoints_class(handle, None)
}

fn open_claim_endpoints_class(
    handle: DeviceHandle<Context>,
    prefer_class: Option<u8>,
) -> Result<RusbTransport> {
    let device = handle.device();
    let config = device.active_config_descriptor()?;
    let _ = handle.set_active_configuration(config.number());
    // (interface number, ep_in, ep_out, class code)
    let mut candidates: Vec<(u8, u8, u8, u8)> = Vec::new();
    for iface in config.interfaces() {
        for alt in iface.descriptors() {
            let (mut ep_in, mut ep_out) = (None, None);
            for ep in alt.endpoint_descriptors() {
                if ep.transfer_type() != TransferType::Bulk {
                    continue;
                }
                match ep.direction() {
                    Direction::In => ep_in = Some(ep.address()),
                    Direction::Out => ep_out = Some(ep.address()),
                }
            }
            if let (Some(ep_in), Some(ep_out)) = (ep_in, ep_out) {
                candidates.push((alt.interface_number(), ep_in, ep_out, alt.class_code()));
            }
        }
    }
    let chosen = match prefer_class {
        Some(cls) => candidates.iter().find(|c| c.3 == cls).ok_or_else(|| {
            format!("phone is connected over USB, but File Transfer (MTP) is not enabled (expected interface class 0x{cls:02x} not exposed). On the phone pull down the USB notification, choose File Transfer, then try again")
        })?,
        None => candidates.first().ok_or("no bulk in/out endpoints found")?,
    };
    let (iface_no, ep_in, ep_out, _) = *chosen;
    handle.claim_interface(iface_no)?;
    Ok(RusbTransport {
        handle,
        ep_in,
        ep_out,
    })
}

/// Open a Samsung phone that is already in MTP (File Transfer) mode.
pub fn open_mtp_phone() -> Result<RusbTransport> {
    let ctx = Context::new()?;
    let Some(handle) = find_samsung(&ctx) else {
        return Err("no Samsung phone found (select File Transfer USB mode, unlock phone)".into());
    };
    // Interface class 6 (Still Image) is the MTP interface.
    open_claim_endpoints_class(handle, Some(6))
}

fn find_accessory(ctx: &Context) -> Option<DeviceHandle<Context>> {
    for dev in ctx.devices().ok()?.iter() {
        let Ok(desc) = dev.device_descriptor() else { continue };
        if desc.vendor_id() == VID_GOOGLE
            && (desc.product_id() == PID_ACCESSORY || desc.product_id() == PID_ACCESSORY_ADB)
        {
            if let Ok(h) = dev.open() {
                return Some(h);
            }
        }
    }
    None
}

fn find_samsung(ctx: &Context) -> Option<DeviceHandle<Context>> {
    for dev in ctx.devices().ok()?.iter() {
        let Ok(desc) = dev.device_descriptor() else { continue };
        if desc.vendor_id() == VID_SAMSUNG && SAMSUNG_PIDS.contains(&desc.product_id()) {
            if let Ok(h) = dev.open() {
                return Some(h);
            }
        }
    }
    None
}

fn aoa_handshake(handle: &DeviceHandle<Context>) -> Result<()> {
    let timeout = Duration::from_secs(5);
    let mut ver = [0u8; 2];
    handle.read_control(0xC0, 51, 0, 0, &mut ver, timeout)?; // GET_PROTOCOL
    let strings = [
        "Samsung",     // manufacturer (accessory_filter.xml)
        "SmartSwitch", // model
        "SmartSwitch", // description
        "1.0",         // version
        "",            // uri
        "",            // serial
    ];
    for (i, s) in strings.iter().enumerate() {
        let mut data = s.as_bytes().to_vec();
        data.push(0);
        handle.write_control(0x40, 52, i as u16, 0, &data, timeout)?; // SEND_STRING
    }
    handle.write_control(0x40, 53, 0, 0, &[], timeout)?; // START_ACCESSORY
    Ok(())
}

/// Find the phone, flip it into AOA accessory mode if needed, and open bulk endpoints.
pub fn open_phone() -> Result<RusbTransport> {
    let ctx = Context::new()?;
    if let Some(h) = find_accessory(&ctx) {
        return open_claim_endpoints(h);
    }
    let Some(handle) = find_samsung(&ctx) else {
        return Err("no Samsung phone found (check USB mode; on Linux also check udev permissions)".into());
    };
    let _ = handle.set_active_configuration(1);
    aoa_handshake(&handle)?;
    drop(handle);
    std::thread::sleep(Duration::from_secs(3));
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(h) = find_accessory(&ctx) {
            return open_claim_endpoints(h);
        }
        if Instant::now() > deadline {
            return Err("phone did not re-enumerate as USB accessory within 20s".into());
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}
