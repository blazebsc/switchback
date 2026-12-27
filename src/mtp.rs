#![allow(clippy::chunks_exact_to_as_chunks)]
//! Minimal MTP (PTP) client over a bulk transport, the retail path used by
//! stock Smart Switch PC (File Transfer mode). Vendor-extension ops
//! (0x95xx/0x98xx seen in captures) are added once their semantics are mapped.

use crate::session::Transport;
use crate::Result;
use std::io;

pub const OP_GET_DEVICE_INFO: u16 = 0x1001;
pub const OP_OPEN_SESSION: u16 = 0x1002;
pub const OP_CLOSE_SESSION: u16 = 0x1003;
pub const OP_GET_STORAGE_IDS: u16 = 0x1004;
pub const OP_GET_STORAGE_INFO: u16 = 0x1005;
pub const OP_GET_OBJECT_HANDLES: u16 = 0x1007;
pub const OP_GET_OBJECT: u16 = 0x1009;
pub const OP_SEND_OBJECT_INFO: u16 = 0x100C;
pub const OP_SEND_OBJECT: u16 = 0x100D;
/// MTP extension opcode (libmtp PTP_OC_MTP_GetObjPropList). Samsung's
/// 0x9805 dominated the stock-session capture; note Samsung also used
/// 0x1016 with a prop-list-like dataset, mapping TBD.
pub const OP_GET_OBJECT_PROP_LIST: u16 = 0x9805;
pub const RESPONSE_OK: u16 = 0x2001;

const CT_COMMAND: u16 = 1;
const CT_DATA: u16 = 2;
const CT_RESPONSE: u16 = 3;
const CT_EVENT: u16 = 4;

#[derive(Debug, Clone)]
pub struct Container {
    pub typ: u16,
    pub opcode: u16,
    pub tid: u32,
    pub params: Vec<u32>,
    pub data: Vec<u8>,
}

pub fn build_command(opcode: u16, tid: u32, params: &[u32]) -> Vec<u8> {
    let mut v = Vec::with_capacity(12 + params.len() * 4);
    v.extend_from_slice(&((12 + params.len() * 4) as u32).to_le_bytes());
    v.extend_from_slice(&CT_COMMAND.to_le_bytes());
    v.extend_from_slice(&opcode.to_le_bytes());
    v.extend_from_slice(&tid.to_le_bytes());
    for p in params {
        v.extend_from_slice(&p.to_le_bytes());
    }
    v
}

pub fn build_data(opcode: u16, tid: u32, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(12 + data.len());
    v.extend_from_slice(&((12 + data.len()) as u32).to_le_bytes());
    v.extend_from_slice(&CT_DATA.to_le_bytes());
    v.extend_from_slice(&opcode.to_le_bytes());
    v.extend_from_slice(&tid.to_le_bytes());
    v.extend_from_slice(data);
    v
}

/// Cursor over a dataset buffer; all MTP multi-byte fields are little-endian.
pub struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    pub fn u16(&mut self) -> Result<u16> {
        if self.pos + 2 > self.buf.len() {
            return Err("dataset overrun (u16)".into());
        }
        let v = u16::from_le_bytes([self.buf[self.pos], self.buf[self.pos + 1]]);
        self.pos += 2;
        Ok(v)
    }
    pub fn u32(&mut self) -> Result<u32> {
        if self.pos + 4 > self.buf.len() {
            return Err("dataset overrun (u32)".into());
        }
        let v = u32::from_le_bytes(self.buf[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(v)
    }
    pub fn u64(&mut self) -> Result<u64> {
        if self.pos + 8 > self.buf.len() {
            return Err("dataset overrun (u64)".into());
        }
        let v = u64::from_le_bytes(self.buf[self.pos..self.pos + 8].try_into().unwrap());
        self.pos += 8;
        Ok(v)
    }
    /// MTP string: u8 char count (incl. NUL terminator), UTF-16LE units.
    pub fn mtp_string(&mut self) -> Result<String> {
        if self.pos >= self.buf.len() {
            return Err("dataset overrun (string len)".into());
        }
        let nchars = self.buf[self.pos] as usize;
        self.pos += 1;
        if nchars == 0 {
            return Ok(String::new());
        }
        let nbytes = nchars * 2;
        if self.pos + nbytes > self.buf.len() {
            return Err("dataset overrun (string data)".into());
        }
        let units: Vec<u16> = self.buf[self.pos..self.pos + nbytes]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        self.pos += nbytes;
        Ok(String::from_utf16_lossy(&units).trim_end_matches('\0').to_string())
    }
    pub fn u16_array(&mut self) -> Result<Vec<u16>> {
        let n = self.u32()? as usize;
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(self.u16()?);
        }
        Ok(out)
    }
    pub fn u32_array(&mut self) -> Result<Vec<u32>> {
        let n = self.u32()? as usize;
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(self.u32()?);
        }
        Ok(out)
    }
}

#[derive(Debug, Default)]
pub struct DeviceInfo {
    pub vendor_extension_id: u32,
    pub extension_description: String,
    pub operations_supported: Vec<u16>,
    pub manufacturer: String,
    pub model: String,
    pub device_version: String,
    pub serial_number: String,
}

pub fn parse_device_info(data: &[u8]) -> Result<DeviceInfo> {
    let mut c = Cursor::new(data);
    let _standard_version = c.u16()?;
    let vendor_extension_id = c.u32()?;
    let _vendor_extension_version = c.u16()?;
    let extension_description = c.mtp_string()?;
    let _functional_mode = c.u16()?;
    let operations_supported = c.u16_array()?;
    let _events_supported = c.u16_array()?;
    let _device_properties_supported = c.u16_array()?;
    let _capture_formats = c.u16_array()?;
    let _image_formats = c.u16_array()?;
    let manufacturer = c.mtp_string()?;
    let model = c.mtp_string()?;
    let device_version = c.mtp_string()?;
    let serial_number = c.mtp_string()?;
    Ok(DeviceInfo {
        vendor_extension_id,
        extension_description,
        operations_supported,
        manufacturer,
        model,
        device_version,
        serial_number,
    })
}

#[derive(Debug)]
pub struct StorageInfo {
    pub id: u32,
    pub description: String,
    pub free_bytes: u64,
    pub max_capacity: u64,
}

pub fn parse_storage_info(id: u32, data: &[u8]) -> Result<StorageInfo> {
    // Canonical StorageInfo dataset (libmtp ptp_unpack_SI offsets):
    // u16 StorageType, u16 FilesystemType, u16 AccessCapability,
    // u64 MaxCapacity, u64 FreeSpaceInBytes, u32 FreeSpaceInImages,
    // string StorageDescription, string VolumeIdentifier.
    let mut c = Cursor::new(data);
    let _storage_type = c.u16()?;
    let _filesystem_type = c.u16()?;
    let _access_capability = c.u16()?;
    let max_capacity = c.u64()?;
    let free_bytes = c.u64()?;
    let _free_images = c.u32()?;
    let description = c.mtp_string()?;
    let _volume_id = c.mtp_string()?;
    Ok(StorageInfo {
        id,
        description,
        free_bytes,
        max_capacity,
    })
}

#[derive(Debug)]
pub struct ObjectInfo {
    pub handle: u32,
    pub storage_id: u32,
    pub format_code: u16,
    pub size: u64,
    pub parent: u32,
    pub association_type: u16,
    pub filename: String,
    pub capture_date: String,
    pub modification_date: String,
}

pub struct MtpClient<T: Transport> {
    transport: T,
    tid: u32,
    buf: Vec<u8>,
    events_seen: usize,
}

impl<T: Transport> MtpClient<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            tid: 0,
            buf: Vec::new(),
            events_seen: 0,
        }
    }

    fn fill(&mut self, need: usize) -> Result<()> {
        while self.buf.len() < need {
            let mut chunk = vec![0u8; 65536];
            let n = self.transport.read(&mut chunk)?;
            if n == 0 {
                return Err(Box::new(io::Error::new(io::ErrorKind::UnexpectedEof, "transport EOF")));
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
        Ok(())
    }

    fn read_container(&mut self) -> Result<Container> {
        self.fill(12)?;
        let len = u32::from_le_bytes(self.buf[0..4].try_into().unwrap()) as usize;
        if len < 12 {
            return Err(format!("bad MTP container length {len}").into());
        }
        self.fill(len)?;
        let typ = u16::from_le_bytes([self.buf[4], self.buf[5]]);
        let opcode = u16::from_le_bytes([self.buf[6], self.buf[7]]);
        let tid = u32::from_le_bytes(self.buf[8..12].try_into().unwrap());
        let rest: Vec<u8> = self.buf.drain(..len).collect();
        let tail = &rest[12..];
        match typ {
            CT_RESPONSE => Ok(Container {
                typ,
                opcode,
                tid,
                params: tail.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect(),
                data: Vec::new(),
            }),
            _ => Ok(Container {
                typ,
                opcode,
                tid,
                params: Vec::new(),
                data: tail.to_vec(),
            }),
        }
    }

    pub(crate) fn transact(&mut self, opcode: u16, params: &[u32], send_data: Option<&[u8]>) -> Result<(Vec<u8>, Container)> {
        let (data, resp) = self.transact_raw(opcode, params, send_data)?;
        if resp.opcode != RESPONSE_OK {
            return Err(format!("MTP op 0x{opcode:04x} failed: response 0x{:04x}", resp.opcode).into());
        }
        Ok((data, resp))
    }

    /// Send a command (optionally with a host->device data phase) and collect
    /// the response. Returns (data-phase bytes, response container).
    fn transact_raw(&mut self, opcode: u16, params: &[u32], send_data: Option<&[u8]>) -> Result<(Vec<u8>, Container)> {
        let tid = self.tid;
        self.tid += 1;
        self.transport.write_all(&build_command(opcode, tid, params))?;
        if let Some(data) = send_data {
            self.transport.write_all(&build_data(opcode, tid, data))?;
        }
        let mut data_out = Vec::new();
        loop {
            let c = self.read_container()?;
            match c.typ {
                CT_EVENT => {
                    self.events_seen += 1;
                    continue;
                }
                CT_DATA => {
                    data_out.extend_from_slice(&c.data);
                    continue;
                }
                CT_RESPONSE => {
                    if std::env::var_os("SAMSWITCH_DEBUG").is_some() {
                        eprintln!(
                            "mtp op 0x{opcode:04x} tid {tid}: {} data bytes, response 0x{:04x} params={:?}",
                            data_out.len(),
                            c.opcode,
                            c.params
                        );
                        eprintln!("mtp data hex: {}", data_out.iter().map(|b| format!("{b:02x}")).collect::<String>());
                    }
                    return Ok((data_out, c));
                }
                other => return Err(format!("unexpected MTP container type {other}").into()),
            }
        }
    }

    pub fn open(&mut self) -> Result<()> {
        // A previous crashed session may still be open on the device
        // (response 0x201e = session already open); only then close+retry.
        let (_, resp) = self.transact_raw(OP_OPEN_SESSION, &[1], None)?;
        if resp.opcode == RESPONSE_OK {
            return Ok(());
        }
        let _ = self.transact_raw(OP_CLOSE_SESSION, &[], None);
        let (_, resp) = self.transact_raw(OP_OPEN_SESSION, &[1], None)?;
        if resp.opcode != RESPONSE_OK {
            return Err(format!("OpenSession failed: response 0x{:04x}", resp.opcode).into());
        }
        Ok(())
    }

    /// SetDevicePropValue(SessionInitiatorInfo). Stock clients send a
    /// Windows MTPClassDriver string here, after GetDeviceInfo.
    pub fn set_session_initiator_info(&mut self) -> Result<()> {
        let name = "Windows/10.0.19044 MTPClassDriver/10.0.19041.0";
        let units: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut value = vec![units.len() as u8];
        for u in units {
            value.extend_from_slice(&u.to_le_bytes());
        }
        self.transact(0x1016, &[0xD406], Some(&value))?;
        Ok(())
    }

    pub fn get_device_prop_desc(&mut self, prop_code: u32) -> Result<Vec<u8>> {
        let (data, _) = self.transact(0x1014, &[prop_code], None)?;
        Ok(data)
    }

    pub fn close(&mut self) -> Result<()> {
        let _ = self.transact(OP_CLOSE_SESSION, &[], None);
        Ok(())
    }

    pub fn device_info(&mut self) -> Result<DeviceInfo> {
        let (data, _) = self.transact(OP_GET_DEVICE_INFO, &[], None)?;
        parse_device_info(&data)
    }

    /// MTP extension 0x9801: supported object properties for a format code.
    /// Stock Smart Switch calls this for each format before GetStorageIDs;
    /// on Samsung firmware storage IDs stay hidden until this happens.
    pub fn get_object_props_supported(&mut self, format_code: u32) -> Result<Vec<u16>> {
        let (data, _) = self.transact(0x9801, &[format_code], None)?;
        Cursor::new(&data).u16_array()
    }

    pub fn storage_ids(&mut self) -> Result<Vec<u32>> {
        let (data, _) = self.transact(OP_GET_STORAGE_IDS, &[], None)?;
        Cursor::new(&data).u32_array()
    }

    pub fn storage_info(&mut self, id: u32) -> Result<StorageInfo> {
        let (data, _) = self.transact(OP_GET_STORAGE_INFO, &[id], None)?;
        parse_storage_info(id, &data)
    }

    pub fn parse_object_info(handle: u32, data: &[u8]) -> Result<ObjectInfo> {
        // Canonical ObjectInfo dataset; Samsung firmware emits a 64-bit
        // ObjectSize variant (all following fields shifted by 4), detected
        // the same way libmtp does (len > 56, byte 52 == 0, byte 56 != 0).
        let is64 = data.len() > 56 && data[52] == 0 && data[56] != 0;
        let mut c = Cursor::new(data);
        let storage_id = c.u32()?;
        let format_code = c.u16()?;
        let _protection = c.u16()?;
        let size = if is64 { c.u64()? } else { c.u32()? as u64 };
        let _thumb_format = c.u16()?;
        let _thumb_size = c.u32()?;
        let _thumb_w = c.u32()?;
        let _thumb_h = c.u32()?;
        let _image_w = c.u32()?;
        let _image_h = c.u32()?;
        let _bit_depth = c.u32()?;
        let parent = c.u32()?;
        let association_type = c.u16()?;
        let _association_desc = c.u32()?;
        let _sequence = c.u32()?;
        let filename = c.mtp_string()?;
        let capture_date = c.mtp_string().unwrap_or_default();
        let modification_date = c.mtp_string().unwrap_or_default();
        Ok(ObjectInfo {
            handle,
            storage_id,
            format_code,
            size,
            parent,
            association_type,
            filename,
            capture_date,
            modification_date,
        })
    }

    pub fn object_info(&mut self, handle: u32) -> Result<ObjectInfo> {
        let (data, _) = self.transact(0x1008, &[handle], None)?;
        Self::parse_object_info(handle, &data)
    }

    pub fn get_object(&mut self, handle: u32) -> Result<Vec<u8>> {
        let (data, _) = self.transact(OP_GET_OBJECT, &[handle], None)?;
        Ok(data)
    }

    /// Build a SendObjectInfo dataset: full ObjectInfo layout (52-byte fixed
    /// header, zero-filled thumb/image fields), as stock sends it. The
    /// StorageID field in the dataset is 0 (real storage goes in the command
    /// parameters); ParentObject field is likewise 0. The command's second
    /// parameter carries the parent (0xFFFFFFFF = root).
    pub fn build_send_object_info_dataset(
        _storage_id: u32,
        format_code: u16,
        _parent: u32,
        filename: &str,
        size: u64,
        capture_date: &str,
        modification_date: &str,
    ) -> Vec<u8> {
        fn s(v: &mut Vec<u8>, text: &str) {
            let units: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
            v.push(units.len() as u8);
            for u in units {
                v.extend_from_slice(&u.to_le_bytes());
            }
        }
        let mut ds = vec![0u8; 52];
        ds[4..6].copy_from_slice(&format_code.to_le_bytes());
        ds[8..12].copy_from_slice(&(size as u32).to_le_bytes());
        s(&mut ds, filename);
        s(&mut ds, capture_date);
        s(&mut ds, modification_date);
        s(&mut ds, "");
        ds
    }

    /// Send a whole object; returns the new object handle from the device.
    #[allow(clippy::too_many_arguments)]
    pub fn send_object(
        &mut self,
        storage_id: u32,
        format_code: u16,
        parent: u32,
        filename: &str,
        data: &[u8],
        capture_date: &str,
        modification_date: &str,
    ) -> Result<u32> {
        let dataset = Self::build_send_object_info_dataset(
            storage_id,
            format_code,
            parent,
            filename,
            data.len() as u64,
            capture_date,
            modification_date,
        );
        // Command parameters are [StorageID, ParentHandle] only (stock-verified);
        // the object format lives in the dataset.
        let (_, resp) = self.transact(OP_SEND_OBJECT_INFO, &[storage_id, parent], Some(&dataset))?;
        let handle = resp
            .params
            .first()
            .copied()
            .ok_or("SendObjectInfo response carried no object handle")?;
        self.transact(OP_SEND_OBJECT, &[handle], Some(data))?;
        Ok(handle)
    }

    /// Walk a storage path (e.g. ["SmartSwitch", "GetBigFolderMax",
    /// "BigFolderMax.json"]) using GetObjectHandles + ObjectInfo.
    pub fn find_path(&mut self, storage_id: u32, components: &[&str]) -> Result<Option<u32>> {
        let mut parent = 0xFFFF_FFFFu32;
        let mut found = None;
        for comp in components {
            found = None;
            for h in self.object_handles_in(storage_id, parent)? {
                let Ok(info) = self.object_info(h) else { continue };
                if info.filename == *comp {
                    found = Some(h);
                    break;
                }
            }
            match found {
                Some(h) => parent = h,
                None => return Ok(None),
            }
        }
        Ok(found)
    }

    /// Recursive sum of object sizes under a folder (for export-completion
    /// stability detection while the phone generates staging files).
    pub fn folder_total_size(&mut self, storage_id: u32, parent: u32) -> Result<u64> {
        let mut total = 0u64;
        for h in self.object_handles_in(storage_id, parent)? {
            let Ok(info) = self.object_info(h) else { continue };
            if info.format_code == 0x3001 {
                total += self.folder_total_size(storage_id, h)?;
            } else {
                total += info.size;
            }
        }
        Ok(total)
    }

    pub fn delete_object(&mut self, handle: u32) -> Result<()> {
        self.transact(0x100B, &[handle], None)?;
        Ok(())
    }

    pub fn object_handles(&mut self, storage_id: u32) -> Result<Vec<u32>> {
        self.object_handles_in(storage_id, 0xFFFF_FFFF)
    }

    pub fn object_handles_in(&mut self, storage_id: u32, parent: u32) -> Result<Vec<u32>> {
        // Association 0xFFFFFFFF = root-level objects (stock uses this;
        // Samsung rejects 0 with response 0x2009).
        let (data, _) = self.transact(OP_GET_OBJECT_HANDLES, &[storage_id, 0, parent], None)?;
        Cursor::new(&data).u32_array()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::io;

    struct FakeTransport {
        inbound: VecDeque<u8>,
        written: Vec<u8>,
    }

    impl FakeTransport {
        fn new(inbound: Vec<u8>) -> Self {
            Self {
                inbound: inbound.into(),
                written: Vec::new(),
            }
        }
    }

    impl Transport for FakeTransport {
        fn write_all(&mut self, data: &[u8]) -> Result<()> {
            self.written.extend_from_slice(data);
            Ok(())
        }
        fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
            let n = self.inbound.len().min(buf.len());
            if n == 0 {
                return Err(Box::new(io::Error::new(io::ErrorKind::TimedOut, "empty fake")));
            }
            for b in buf[..n].iter_mut() {
                *b = self.inbound.pop_front().unwrap();
            }
            Ok(n)
        }
    }

    fn container(typ: u16, opcode: u16, tid: u32, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&((12 + payload.len()) as u32).to_le_bytes());
        v.extend_from_slice(&typ.to_le_bytes());
        v.extend_from_slice(&opcode.to_le_bytes());
        v.extend_from_slice(&tid.to_le_bytes());
        v.extend_from_slice(payload);
        v
    }

    fn mtp_string(s: &str) -> Vec<u8> {
        let mut units: Vec<u16> = s.encode_utf16().collect();
        units.push(0);
        let mut v = vec![units.len() as u8];
        for u in units {
            v.extend_from_slice(&u.to_le_bytes());
        }
        v
    }

    #[test]
    fn storage_info_parse_real_samsung_dataset() {
        // Captured from SM-S911B via GetStorageInfo (0x1005).
        let hex = "0300020000000030bfec1900000000a036f205000000000000401149006e007400650072006e0061006c002000730074006f007200610067006500000000";
        let data: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
        let info = parse_storage_info(0x10001, &data).unwrap();
        assert_eq!(info.description, "Internal storage");
        assert_eq!(info.max_capacity, 111_346_135_040);
        assert_eq!(info.free_bytes, 25_538_502_656);
    }

    #[test]
    fn object_info_parse_standard() {
        let mut ds = Vec::new();
        ds.extend_from_slice(&0x10001u32.to_le_bytes()); // storage id
        ds.extend_from_slice(&0x3004u16.to_le_bytes()); // format: text
        ds.extend_from_slice(&0u16.to_le_bytes()); // protection
        ds.extend_from_slice(&1234u32.to_le_bytes()); // size (32-bit variant)
        ds.extend_from_slice(&0u16.to_le_bytes()); // thumb format
        ds.extend_from_slice(&0u32.to_le_bytes()); // thumb size
        for _ in 0..5 {
            ds.extend_from_slice(&0u32.to_le_bytes()); // thumb w/h, image w/h, bit depth
        }
        ds.extend_from_slice(&0x11223344u32.to_le_bytes()); // parent
        ds.extend_from_slice(&0u16.to_le_bytes()); // assoc type
        ds.extend_from_slice(&0u32.to_le_bytes()); // assoc desc
        ds.extend_from_slice(&0u32.to_le_bytes()); // sequence
        ds.extend_from_slice(&mtp_string("hello.txt"));
        ds.extend_from_slice(&mtp_string("20261210T091412"));
        let info = MtpClient::<FakeTransport>::parse_object_info(42, &ds).unwrap();
        assert_eq!(info.filename, "hello.txt");
        assert_eq!(info.size, 1234);
        assert_eq!(info.parent, 0x11223344);
        assert_eq!(info.format_code, 0x3004);
    }

    #[test]
    fn send_object_info_dataset_layout() {
        let ds = MtpClient::<FakeTransport>::build_send_object_info_dataset(
            0x10001, 0x3004, 0, "probe.txt", 11, "20261219T160000", "20261219T160000",
        );
        let mut c = Cursor::new(&ds);
        assert_eq!(c.u32().unwrap(), 0); // storage field: stock sends 0
        assert_eq!(c.u16().unwrap(), 0x3004);
        assert_eq!(c.u16().unwrap(), 0); // protection
        assert_eq!(c.u32().unwrap(), 11); // size
        assert_eq!(c.u16().unwrap(), 0); // thumb format
        for _ in 0..6 {
            assert_eq!(c.u32().unwrap(), 0); // thumb size/w/h, image w/h, bit depth
        }
        assert_eq!(c.u32().unwrap(), 0); // parent
        assert_eq!(c.u16().unwrap(), 0); // assoc type
        assert_eq!(c.u32().unwrap(), 0); // assoc desc
        assert_eq!(c.u32().unwrap(), 0); // sequence
        assert_eq!(c.mtp_string().unwrap(), "probe.txt");
        assert_eq!(c.mtp_string().unwrap(), "20261219T160000");
    }

    #[test]
    fn send_object_flow() {
        let mut inbound = Vec::new();
        inbound.extend_from_slice(&container(3, RESPONSE_OK, 0, &0x1234u32.to_le_bytes()));
        inbound.extend_from_slice(&container(3, RESPONSE_OK, 1, &[]));
        let mut client = MtpClient::new(FakeTransport::new(inbound));
        let handle = client
            .send_object(0x10001, 0x3004, 0, "probe.txt", b"hello world", "20261219T160000", "20261219T160000")
            .unwrap();
        assert_eq!(handle, 0x1234);
    }

    #[test]
    fn command_container_layout() {
        let c = build_command(OP_OPEN_SESSION, 0, &[1]);
        assert_eq!(c.len(), 16);
        assert_eq!(u32::from_le_bytes(c[0..4].try_into().unwrap()), 16);
        assert_eq!(u16::from_le_bytes([c[6], c[7]]), OP_OPEN_SESSION);
        assert_eq!(u32::from_le_bytes(c[12..16].try_into().unwrap()), 1);
    }

    #[test]
    fn device_info_parse_and_session_flow() {
        // Build a GetDeviceInfo data-phase dataset.
        let mut ds = Vec::new();
        ds.extend_from_slice(&100u16.to_le_bytes()); // standard version
        ds.extend_from_slice(&0x0000_0006u32.to_le_bytes()); // vendor ext id (samsung.com/kies)
        ds.extend_from_slice(&0x0060u16.to_le_bytes()); // vendor ext version 6.0
        ds.extend_from_slice(&mtp_string("microsoft.com: 1.0; samsung.com/kies: 6.0; samsung.com/devicestatus: 0;"));
        ds.extend_from_slice(&0u16.to_le_bytes()); // functional mode
        for arr in [&[0x1001u16, 0x1002][..], &[0x4001][..], &[0x5001][..], &[][..], &[0x3000][..]] {
            ds.extend_from_slice(&(arr.len() as u32).to_le_bytes());
            for v in arr {
                ds.extend_from_slice(&v.to_le_bytes());
            }
        }
        ds.extend_from_slice(&mtp_string("Samsung"));
        ds.extend_from_slice(&mtp_string("SM-S911B"));
        ds.extend_from_slice(&mtp_string("1"));
        ds.extend_from_slice(&mtp_string("RFCW80JVHKP"));

        // StorageIDs dataset: [0x10001]
        let mut storages = Vec::new();
        storages.extend_from_slice(&1u32.to_le_bytes());
        storages.extend_from_slice(&0x10001u32.to_le_bytes());

        let mut inbound = Vec::new();
        inbound.extend_from_slice(&container(3, RESPONSE_OK, 0, &[])); // open session
        inbound.extend_from_slice(&container(2, OP_GET_DEVICE_INFO, 1, &ds));
        inbound.extend_from_slice(&container(3, RESPONSE_OK, 1, &[]));
        inbound.extend_from_slice(&container(2, OP_GET_STORAGE_IDS, 2, &storages));
        inbound.extend_from_slice(&container(3, RESPONSE_OK, 2, &[]));

        let mut client = MtpClient::new(FakeTransport::new(inbound));
        client.open().unwrap();
        let info = client.device_info().unwrap();
        assert_eq!(info.manufacturer, "Samsung");
        assert_eq!(info.model, "SM-S911B");
        assert_eq!(info.serial_number, "RFCW80JVHKP");
        assert!(info.extension_description.contains("samsung.com/kies"));
        assert!(info.operations_supported.contains(&0x1002));
        assert_eq!(client.storage_ids().unwrap(), vec![0x10001]);
    }
}
