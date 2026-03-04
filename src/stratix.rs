//! Stratix 5800 (1783-MMS10-MMX16T) EtherNet/IP polling library.
//!
//! Sends CIP Get_Attribute_Single (service 0x0E) via SendRRData,
//! wrapped in an UnconnectedSend (service 0x52) addressed to the
//! Connection Manager (class 0x06, instance 1).
//!
//! Ethernet Link Object (class 0xF6), instances 1–26:
//!   - 1–10  → Gi1/1  … Gi1/10
//!   - 11–26 → Gi2/1  … Gi2/16

use anyhow::{Result, bail};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use rseip::ClientError;
use rseip::precludes::EipContext;
use rseip_core::cip::CommonPacketIter;
use rseip_core::codec::LittleEndianDecoder;
use std::net::SocketAddrV4;
use tokio::net::TcpStream;

const ETHERNET_LINK_CLASS: u16 = 0xF6;
const SERVICE_GET_ATTRIBUTE_SINGLE: u8 = 0x0E;

mod attr {
    pub const INTERFACE_SPEED: u16 = 0x01;
    pub const INTERFACE_FLAGS: u16 = 0x02;
    pub const PHYSICAL_ADDRESS: u16 = 0x03;
    pub const INTERFACE_COUNTERS: u16 = 0x04;
    pub const MEDIA_COUNTERS: u16 = 0x05;
    pub const INTERFACE_LABEL: u16 = 0x0A;
    pub const BANDWIDTH_UTIL: u16 = 0x64;
    pub const PORT_ALARM_STATUS: u16 = 0x66;
    pub const PORT_FAULT_STATUS: u16 = 0x67;
    pub const THRESHOLD_EXCEEDED: u16 = 0x68;
}

mod global_attr {
    pub const GLOBAL_LINK_STATUS: u16 = 0x97;
    pub const GLOBAL_UNAUTH_STATUS: u16 = 0x98;
    pub const GLOBAL_THRESHOLD_STATUS: u16 = 0x99;
    pub const GLOBAL_BANDWIDTH_UTIL: u16 = 0x68;
}

#[derive(Debug, Clone)]
pub struct GlobalStatus {
    pub link_active: u64,
    pub unauth_device: u64,
    pub threshold_exceeded: u64,
    pub bandwidth_pct: i8,
}

#[derive(Debug, Clone)]
pub struct PortStatus {
    pub instance: u16,
    pub label: String,
    pub speed_mbps: u32,
    pub link_active: bool,
    pub full_duplex: bool,
    pub neg_status: u8,
    pub mac: [u8; 6],
    pub interface_counters: InterfaceCounters,
    pub media_counters: MediaCounters,
    pub bandwidth_pct: i8,
    pub alarm_status: u32,
    pub fault_status: u32,
    pub threshold_exceeded: u32,
}

#[derive(Debug, Clone, Default)]
pub struct InterfaceCounters {
    pub in_octets: u32,
    pub in_ucast_packets: u32,
    pub in_nucast_packets: u32,
    pub in_discards: u32,
    pub in_errors: u32,
    pub in_unknown_protos: u32,
    pub out_octets: u32,
    pub out_ucast_packets: u32,
    pub out_nucast_packets: u32,
    pub out_discards: u32,
    pub out_errors: u32,
}

#[derive(Debug, Clone, Default)]
pub struct MediaCounters {
    pub alignment_errors: u32,
    pub fcs_errors: u32,
    pub single_collisions: u32,
    pub multiple_collisions: u32,
    pub sqe_test_errors: u32,
    pub deferred_transmissions: u32,
    pub late_collisions: u32,
    pub excessive_collisions: u32,
    pub mac_transmit_errors: u32,
    pub carrier_sense_errors: u32,
    pub frame_too_long: u32,
    pub mac_receive_errors: u32,
}

/// Encode a CIP logical segment. Uses 8-bit form if value ≤ 255.
fn push_segment(buf: &mut BytesMut, type_byte: u8, value: u16) {
    if value <= 0xFF {
        buf.put_u8(type_byte); // segment type, 8-bit
        buf.put_u8(value as u8);
    } else {
        buf.put_u8(type_byte + 1); // segment type, 16-bit extended
        buf.put_u8(0x00); // pad
        buf.put_u16_le(value);
    }
}

/// Build the raw bytes for a Get_Attribute_Single CIP request.
fn build_get_attr_request(class: u16, instance: u16, attribute: u16) -> Bytes {
    let mut path = BytesMut::new();
    push_segment(&mut path, 0x20, class); // logical class segment
    push_segment(&mut path, 0x24, instance); // logical instance segment
    push_segment(&mut path, 0x30, attribute); // logical attribute segment

    let path_words = (path.len() / 2) as u8;

    let mut buf = BytesMut::new();
    buf.put_u8(SERVICE_GET_ATTRIBUTE_SINGLE);
    buf.put_u8(path_words);
    buf.put_slice(&path);
    buf.freeze()
}

/// Parse the CPF payload from `send_rrdata` and return the attribute bytes.
///
/// EIP SendRRData reply CPF layout:
///   item[0]: null address  (type 0x0000, length 0)
///   item[1]: unconnected data (type 0xB2, payload = CIP message reply)
///
/// CIP message reply header (4+ bytes):
///   [0] reply service code (request | 0x80)
///   [1] reserved (0)
///   [2] general status (0 = success)
///   [3] extended status size in words
///   [4..] attribute data
fn parse_reply(mut cpf: CommonPacketIter<'_, LittleEndianDecoder<ClientError>>) -> Result<Bytes> {
    // item 0: null address
    let addr = cpf
        .next_item()
        .ok_or_else(|| anyhow::anyhow!("CPF: missing address item"))??;
    if addr.type_code != 0x0000 {
        bail!(
            "CPF: expected null address (0x0000), got 0x{:04X}",
            addr.type_code
        );
    }

    // item 1: unconnected data
    let data_item = cpf
        .next_item()
        .ok_or_else(|| anyhow::anyhow!("CPF: missing data item"))??;
    if data_item.type_code != 0xB2 {
        bail!(
            "CPF: expected unconnected data (0xB2), got 0x{:04X}",
            data_item.type_code
        );
    }

    let mut b = data_item.data;
    if b.remaining() < 4 {
        bail!("CIP reply header too short: {} bytes", b.remaining());
    }

    let _reply_service = b.get_u8();
    let _reserved = b.get_u8();
    let general_status = b.get_u8();
    let ext_count = b.get_u8() as usize;

    if ext_count > 0 && b.remaining() >= ext_count * 2 {
        b.advance(ext_count * 2);
    }

    if general_status != 0x00 {
        bail!("CIP error: general status 0x{:02X}", general_status);
    }

    Ok(b.copy_to_bytes(b.remaining()))
}


pub struct StratixClient {
    ctx: EipContext<TcpStream, ClientError>,
}

impl StratixClient {
    /// Connect to the Stratix switch at `host` (IP or hostname, port 44818).
    pub async fn connect(host: &str) -> Result<Self> {
        let addr: SocketAddrV4 = {
            let s = if host.contains(':') {
                host.to_string()
            } else {
                format!("{host}:44818")
            };
            s.parse()?
        };
        let stream = TcpStream::connect(addr).await?;
        let mut ctx: EipContext<TcpStream, ClientError> = EipContext::new(stream);
        ctx.register_session().await?;
        Ok(Self { ctx })
    }

    pub async fn close(mut self) -> Result<()> {
        self.ctx.unregister_session().await?;
        Ok(())
    }

    // Global status (class-level attributes, instance = 0)
    pub async fn poll_global_status(&mut self) -> Result<GlobalStatus> {
        let link_active = self.get_dword(0, global_attr::GLOBAL_LINK_STATUS).await?;
        let unauth_device = self.get_dword(0, global_attr::GLOBAL_UNAUTH_STATUS).await?;
        let threshold_exceeded = self
            .get_dword(0, global_attr::GLOBAL_THRESHOLD_STATUS)
            .await?;
        let bandwidth_pct = self.get_sint(0, global_attr::GLOBAL_BANDWIDTH_UTIL).await?;
        Ok(GlobalStatus {
            link_active,
            unauth_device,
            threshold_exceeded,
            bandwidth_pct,
        })
    }

    // Per-port status
    pub async fn poll_all_ports(&mut self) -> Result<Vec<PortStatus>> {
        let mut ports = Vec::with_capacity(26);
        for inst in 1u16..=26 {
            ports.push(self.poll_port(inst).await?);
        }
        Ok(ports)
    }

    /// Poll one Ethernet Link Object instance (1–26).
    pub async fn poll_port(&mut self, instance: u16) -> Result<PortStatus> {
        if !(1..=26).contains(&instance) {
            bail!("instance must be 1-26, got {instance}");
        }

        let label = self
            .get_short_string(instance, attr::INTERFACE_LABEL)
            .await?;
        let speed_raw = self.get_udint(instance, attr::INTERFACE_SPEED).await?;
        let speed_mbps = match speed_raw {
            10 => 10,
            100 => 100,
            1000 => 1000,
            _ => 0,
        };

        let flags = self.get_dword(instance, attr::INTERFACE_FLAGS).await?;
        let link_active = (flags & 0x01) != 0;
        let full_duplex = (flags & 0x02) != 0;
        let neg_status = ((flags >> 2) & 0x07) as u8;

        let mac = self.get_mac(instance, attr::PHYSICAL_ADDRESS).await?;
        let interface_counters = self.get_interface_counters(instance).await?;
        let media_counters = self.get_media_counters(instance).await?;
        let bandwidth_pct = self.get_sint(instance, attr::BANDWIDTH_UTIL).await?;
        let alarm_status = self.get_dword(instance, attr::PORT_ALARM_STATUS).await? as u32;
        let fault_status = self.get_dword(instance, attr::PORT_FAULT_STATUS).await? as u32;
        let threshold_exceeded = self.get_dword(instance, attr::THRESHOLD_EXCEEDED).await? as u32;

        Ok(PortStatus {
            instance,
            label,
            speed_mbps,
            link_active,
            full_duplex,
            neg_status,
            mac,
            interface_counters,
            media_counters,
            bandwidth_pct,
            alarm_status,
            fault_status,
            threshold_exceeded,
        })
    }

    // Core: SendRRData with raw CIP message
    async fn get_raw(&mut self, instance: u16, attribute: u16) -> Result<Bytes> {
        let req = build_get_attr_request(ETHERNET_LINK_CLASS, instance, attribute);

        // Pass raw CIP bytes directly — send_rrdata already builds the
        // CPF framing (null address + 0xB2 unconnected data item).
        let reply_cpf = self.ctx.send_rrdata(req).await?;
        parse_reply(reply_cpf)
    }

    // Typed decoders
    async fn get_sint(&mut self, instance: u16, attr: u16) -> Result<i8> {
        let mut b = self.get_raw(instance, attr).await?;
        if b.remaining() < 1 {
            bail!("SINT response too short");
        }
        Ok(b.get_i8())
    }

    async fn get_udint(&mut self, instance: u16, attr: u16) -> Result<u32> {
        let mut b = self.get_raw(instance, attr).await?;
        if b.remaining() < 4 {
            bail!("UDINT response too short");
        }
        Ok(b.get_u32_le())
    }

    async fn get_dword(&mut self, instance: u16, attr: u16) -> Result<u64> {
        let mut b = self.get_raw(instance, attr).await?;
        if b.remaining() >= 8 {
            Ok(b.get_u64_le())
        } else if b.remaining() >= 4 {
            Ok(b.get_u32_le() as u64)
        } else {
            bail!("DWORD response too short: {} bytes", b.remaining());
        }
    }

    async fn get_mac(&mut self, instance: u16, attr: u16) -> Result<[u8; 6]> {
        let mut b = self.get_raw(instance, attr).await?;
        if b.remaining() < 6 {
            bail!("MAC response too short");
        }
        let mut mac = [0u8; 6];
        b.copy_to_slice(&mut mac);
        Ok(mac)
    }

    async fn get_short_string(&mut self, instance: u16, attr: u16) -> Result<String> {
        let mut b = self.get_raw(instance, attr).await?;
        if b.is_empty() {
            return Ok(String::new());
        }
        let len = b.get_u8() as usize;
        if b.remaining() < len {
            bail!("SHORT_STRING truncated");
        }
        Ok(std::str::from_utf8(&b[..len])?.to_owned())
    }

    async fn get_interface_counters(&mut self, instance: u16) -> Result<InterfaceCounters> {
        let mut b = self.get_raw(instance, attr::INTERFACE_COUNTERS).await?;
        if b.remaining() < 44 {
            bail!("InterfaceCounters too short: {} bytes", b.remaining());
        }
        Ok(InterfaceCounters {
            in_octets: b.get_u32_le(),
            in_ucast_packets: b.get_u32_le(),
            in_nucast_packets: b.get_u32_le(),
            in_discards: b.get_u32_le(),
            in_errors: b.get_u32_le(),
            in_unknown_protos: b.get_u32_le(),
            out_octets: b.get_u32_le(),
            out_ucast_packets: b.get_u32_le(),
            out_nucast_packets: b.get_u32_le(),
            out_discards: b.get_u32_le(),
            out_errors: b.get_u32_le(),
        })
    }

    async fn get_media_counters(&mut self, instance: u16) -> Result<MediaCounters> {
        let mut b = self.get_raw(instance, attr::MEDIA_COUNTERS).await?;
        if b.remaining() < 48 {
            bail!("MediaCounters too short: {} bytes", b.remaining());
        }
        Ok(MediaCounters {
            alignment_errors: b.get_u32_le(),
            fcs_errors: b.get_u32_le(),
            single_collisions: b.get_u32_le(),
            multiple_collisions: b.get_u32_le(),
            sqe_test_errors: b.get_u32_le(),
            deferred_transmissions: b.get_u32_le(),
            late_collisions: b.get_u32_le(),
            excessive_collisions: b.get_u32_le(),
            mac_transmit_errors: b.get_u32_le(),
            carrier_sense_errors: b.get_u32_le(),
            frame_too_long: b.get_u32_le(),
            mac_receive_errors: b.get_u32_le(),
        })
    }
}
