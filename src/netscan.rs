use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

pub const DEFAULT_SCAN_PORTS: &[u16] = &[22, 23, 80, 443, 8080, 8291, 3389, 5900];
pub const MAX_SCAN_TARGETS: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceType {
    Router,
    Switch,
    Firewall,
    Server,
    Nas,
    Sbc,
    Hypervisor,
    Vm,
    Camera,
    Voip,
    Printer,
    IoT,
    Workstation,
    Unknown,
}

impl DeviceType {
    pub fn label(self) -> &'static str {
        match self {
            Self::Router => "Router",
            Self::Switch => "Switch",
            Self::Firewall => "Firewall",
            Self::Server => "Server",
            Self::Nas => "NAS",
            Self::Sbc => "SBC",
            Self::Hypervisor => "Hypervisor",
            Self::Vm => "VM",
            Self::Camera => "Camera",
            Self::Voip => "VoIP",
            Self::Printer => "Printer",
            Self::IoT => "IoT",
            Self::Workstation => "Workstation",
            Self::Unknown => "Device",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OuiInfo {
    pub vendor: String,
    pub device_type: DeviceType,
    pub locally_administered: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredHost {
    pub ip: String,
    #[serde(default)]
    pub hostname: Option<String>,
    pub mac: Option<String>,
    pub vendor: String,
    pub device_type: DeviceType,
    pub device_hint: String,
    pub open_ports: Vec<u16>,
    pub ssh_banner: Option<String>,
    pub latency_ms: Option<u32>,
}

const FULL_OUI_TSV: &str = include_str!("../assets/oui.tsv");

struct FullOuiIndex {
    ma_l: Vec<([u8; 3], &'static str)>,
    ma_m: Vec<(u32, &'static str)>,
    ma_s: Vec<(u64, &'static str)>,
}

static FULL_OUI_INDEX: OnceLock<FullOuiIndex> = OnceLock::new();

fn full_oui_index() -> &'static FullOuiIndex {
    FULL_OUI_INDEX.get_or_init(|| {
        let mut ma_l = Vec::with_capacity(37_000);
        let mut ma_m = Vec::with_capacity(6_000);
        let mut ma_s = Vec::with_capacity(11_000);
        for line in FULL_OUI_TSV.lines() {
            let Some((hex, vendor)) = line.split_once('\t') else {
                continue;
            };
            let vendor = vendor.trim();
            if vendor.is_empty() {
                continue;
            }
            match hex.len() {
                6 => {
                    if let Ok(val) = u32::from_str_radix(hex, 16) {
                        let key = [
                            ((val >> 16) & 0xFF) as u8,
                            ((val >> 8) & 0xFF) as u8,
                            (val & 0xFF) as u8,
                        ];
                        ma_l.push((key, vendor));
                    }
                }
                7 => {
                    if let Ok(val) = u32::from_str_radix(hex, 16) {
                        ma_m.push((val, vendor));
                    }
                }
                9 => {
                    if let Ok(val) = u64::from_str_radix(hex, 16) {
                        ma_s.push((val, vendor));
                    }
                }
                _ => {}
            }
        }
        ma_l.sort_unstable_by_key(|(k, _)| *k);
        ma_l.dedup_by_key(|(k, _)| *k);
        ma_m.sort_unstable_by_key(|(k, _)| *k);
        ma_m.dedup_by_key(|(k, _)| *k);
        ma_s.sort_unstable_by_key(|(k, _)| *k);
        ma_s.dedup_by_key(|(k, _)| *k);
        FullOuiIndex { ma_l, ma_m, ma_s }
    })
}

pub fn oui_database_len() -> usize {
    let idx = full_oui_index();
    idx.ma_l.len() + idx.ma_m.len() + idx.ma_s.len()
}

fn infer_device_type_from_vendor(vendor: &str) -> DeviceType {
    let v = vendor.to_ascii_lowercase();
    if v.contains("fortinet")
        || v.contains("palo alto")
        || v.contains("sonicwall")
        || v.contains("watchguard")
        || v.contains("sophos")
        || v.contains("netgate")
    {
        DeviceType::Firewall
    } else if v.contains("mikrotik")
        || v.contains("routerboard")
        || v.contains("ubiquiti")
        || v.contains("cisco")
        || v.contains("juniper")
        || v.contains("tp-link")
        || v.contains("netgear")
        || v.contains("d-link")
        || v.contains("linksys")
        || v.contains("aruba")
        || v.contains("ruckus")
        || v.contains("draytek")
        || v.contains("huawei")
        || v.contains("zyxel")
        || v.contains("tenda")
        || v.contains("gl.inet")
        || v.contains("gl technologies")
    {
        DeviceType::Router
    } else if v.contains("raspberry pi") || v.contains("beagle") || v.contains("nvidia") {
        DeviceType::Sbc
    } else if v.contains("synology")
        || v.contains("qnap")
        || v.contains("western digital")
        || v.contains("asustor")
        || v.contains("buffalo")
    {
        DeviceType::Nas
    } else if v.contains("hikvision")
        || v.contains("dahua")
        || v.contains("axis")
        || v.contains("reolink")
        || v.contains("amcrest")
        || v.contains("hanwha")
        || v.contains("vivotek")
    {
        DeviceType::Camera
    } else if v.contains("grandstream")
        || v.contains("yealink")
        || v.contains("polycom")
        || v.contains("snom")
        || v.contains("fanvil")
        || v.contains("apc")
        || v.contains("schneider")
    {
        DeviceType::Voip
    } else if v.contains("brother")
        || v.contains("canon")
        || v.contains("epson")
        || v.contains("xerox")
        || v.contains("lexmark")
        || v.contains("ricoh")
        || v.contains("kyocera")
        || v.contains("zebra")
    {
        DeviceType::Printer
    } else if v.contains("proxmox") {
        DeviceType::Hypervisor
    } else if v.contains("vmware")
        || v.contains("virtualbox")
        || v.contains("qemu")
        || v.contains("xen")
        || v.contains("hyper-v")
    {
        DeviceType::Vm
    } else if v.contains("dell")
        || v.contains("hewlett")
        || v.contains("hpe")
        || v.contains("supermicro")
        || v.contains("lenovo")
        || v.contains("fujitsu")
    {
        DeviceType::Server
    } else if v.contains("espressif")
        || v.contains("tuya")
        || v.contains("shelly")
        || v.contains("sonoff")
        || v.contains("nest")
        || v.contains("ring")
        || v.contains("amazon")
        || v.contains("google")
        || v.contains("signify")
        || v.contains("philips")
        || v.contains("wyze")
    {
        DeviceType::IoT
    } else if v.contains("apple")
        || v.contains("intel")
        || v.contains("realtek")
        || v.contains("msi")
        || v.contains("micro-star")
        || v.contains("gigabyte")
        || v.contains("samsung")
        || v.contains("microsoft")
        || v.contains("asustek")
        || v.contains("asus")
        || v.contains("sony")
        || v.contains("nintendo")
    {
        DeviceType::Workstation
    } else {
        DeviceType::Unknown
    }
}

/// Sorted IEEE OUI prefix table (strictly ascending `[u8; 3]`, no duplicates).
pub const OUI_TABLE: &[([u8; 3], &str, DeviceType)] = &[
    ([0x00, 0x00, 0x0C], "Cisco Systems", DeviceType::Router),
    ([0x00, 0x00, 0x85], "Canon", DeviceType::Printer),
    ([0x00, 0x00, 0xAA], "Xerox", DeviceType::Printer),
    ([0x00, 0x01, 0x42], "Cisco Systems", DeviceType::Router),
    ([0x00, 0x01, 0xE6], "HP Printer", DeviceType::Printer),
    ([0x00, 0x02, 0xB3], "Intel", DeviceType::Workstation),
    ([0x00, 0x03, 0x47], "Intel", DeviceType::Workstation),
    ([0x00, 0x04, 0x4B], "NVIDIA (Jetson / Shield)", DeviceType::Sbc),
    ([0x00, 0x04, 0x96], "Extreme Networks", DeviceType::Switch),
    ([0x00, 0x04, 0xF2], "Polycom", DeviceType::Voip),
    ([0x00, 0x05, 0x69], "VMware", DeviceType::Vm),
    ([0x00, 0x06, 0x5B], "Dell", DeviceType::Server),
    ([0x00, 0x07, 0x7D], "Cisco Systems", DeviceType::Switch),
    ([0x00, 0x09, 0x0F], "Fortinet (FortiGate)", DeviceType::Firewall),
    ([0x00, 0x0B, 0x82], "Grandstream", DeviceType::Voip),
    ([0x00, 0x0B, 0x86], "Aruba Networks", DeviceType::Router),
    ([0x00, 0x0C, 0x29], "VMware", DeviceType::Vm),
    ([0x00, 0x0C, 0x42], "MikroTik", DeviceType::Router),
    ([0x00, 0x0F, 0x3D], "D-Link", DeviceType::Switch),
    ([0x00, 0x0F, 0xB5], "Netgear", DeviceType::Router),
    ([0x00, 0x11, 0x32], "Synology", DeviceType::Nas),
    ([0x00, 0x12, 0x17], "Cisco / Linksys", DeviceType::Router),
    ([0x00, 0x13, 0x20], "Intel", DeviceType::Workstation),
    ([0x00, 0x14, 0x22], "Dell", DeviceType::Server),
    ([0x00, 0x14, 0x6C], "Netgear", DeviceType::Router),
    ([0x00, 0x15, 0x5D], "Microsoft Hyper-V", DeviceType::Vm),
    ([0x00, 0x15, 0x65], "Yealink", DeviceType::Voip),
    ([0x00, 0x15, 0x6D], "Ubiquiti", DeviceType::Router),
    ([0x00, 0x16, 0x3E], "Xen Virtual Machine", DeviceType::Vm),
    ([0x00, 0x17, 0x61], "ZKTeco", DeviceType::IoT),
    ([0x00, 0x17, 0x7C], "Smartron / DrayTek", DeviceType::Router),
    ([0x00, 0x17, 0xC5], "SonicWall", DeviceType::Firewall),
    ([0x00, 0x18, 0x71], "HPE / ProCurve", DeviceType::Switch),
    ([0x00, 0x19, 0x99], "Fujitsu", DeviceType::Server),
    ([0x00, 0x1A, 0x1E], "Aruba Networks", DeviceType::Router),
    ([0x00, 0x1B, 0x11], "D-Link", DeviceType::Switch),
    ([0x00, 0x1B, 0x17], "Palo Alto Networks", DeviceType::Firewall),
    ([0x00, 0x1B, 0x21], "Intel", DeviceType::Workstation),
    ([0x00, 0x1B, 0xA9], "Brother", DeviceType::Printer),
    ([0x00, 0x1C, 0x14], "VMware", DeviceType::Vm),
    ([0x00, 0x1D, 0xAA], "DrayTek", DeviceType::Router),
    ([0x00, 0x1E, 0x58], "D-Link", DeviceType::Router),
    ([0x00, 0x1F, 0x29], "HPE", DeviceType::Server),
    ([0x00, 0x21, 0x91], "D-Link", DeviceType::Router),
    ([0x00, 0x22, 0x6B], "Linksys", DeviceType::Router),
    ([0x00, 0x24, 0xB2], "Netgear", DeviceType::Router),
    ([0x00, 0x25, 0x90], "Supermicro", DeviceType::Server),
    ([0x00, 0x26, 0x5A], "D-Link", DeviceType::Router),
    ([0x00, 0x26, 0xAB], "Epson", DeviceType::Printer),
    ([0x00, 0x26, 0xF2], "Netgear", DeviceType::Router),
    ([0x00, 0x27, 0x22], "Ubiquiti", DeviceType::Router),
    ([0x00, 0x30, 0x48], "Supermicro", DeviceType::Server),
    ([0x00, 0x40, 0x8C], "Axis Communications", DeviceType::Camera),
    ([0x00, 0x50, 0x43], "Marvell", DeviceType::Unknown),
    ([0x00, 0x50, 0x56], "VMware", DeviceType::Vm),
    ([0x00, 0x50, 0x7F], "DrayTek", DeviceType::Router),
    ([0x00, 0x71, 0x47], "Amazon", DeviceType::IoT),
    ([0x00, 0x90, 0x7F], "WatchGuard", DeviceType::Firewall),
    ([0x00, 0x90, 0xA9], "Western Digital", DeviceType::Nas),
    ([0x00, 0x90, 0xFB], "Portwell / Netgate", DeviceType::Firewall),
    ([0x00, 0xA0, 0xC5], "Zyxel", DeviceType::Router),
    ([0x00, 0xC0, 0xB7], "APC (Schneider Electric)", DeviceType::Voip),
    ([0x00, 0xE0, 0x4C], "Realtek", DeviceType::Workstation),
    ([0x00, 0xE0, 0xFC], "Huawei", DeviceType::Router),
    ([0x04, 0x18, 0xD6], "Ubiquiti", DeviceType::Router),
    ([0x04, 0xD4, 0xC4], "ASUS", DeviceType::Router),
    ([0x08, 0x00, 0x27], "VirtualBox", DeviceType::Vm),
    ([0x08, 0x5B, 0x0E], "Fortinet", DeviceType::Firewall),
    ([0x08, 0x9E, 0x01], "Lenovo", DeviceType::Server),
    ([0x0C, 0x38, 0x3E], "Fanvil / VoIP", DeviceType::Voip),
    ([0x0C, 0x80, 0x63], "TP-Link", DeviceType::Router),
    ([0x0C, 0xEA, 0x14], "Ubiquiti", DeviceType::Router),
    ([0x10, 0x0B, 0xA9], "Intel", DeviceType::Workstation),
    ([0x14, 0xCC, 0x20], "TP-Link", DeviceType::Router),
    ([0x18, 0x68, 0xCB], "Hikvision", DeviceType::Camera),
    ([0x18, 0xA6, 0xF7], "TP-Link", DeviceType::Router),
    ([0x18, 0xD6, 0xC7], "TP-Link", DeviceType::Router),
    ([0x18, 0xE8, 0x29], "Ubiquiti", DeviceType::Router),
    ([0x1C, 0x69, 0x7A], "Ruckus Wireless", DeviceType::Router),
    ([0x1C, 0x90, 0xFF], "Tuya / IoT", DeviceType::IoT),
    ([0x24, 0x0A, 0xC4], "Espressif (ESP32)", DeviceType::IoT),
    ([0x24, 0x5A, 0x4C], "Ubiquiti", DeviceType::Router),
    ([0x24, 0x5E, 0xBE], "QNAP", DeviceType::Nas),
    ([0x24, 0x6F, 0x28], "Espressif (ESP32)", DeviceType::IoT),
    ([0x24, 0xA4, 0x3C], "Ubiquiti", DeviceType::Router),
    ([0x28, 0x70, 0x4E], "Ubiquiti", DeviceType::Router),
    ([0x28, 0x8A, 0x1C], "Juniper Networks", DeviceType::Router),
    ([0x28, 0xCD, 0xC1], "Raspberry Pi", DeviceType::Sbc),
    ([0x2C, 0xCF, 0x67], "Raspberry Pi", DeviceType::Sbc),
    ([0x30, 0xAE, 0xA4], "Espressif (ESP32)", DeviceType::IoT),
    ([0x34, 0xAF, 0xB3], "Amazon", DeviceType::IoT),
    ([0x3C, 0x52, 0x82], "HPE", DeviceType::Server),
    ([0x3C, 0xEF, 0x8C], "Dahua", DeviceType::Camera),
    ([0x40, 0xAE, 0x30], "TP-Link", DeviceType::Router),
    ([0x44, 0xD9, 0xE7], "Ubiquiti", DeviceType::Router),
    ([0x48, 0xB0, 0x2D], "NVIDIA (Jetson)", DeviceType::Sbc),
    ([0x4C, 0x5E, 0x0C], "MikroTik", DeviceType::Router),
    ([0x4C, 0xB0, 0x08], "Grandstream", DeviceType::Voip),
    ([0x50, 0x8A, 0x06], "Tuya / IoT", DeviceType::IoT),
    ([0x50, 0xC7, 0xBF], "TP-Link", DeviceType::Router),
    ([0x52, 0x54, 0x00], "QEMU / KVM / Proxmox", DeviceType::Vm),
    ([0x54, 0xE1, 0xAD], "Lenovo", DeviceType::Server),
    ([0x58, 0xD9, 0xD5], "Tenda", DeviceType::Router),
    ([0x5C, 0x52, 0x1E], "Nintendo / Consumer", DeviceType::Workstation),
    ([0x5C, 0xF9, 0x38], "Apple", DeviceType::Workstation),
    ([0x60, 0x22, 0x32], "Ubiquiti", DeviceType::Router),
    ([0x64, 0x16, 0x66], "Nest / Google", DeviceType::IoT),
    ([0x64, 0xD1, 0x54], "MikroTik", DeviceType::Router),
    ([0x68, 0x72, 0x51], "Ubiquiti", DeviceType::Router),
    ([0x70, 0xA7, 0x41], "Ubiquiti", DeviceType::Router),
    ([0x70, 0xB3, 0xD5], "IEEE / Embedded", DeviceType::IoT),
    ([0x74, 0x83, 0xC2], "Ubiquiti", DeviceType::Router),
    ([0x74, 0xAC, 0xB9], "Ubiquiti", DeviceType::Router),
    ([0x78, 0x45, 0x58], "Ubiquiti", DeviceType::Router),
    ([0x78, 0x9A, 0x18], "MikroTik", DeviceType::Router),
    ([0x7C, 0xD9, 0x5C], "Google", DeviceType::IoT),
    ([0x80, 0x2A, 0xA8], "Ubiquiti", DeviceType::Router),
    ([0x80, 0x5E, 0xC0], "Yealink", DeviceType::Voip),
    ([0x84, 0x0D, 0x8E], "Espressif (ESP8266)", DeviceType::IoT),
    ([0x84, 0x16, 0xF9], "TP-Link", DeviceType::Router),
    ([0x8C, 0xE7, 0x48], "Hikvision", DeviceType::Camera),
    ([0x90, 0x09, 0xD0], "Synology", DeviceType::Nas),
    ([0x90, 0xA8, 0x22], "Amazon", DeviceType::IoT),
    ([0x94, 0x83, 0xC4], "GL.iNet", DeviceType::Router),
    ([0x98, 0xDA, 0xC4], "TP-Link", DeviceType::Router),
    ([0x9C, 0x05, 0xD6], "Ubiquiti", DeviceType::Router),
    ([0x9C, 0x8E, 0xCD], "Amcrest / Dahua", DeviceType::Camera),
    ([0xA0, 0xF3, 0xC1], "TP-Link", DeviceType::Router),
    ([0xA4, 0x2B, 0xB0], "TP-Link", DeviceType::Router),
    ([0xA4, 0x77, 0x33], "Google", DeviceType::IoT),
    ([0xAC, 0x8B, 0xA9], "Ubiquiti", DeviceType::Router),
    ([0xAC, 0xCC, 0x8E], "Axis Communications", DeviceType::Camera),
    ([0xAC, 0xCF, 0x23], "Hi-Flying / IoT", DeviceType::IoT),
    ([0xB0, 0xBE, 0x76], "TP-Link", DeviceType::Router),
    ([0xB4, 0xFB, 0xE4], "Ubiquiti", DeviceType::Router),
    ([0xB8, 0x27, 0xEB], "Raspberry Pi", DeviceType::Sbc),
    ([0xBC, 0x24, 0x11], "Proxmox VE", DeviceType::Hypervisor),
    ([0xBC, 0xAD, 0x28], "Hikvision", DeviceType::Camera),
    ([0xC0, 0x25, 0xE9], "TP-Link", DeviceType::Router),
    ([0xC0, 0x56, 0x27], "Belkin / Linksys", DeviceType::Router),
    ([0xC0, 0x74, 0xAD], "Grandstream", DeviceType::Voip),
    ([0xC4, 0xAD, 0x34], "MikroTik", DeviceType::Router),
    ([0xCC, 0x2D, 0xE0], "MikroTik", DeviceType::Router),
    ([0xCC, 0x40, 0xD0], "Netgear", DeviceType::Router),
    ([0xD0, 0x21, 0xF9], "Ubiquiti", DeviceType::Router),
    ([0xD0, 0x39, 0x72], "Intel", DeviceType::Workstation),
    ([0xD4, 0x3D, 0x7E], "MikroTik", DeviceType::Router),
    ([0xD4, 0xCA, 0x6D], "MikroTik", DeviceType::Router),
    ([0xD8, 0x3A, 0xDD], "Raspberry Pi", DeviceType::Sbc),
    ([0xD8, 0xB3, 0x70], "Ubiquiti", DeviceType::Router),
    ([0xD8, 0xCB, 0x8A], "MSI", DeviceType::Workstation),
    ([0xDC, 0x2C, 0x6E], "MikroTik", DeviceType::Router),
    ([0xDC, 0x9F, 0xDB], "Ubiquiti", DeviceType::Router),
    ([0xDC, 0xA6, 0x32], "Raspberry Pi", DeviceType::Sbc),
    ([0xE0, 0x50, 0x8B], "Dahua", DeviceType::Camera),
    ([0xE0, 0x63, 0xDA], "Ubiquiti", DeviceType::Router),
    ([0xE4, 0x5F, 0x01], "Raspberry Pi", DeviceType::Sbc),
    ([0xE4, 0x8D, 0x8C], "MikroTik", DeviceType::Router),
    ([0xEC, 0x08, 0x6B], "TP-Link", DeviceType::Router),
    ([0xEC, 0x71, 0xDB], "Reolink", DeviceType::Camera),
    ([0xF0, 0x9F, 0xC2], "Ubiquiti", DeviceType::Router),
    ([0xF4, 0x92, 0xBF], "Ubiquiti", DeviceType::Router),
    ([0xF4, 0xCF, 0xE2], "Apple", DeviceType::Workstation),
    ([0xFC, 0xEC, 0xDA], "Ubiquiti", DeviceType::Router),
];

fn parse_mac_bytes(raw: &str) -> Option<[u8; 6]> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bytes = if trimmed.contains(':') || trimmed.contains('-') {
        let sep = if trimmed.contains(':') { ':' } else { '-' };
        let parts: Vec<&str> = trimmed.split(sep).collect();
        if parts.len() != 6 {
            return None;
        }
        let mut out = [0u8; 6];
        for (slot, part) in out.iter_mut().zip(parts) {
            if part.is_empty() || part.len() > 2 || !part.chars().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            *slot = u8::from_str_radix(part, 16).ok()?;
        }
        out
    } else {
        let hex: String = trimmed
            .chars()
            .filter(|c| *c != '.' && !c.is_whitespace())
            .collect();
        if hex.len() != 12 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        let mut out = [0u8; 6];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
        }
        out
    };
    if bytes == [0; 6] || bytes == [0xFF; 6] || (bytes[0] & 0x01) != 0 {
        return None;
    }
    Some(bytes)
}

pub fn normalize_mac(raw: &str) -> Option<String> {
    let b = parse_mac_bytes(raw)?;
    Some(format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        b[0], b[1], b[2], b[3], b[4], b[5]
    ))
}

pub fn lookup_oui(mac: &str) -> Option<OuiInfo> {
    let bytes = parse_mac_bytes(mac)?;
    let prefix = [bytes[0], bytes[1], bytes[2]];
    let local_admin = (prefix[0] & 0x02) != 0;
    let idx = full_oui_index();

    let ma_s_key = ((bytes[0] as u64) << 28)
        | ((bytes[1] as u64) << 20)
        | ((bytes[2] as u64) << 12)
        | ((bytes[3] as u64) << 4)
        | ((bytes[4] as u64) >> 4);
    if let Ok(pos) = idx.ma_s.binary_search_by_key(&ma_s_key, |(k, _)| *k) {
        let vendor = idx.ma_s[pos].1;
        return Some(OuiInfo {
            vendor: vendor.to_string(),
            device_type: infer_device_type_from_vendor(vendor),
            locally_administered: local_admin,
        });
    }

    let ma_m_key = ((bytes[0] as u32) << 20)
        | ((bytes[1] as u32) << 12)
        | ((bytes[2] as u32) << 4)
        | ((bytes[3] as u32) >> 4);
    if let Ok(pos) = idx.ma_m.binary_search_by_key(&ma_m_key, |(k, _)| *k) {
        let vendor = idx.ma_m[pos].1;
        return Some(OuiInfo {
            vendor: vendor.to_string(),
            device_type: infer_device_type_from_vendor(vendor),
            locally_administered: local_admin,
        });
    }

    if let Ok(pos) = OUI_TABLE.binary_search_by_key(&prefix, |(p, _, _)| *p) {
        let (_, vendor, device_type) = OUI_TABLE[pos];
        return Some(OuiInfo {
            vendor: vendor.to_string(),
            device_type,
            locally_administered: local_admin,
        });
    }

    if let Ok(pos) = idx.ma_l.binary_search_by_key(&prefix, |(k, _)| *k) {
        let vendor = idx.ma_l[pos].1;
        return Some(OuiInfo {
            vendor: vendor.to_string(),
            device_type: infer_device_type_from_vendor(vendor),
            locally_administered: local_admin,
        });
    }

    if local_admin {
        return Some(OuiInfo {
            vendor: "Private / Locally Administered".into(),
            device_type: DeviceType::Unknown,
            locally_administered: true,
        });
    }
    None
}

pub fn parse_ip_targets(spec: &str) -> Result<Vec<Ipv4Addr>> {
    let mut out = Vec::new();
    for token in spec
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
    {
        if let Some((ip_str, prefix_str)) = token.split_once('/') {
            let ip: Ipv4Addr = ip_str
                .parse()
                .with_context(|| format!("invalid CIDR IP: {ip_str}"))?;
            let prefix: u32 = prefix_str
                .parse()
                .with_context(|| format!("invalid CIDR prefix: {prefix_str}"))?;
            if prefix > 32 {
                bail!("invalid CIDR prefix /{prefix}");
            }
            let base = u32::from(ip);
            let host_bits = 32 - prefix;
            let count = 1u64 << host_bits;
            let mask = if prefix == 0 { 0 } else { !0u32 << host_bits };
            let network = base & mask;
            let (start, end) = match prefix {
                32 => (network, network),
                31 => (network, network + 1),
                _ => {
                    let usable = count.saturating_sub(2);
                    if usable as usize > MAX_SCAN_TARGETS {
                        bail!("target range {token} exceeds {MAX_SCAN_TARGETS} hosts");
                    }
                    (network + 1, network + (count as u32) - 2)
                }
            };
            for addr in start..=end {
                out.push(Ipv4Addr::from(addr));
                if out.len() > MAX_SCAN_TARGETS {
                    bail!("scan target list exceeds {MAX_SCAN_TARGETS} hosts");
                }
            }
        } else if let Some((a, b)) = token.split_once('-') {
            let start_ip: Ipv4Addr = a
                .trim()
                .parse()
                .with_context(|| format!("invalid range start IP: {a}"))?;
            let b = b.trim();
            let end_ip: Ipv4Addr = if let Ok(full) = b.parse::<Ipv4Addr>() {
                full
            } else {
                let last: u8 = b
                    .parse()
                    .with_context(|| format!("invalid range end: {b}"))?;
                let octets = start_ip.octets();
                Ipv4Addr::new(octets[0], octets[1], octets[2], last)
            };
            let start = u32::from(start_ip);
            let end = u32::from(end_ip);
            if end < start {
                bail!("invalid IP range {token}");
            }
            if (end - start) as usize + 1 > MAX_SCAN_TARGETS {
                bail!("target range {token} exceeds {MAX_SCAN_TARGETS} hosts");
            }
            for addr in start..=end {
                out.push(Ipv4Addr::from(addr));
                if out.len() > MAX_SCAN_TARGETS {
                    bail!("scan target list exceeds {MAX_SCAN_TARGETS} hosts");
                }
            }
        } else {
            let ip: Ipv4Addr = token
                .parse()
                .with_context(|| format!("invalid IPv4 target: {token}"))?;
            out.push(ip);
            if out.len() > MAX_SCAN_TARGETS {
                bail!("scan target list exceeds {MAX_SCAN_TARGETS} hosts");
            }
        }
    }
    if out.is_empty() {
        bail!("no scan targets specified");
    }
    out.sort();
    out.dedup();
    Ok(out)
}

pub fn detect_local_subnet() -> Option<String> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("1.1.1.1:80").ok()?;
    match socket.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => {
            let [a, b, c, _] = ip.octets();
            Some(format!("{a}.{b}.{c}.0/24"))
        }
        _ => None,
    }
}

pub fn parse_arp_table(text: &str) -> HashMap<Ipv4Addr, String> {
    let mut map = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("Interface:") || line.starts_with("Internet") {
            continue;
        }
        // macOS/BSD format: `? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ...`
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let mut ip_found: Option<Ipv4Addr> = None;
        let mut mac_found: Option<String> = None;
        for tok in tokens {
            let clean = tok.trim_matches(|c| c == '(' || c == ')' || c == ',');
            if ip_found.is_none() {
                if let Ok(ip) = clean.parse::<Ipv4Addr>() {
                    if !ip.is_multicast() && !ip.is_broadcast() && !ip.is_unspecified() {
                        ip_found = Some(ip);
                        continue;
                    }
                }
            }
            if ip_found.is_some() && mac_found.is_none() {
                if let Some(mac) = normalize_mac(clean) {
                    mac_found = Some(mac);
                    break;
                }
            }
        }
        if let (Some(ip), Some(mac)) = (ip_found, mac_found) {
            map.insert(ip, mac);
        }
    }
    map
}

pub async fn read_arp_table() -> HashMap<Ipv4Addr, String> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = tokio::fs::read_to_string("/proc/net/arp").await {
            let parsed = parse_arp_table(&text);
            if !parsed.is_empty() {
                return parsed;
            }
        }
        let mut cmd = tokio::process::Command::new("arp");
        cmd.arg("-an");
        return match cmd.output().await {
            Ok(out) => parse_arp_table(&String::from_utf8_lossy(&out.stdout)),
            Err(_) => HashMap::new(),
        };
    }
    #[cfg(windows)]
    {
        let mut cmd = tokio::process::Command::new("arp");
        cmd.arg("-a").creation_flags(0x0800_0000);
        match cmd.output().await {
            Ok(out) => parse_arp_table(&String::from_utf8_lossy(&out.stdout)),
            Err(_) => HashMap::new(),
        }
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let mut cmd = tokio::process::Command::new("arp");
        cmd.arg("-an");
        match cmd.output().await {
            Ok(out) => parse_arp_table(&String::from_utf8_lossy(&out.stdout)),
            Err(_) => HashMap::new(),
        }
    }
}

pub fn classify_device(
    mac: Option<&str>,
    open_ports: &[u16],
    ssh_banner: Option<&str>,
    hostname: Option<&str>,
) -> (String, DeviceType, String) {
    let oui = mac.and_then(lookup_oui);
    let mut vendor = oui
        .as_ref()
        .map(|o| o.vendor.clone())
        .unwrap_or_else(|| "Unknown".into());
    let mut dtype = oui
        .as_ref()
        .map(|o| o.device_type)
        .unwrap_or(DeviceType::Unknown);
    let mut hint = String::new();

    if let Some(host) = hostname {
        let h = host.to_ascii_lowercase();
        if h.contains("raspberrypi") || h.contains("raspbian") {
            dtype = DeviceType::Sbc;
            hint = "Raspberry Pi".into();
        } else if h.contains("unifi") || h.contains("ubnt") || h.contains("edgerouter") {
            if vendor == "Unknown" {
                vendor = "Ubiquiti".into();
            }
            dtype = DeviceType::Router;
            hint = "Ubiquiti UniFi / EdgeOS".into();
        } else if h.contains("mikrotik") || h.contains("routeros") {
            if vendor == "Unknown" {
                vendor = "MikroTik".into();
            }
            dtype = DeviceType::Router;
            hint = "MikroTik RouterOS".into();
        } else if h.contains("proxmox") || h.starts_with("pve") {
            dtype = DeviceType::Hypervisor;
            hint = "Proxmox VE".into();
        } else if h.contains("synology") || h.contains("diskstation") {
            dtype = DeviceType::Nas;
            hint = "Synology DSM".into();
        } else if h.contains("qnap") {
            dtype = DeviceType::Nas;
            hint = "QNAP NAS".into();
        } else if h.contains("truenas") || h.contains("freenas") {
            dtype = DeviceType::Nas;
            hint = "TrueNAS".into();
        } else if h.contains("idrac") {
            dtype = DeviceType::Server;
            hint = "Dell iDRAC".into();
        } else if h.contains("ilo") {
            dtype = DeviceType::Server;
            hint = "HPE iLO".into();
        } else if h.contains("openwrt") {
            dtype = DeviceType::Router;
            hint = "OpenWrt".into();
        } else if h.contains("pfsense") {
            dtype = DeviceType::Firewall;
            hint = "Netgate pfSense".into();
        } else if h.contains("opnsense") {
            dtype = DeviceType::Firewall;
            hint = "OPNsense".into();
        }
    }

    if let Some(banner) = ssh_banner {
        let lower = banner.to_ascii_lowercase();
        if lower.contains("rosssh") {
            if vendor == "Unknown" {
                vendor = "MikroTik".into();
            }
            dtype = DeviceType::Router;
            hint = "MikroTik RouterOS".into();
        } else if lower.contains("cisco") {
            if vendor == "Unknown" {
                vendor = "Cisco".into();
            }
            dtype = DeviceType::Switch;
            hint = "Cisco IOS".into();
        } else if lower.contains("dropbear") {
            hint = "OpenWrt / Embedded Linux".into();
            if dtype == DeviceType::Unknown {
                dtype = DeviceType::Router;
            }
        } else if lower.contains("raspbian") || (vendor.contains("Raspberry Pi") && lower.contains("debian")) {
            dtype = DeviceType::Sbc;
            hint = "Raspberry Pi OS".into();
        } else if lower.contains("proxmox") {
            dtype = DeviceType::Hypervisor;
            hint = "Proxmox VE".into();
        } else if lower.contains("ubuntu") {
            hint = "Ubuntu Linux".into();
            if dtype == DeviceType::Unknown {
                dtype = DeviceType::Server;
            }
        } else if lower.contains("debian") {
            hint = "Debian Linux".into();
            if dtype == DeviceType::Unknown {
                dtype = DeviceType::Server;
            }
        } else if lower.contains("openssh") {
            hint = "OpenSSH host".into();
        }
    }

    if hint.is_empty() {
        if open_ports.contains(&8291) {
            if vendor == "Unknown" {
                vendor = "MikroTik".into();
            }
            dtype = DeviceType::Router;
            hint = "MikroTik RouterOS (WinBox)".into();
        } else if open_ports.contains(&3389) {
            if dtype == DeviceType::Unknown {
                dtype = DeviceType::Workstation;
            }
            hint = "Windows / RDP host".into();
        } else if open_ports.contains(&5900) {
            hint = "VNC host".into();
        } else if open_ports.contains(&22) && (open_ports.contains(&80) || open_ports.contains(&443)) {
            hint = "Managed SSH + Web device".into();
        } else if open_ports.contains(&22) {
            hint = "SSH device".into();
        } else if open_ports.contains(&23) {
            hint = "Telnet device".into();
        } else if open_ports.contains(&443) || open_ports.contains(&80) || open_ports.contains(&8080) {
            hint = "Web UI device".into();
        } else if mac.is_some() {
            hint = "ARP neighbor".into();
        }
    }

    (vendor, dtype, hint)
}

async fn grab_ssh_banner(addr: SocketAddr, timeout: Duration) -> Option<String> {
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    let mut buf = [0u8; 128];
    let n = tokio::time::timeout(Duration::from_millis(250), stream.read(&mut buf))
        .await
        .ok()?
        .ok()?;
    if n == 0 {
        return None;
    }
    let text = String::from_utf8_lossy(&buf[..n]);
    let line = text.lines().next()?.trim();
    if !line.starts_with("SSH-") {
        return None;
    }
    let sanitized: String = line
        .chars()
        .filter(|c| c.is_ascii() && !c.is_control())
        .take(96)
        .collect();
    (!sanitized.is_empty()).then_some(sanitized)
}

pub async fn resolve_hostname(ip: Ipv4Addr) -> Option<String> {
    let ip_str = ip.to_string();
    let res = tokio::time::timeout(
        Duration::from_millis(500),
        tokio::task::spawn_blocking(move || resolve_hostname_blocking(ip)),
    )
    .await
    .ok()?
    .ok()??;
    let name = res.trim().trim_end_matches('.').to_string();
    if name.is_empty() || name == ip_str {
        None
    } else {
        Some(name)
    }
}

#[cfg(windows)]
fn resolve_hostname_blocking(ip: Ipv4Addr) -> Option<String> {
    use std::ffi::CStr;
    use std::sync::Once;
    use windows_sys::Win32::Networking::WinSock::{
        getnameinfo, AF_INET, IN_ADDR, IN_ADDR_0, NI_NAMEREQD, SOCKADDR, SOCKADDR_IN,
    };
    static WSA_INIT: Once = Once::new();
    WSA_INIT.call_once(|| {
        let _ = UdpSocket::bind("127.0.0.1:0");
    });
    let mut sa = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: 0,
        sin_addr: IN_ADDR {
            S_un: IN_ADDR_0 {
                S_addr: u32::from_ne_bytes(ip.octets()),
            },
        },
        sin_zero: [0; 8],
    };
    let mut host = [0u8; 256];
    let status = unsafe {
        getnameinfo(
            (&mut sa as *mut SOCKADDR_IN).cast::<SOCKADDR>(),
            std::mem::size_of::<SOCKADDR_IN>() as i32,
            host.as_mut_ptr(),
            host.len() as u32,
            std::ptr::null_mut(),
            0,
            NI_NAMEREQD as i32,
        )
    };
    if status != 0 {
        return None;
    }
    let cstr = unsafe { CStr::from_ptr(host.as_ptr().cast()) };
    cstr.to_str().ok().map(str::to_string)
}

#[cfg(unix)]
fn resolve_hostname_blocking(ip: Ipv4Addr) -> Option<String> {
    use std::ffi::CStr;
    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sa.sin_family = libc::AF_INET as libc::sa_family_t;
    sa.sin_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes(ip.octets()),
    };
    let mut host = [0i8; 256];
    let status = unsafe {
        libc::getnameinfo(
            (&mut sa as *mut libc::sockaddr_in).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            host.as_mut_ptr().cast(),
            host.len() as libc::socklen_t,
            std::ptr::null_mut(),
            0,
            libc::NI_NAMEREQD,
        )
    };
    if status != 0 {
        return None;
    }
    let cstr = unsafe { CStr::from_ptr(host.as_ptr()) };
    cstr.to_str().ok().map(str::to_string)
}

#[cfg(not(any(windows, unix)))]
fn resolve_hostname_blocking(_ip: Ipv4Addr) -> Option<String> {
    None
}

#[cfg(windows)]
async fn send_arp(ip: Ipv4Addr) -> Option<(String, u32)> {
    if ip.is_loopback() {
        return None;
    }
    tokio::task::spawn_blocking(move || {
        use windows_sys::Win32::NetworkManagement::IpHelper::SendARP;
        let started = Instant::now();
        let mut mac_buf = [0u8; 6];
        let mut len: u32 = mac_buf.len() as u32;
        let ret = unsafe {
            SendARP(
                u32::from_ne_bytes(ip.octets()),
                0,
                mac_buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if ret != 0 || len != 6 {
            return None;
        }
        let elapsed = started.elapsed().as_millis() as u32;
        let raw = format!(
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            mac_buf[0], mac_buf[1], mac_buf[2], mac_buf[3], mac_buf[4], mac_buf[5]
        );
        normalize_mac(&raw).map(|mac| (mac, elapsed))
    })
    .await
    .ok()?
}

#[cfg(not(windows))]
async fn ping_once(ip: Ipv4Addr) -> Option<u32> {
    if ip.is_loopback() {
        return None;
    }
    let started = Instant::now();
    let mut cmd = tokio::process::Command::new("ping");
    cmd.arg("-c").arg("1").arg("-W").arg("1").arg(ip.to_string());
    cmd.kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_millis(600), cmd.output())
        .await
        .ok()?
        .ok()?;
    out.status.success().then(|| started.elapsed().as_millis() as u32)
}

pub async fn scan_network(
    targets: &[Ipv4Addr],
    ports: &[u16],
    timeout_ms: u64,
) -> Vec<DiscoveredHost> {
    let timeout = Duration::from_millis(timeout_ms.clamp(100, 5_000));
    let ports: Vec<u16> = if ports.is_empty() {
        DEFAULT_SCAN_PORTS.to_vec()
    } else {
        ports.to_vec()
    };
    let sem = Arc::new(Semaphore::new(64));
    let mut set = tokio::task::JoinSet::new();

    for &ip in targets {
        let sem = sem.clone();
        let ports = ports.clone();
        set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok()?;
            let mut open_ports = Vec::new();
            let mut refused = false;
            let mut min_latency: Option<u32> = None;

            let mut port_tasks = tokio::task::JoinSet::new();
            for port in ports {
                let addr = SocketAddr::V4(SocketAddrV4::new(ip, port));
                port_tasks.spawn(async move {
                    let started = Instant::now();
                    let res = tokio::time::timeout(timeout, TcpStream::connect(addr)).await;
                    let ms = started.elapsed().as_millis() as u32;
                    match res {
                        Ok(Ok(_)) => (port, true, false, Some(ms)),
                        Ok(Err(e)) => (
                            port,
                            false,
                            e.kind() == std::io::ErrorKind::ConnectionRefused,
                            Some(ms),
                        ),
                        Err(_) => (port, false, false, None),
                    }
                });
            }
            while let Some(res) = port_tasks.join_next().await {
                if let Ok((port, is_open, is_refused, latency)) = res {
                    if is_open {
                        open_ports.push(port);
                    }
                    if is_refused {
                        refused = true;
                    }
                    if (is_open || is_refused) && latency.is_some() {
                        let ms = latency.unwrap();
                        min_latency = Some(min_latency.map(|m| m.min(ms)).unwrap_or(ms));
                    }
                }
            }
            open_ports.sort_unstable();
            let ssh_banner = if open_ports.contains(&22) {
                grab_ssh_banner(SocketAddr::V4(SocketAddrV4::new(ip, 22)), timeout).await
            } else {
                None
            };
            Some((ip, open_ports, refused, min_latency, ssh_banner))
        });
    }

    let mut probed = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(Some(item)) = res {
            probed.push(item);
        }
    }

    let mut arp_macs: HashMap<Ipv4Addr, String> = HashMap::new();
    let mut arp_rtts: HashMap<Ipv4Addr, u32> = HashMap::new();

    #[cfg(windows)]
    {
        let arp_sem = Arc::new(Semaphore::new(32));
        let mut arp_tasks = tokio::task::JoinSet::new();
        for &(ip, _, _, _, _) in &probed {
            if ip.is_loopback() {
                continue;
            }
            let sem = arp_sem.clone();
            arp_tasks.spawn(async move {
                let _permit = sem.acquire_owned().await.ok()?;
                let (mac, rtt) = send_arp(ip).await?;
                Some((ip, mac, rtt))
            });
        }
        while let Some(res) = arp_tasks.join_next().await {
            if let Ok(Some((ip, mac, rtt))) = res {
                arp_macs.insert(ip, mac);
                arp_rtts.insert(ip, rtt);
            }
        }
    }

    #[cfg(not(windows))]
    {
        let ping_sem = Arc::new(Semaphore::new(32));
        let mut ping_tasks = tokio::task::JoinSet::new();
        for &(ip, ref open_ports, refused, _, _) in &probed {
            if ip.is_loopback() || !open_ports.is_empty() || refused {
                continue;
            }
            let sem = ping_sem.clone();
            ping_tasks.spawn(async move {
                let _permit = sem.acquire_owned().await.ok()?;
                let rtt = ping_once(ip).await?;
                Some((ip, rtt))
            });
        }
        while let Some(res) = ping_tasks.join_next().await {
            if let Ok(Some((ip, rtt))) = res {
                arp_rtts.insert(ip, rtt);
            }
        }
    }

    for (ip, mac) in read_arp_table().await {
        arp_macs.entry(ip).or_insert(mac);
    }

    let mut active = Vec::new();
    for (ip, open_ports, refused, latency_ms, ssh_banner) in probed {
        let mac = arp_macs.get(&ip).cloned();
        let latency = latency_ms.or_else(|| arp_rtts.get(&ip).copied());
        if open_ports.is_empty() && !refused && mac.is_none() && latency.is_none() {
            continue;
        }
        active.push((ip, open_ports, latency, ssh_banner, mac));
    }

    let dns_sem = Arc::new(Semaphore::new(32));
    let mut dns_tasks = tokio::task::JoinSet::new();
    for &(ip, _, _, _, _) in &active {
        let sem = dns_sem.clone();
        dns_tasks.spawn(async move {
            let _permit = sem.acquire_owned().await.ok()?;
            let name = resolve_hostname(ip).await?;
            Some((ip, name))
        });
    }
    let mut hostnames: HashMap<Ipv4Addr, String> = HashMap::new();
    while let Some(res) = dns_tasks.join_next().await {
        if let Ok(Some((ip, name))) = res {
            hostnames.insert(ip, name);
        }
    }

    let mut hosts = Vec::new();
    for (ip, open_ports, latency_ms, ssh_banner, mac) in active {
        let hostname = hostnames.get(&ip).cloned();
        let (vendor, device_type, device_hint) = classify_device(
            mac.as_deref(),
            &open_ports,
            ssh_banner.as_deref(),
            hostname.as_deref(),
        );
        hosts.push(DiscoveredHost {
            ip: ip.to_string(),
            hostname,
            mac,
            vendor,
            device_type,
            device_hint,
            open_ports,
            ssh_banner,
            latency_ms,
        });
    }
    hosts.sort_by_key(|h| h.ip.parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::UNSPECIFIED));
    hosts
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn oui_table_is_strictly_sorted_and_unique() {
        for pair in OUI_TABLE.windows(2) {
            assert!(
                pair[0].0 < pair[1].0,
                "OUI table not strictly sorted: {:02X?} >= {:02X?}",
                pair[0].0,
                pair[1].0
            );
        }
    }

    #[test]
    fn looks_up_known_ouis_and_locally_administered_macs() {
        let rpi = lookup_oui("dc-a6-32-67-f3-68").unwrap();
        assert_eq!(rpi.vendor, "Raspberry Pi");
        assert_eq!(rpi.device_type, DeviceType::Sbc);
        assert!(!rpi.locally_administered);

        let mt = lookup_oui("D4:CA:6D:01:02:03").unwrap();
        assert_eq!(mt.vendor, "MikroTik");
        assert_eq!(mt.device_type, DeviceType::Router);

        let jetson = lookup_oui("0:4:4b:5b:32:e7").unwrap();
        assert!(jetson.vendor.contains("NVIDIA"));

        let priv_mac = lookup_oui("7a:07:f2:d8:d4:73").unwrap();
        assert!(priv_mac.locally_administered);

        assert!(normalize_mac("ff:ff:ff:ff:ff:ff").is_none());
        assert!(normalize_mac("00:00:00:00:00:00").is_none());
        assert!(normalize_mac("01:00:5e:00:00:01").is_none());
    }

    #[test]
    fn parses_cidr_ranges_and_enforces_cap() {
        let c = parse_ip_targets("192.168.1.0/30").unwrap();
        assert_eq!(
            c,
            vec![
                Ipv4Addr::new(192, 168, 1, 1),
                Ipv4Addr::new(192, 168, 1, 2)
            ]
        );
        let r = parse_ip_targets("10.0.0.10-12, 10.0.0.10").unwrap();
        assert_eq!(r.len(), 3);
        let full = parse_ip_targets("10.0.0.1-10.0.0.3").unwrap();
        assert_eq!(full.len(), 3);
        assert!(parse_ip_targets("10.0.0.0/16").is_err());
        assert!(parse_ip_targets("").is_err());
        assert!(parse_ip_targets("10.0.0.5-2").is_err());
    }

    #[test]
    fn parses_windows_linux_and_macos_arp_tables() {
        let win = r#"
Interface: 192.168.2.141 --- 0x6
  Internet Address      Physical Address      Type
  192.168.2.1           44-f7-70-b2-2a-bc     dynamic
  192.168.2.3           dc-a6-32-67-f3-68     dynamic
  224.0.0.22            01-00-5e-00-00-16     static
"#;
        let parsed = parse_arp_table(win);
        assert_eq!(
            parsed.get(&Ipv4Addr::new(192, 168, 2, 3)).map(String::as_str),
            Some("DC:A6:32:67:F3:68")
        );
        assert!(!parsed.contains_key(&Ipv4Addr::new(224, 0, 0, 22)));

        let linux = r#"
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.50     0x1         0x2         b8:27:eb:11:22:33     *        eth0
192.168.1.51     0x1         0x0         00:00:00:00:00:00     *        eth0
"#;
        let l = parse_arp_table(linux);
        assert_eq!(
            l.get(&Ipv4Addr::new(192, 168, 1, 50)).map(String::as_str),
            Some("B8:27:EB:11:22:33")
        );
        assert_eq!(l.len(), 1);

        let mac = "? (192.168.1.1) at 0:c:42:aa:bb:cc on en0 ifscope [ethernet]\n? (192.168.1.9) at (incomplete) on en0";
        let m = parse_arp_table(mac);
        assert_eq!(
            m.get(&Ipv4Addr::new(192, 168, 1, 1)).map(String::as_str),
            Some("00:0C:42:AA:BB:CC")
        );
        assert_eq!(m.len(), 1);
    }

    #[test]
    fn classifies_devices_from_oui_banner_and_ports() {
        let (v, t, h) = classify_device(
            Some("DC:A6:32:00:00:01"),
            &[22],
            Some("SSH-2.0-OpenSSH_8.4p1 Debian-5"),
            None,
        );
        assert_eq!(v, "Raspberry Pi");
        assert_eq!(t, DeviceType::Sbc);
        assert_eq!(h, "Raspberry Pi OS");

        let (v2, t2, h2) = classify_device(None, &[22, 8291], Some("SSH-2.0-ROSSSH"), None);
        assert_eq!(v2, "MikroTik");
        assert_eq!(t2, DeviceType::Router);
        assert!(h2.contains("RouterOS"));

        let (_, t3, h3) = classify_device(None, &[443], None, Some("pve-01.lan"));
        assert_eq!(t3, DeviceType::Hypervisor);
        assert_eq!(h3, "Proxmox VE");
    }

    #[test]
    fn full_ieee_oui_database_covers_mal_mam_and_mas() {
        assert!(oui_database_len() > 40_000, "got {}", oui_database_len());
        let mas = lookup_oui("40:D8:55:0D:70:01").expect("MA-S entry");
        assert_eq!(mas.vendor, "Avant Technologies");
        let mal = lookup_oui("00:50:56:AA:BB:CC").expect("MA-L entry");
        assert!(mal.vendor.contains("VMware"));
    }

    #[tokio::test]
    async fn scans_loopback_listener_and_detects_open_port() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let results = scan_network(&[Ipv4Addr::LOCALHOST], &[port], 300).await;
        let hit = results.iter().find(|h| h.ip == "127.0.0.1").unwrap();
        assert!(hit.open_ports.contains(&port));
        let _ = resolve_hostname(Ipv4Addr::LOCALHOST).await;
    }
}
