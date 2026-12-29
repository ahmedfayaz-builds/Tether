use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceCategory {
    Router,
    Switch,
    Firewall,
    ServerBmc,
    Nas,
    Sbc,
    Hypervisor,
    Camera,
    Voip,
    Printer,
    Ap,
}

impl DeviceCategory {
    pub const ALL: [DeviceCategory; 11] = [
        Self::Router,
        Self::Switch,
        Self::Firewall,
        Self::Ap,
        Self::Sbc,
        Self::ServerBmc,
        Self::Nas,
        Self::Hypervisor,
        Self::Camera,
        Self::Voip,
        Self::Printer,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Router => "Router",
            Self::Switch => "Switch",
            Self::Firewall => "Firewall",
            Self::ServerBmc => "Server / BMC",
            Self::Nas => "NAS",
            Self::Sbc => "SBC / Linux",
            Self::Hypervisor => "Hypervisor",
            Self::Camera => "Camera",
            Self::Voip => "VoIP / UPS",
            Self::Printer => "Printer",
            Self::Ap => "Access Point",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "router" | "routers" => Some(Self::Router),
            "switch" | "switches" => Some(Self::Switch),
            "firewall" | "fw" | "security" => Some(Self::Firewall),
            "server" | "bmc" | "ipmi" | "serverbmc" | "server-bmc" | "server / bmc" => {
                Some(Self::ServerBmc)
            }
            "nas" | "storage" => Some(Self::Nas),
            "sbc" | "linux" | "embedded" | "pi" => Some(Self::Sbc),
            "hypervisor" | "vm" | "virt" => Some(Self::Hypervisor),
            "camera" | "cam" | "nvr" | "cctv" => Some(Self::Camera),
            "voip" | "phone" | "sip" | "ups" => Some(Self::Voip),
            "printer" | "print" => Some(Self::Printer),
            "ap" | "wifi" | "wireless" | "access-point" | "access point" => Some(Self::Ap),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefaultCredential {
    pub id: &'static str,
    pub brand: &'static str,
    pub model: &'static str,
    pub category: DeviceCategory,
    pub protocol: &'static str,
    pub port: u16,
    pub username: &'static str,
    pub password: &'static str,
    pub notes: &'static str,
}

impl DefaultCredential {
    pub fn password_display(&self) -> &'static str {
        if self.password.is_empty() {
            "(blank)"
        } else {
            self.password
        }
    }

    pub fn display_title(&self) -> String {
        format!("{} {}", self.brand, self.model)
    }
}

pub const DEFAULT_CREDENTIALS: &[DefaultCredential] = &[
    // Routers, Switches, Firewalls & Access Points
    DefaultCredential {
        id: "mikrotik-routeros",
        brand: "MikroTik",
        model: "RouterOS (hEX / RB / CCR / CRS)",
        category: DeviceCategory::Router,
        protocol: "ssh",
        port: 22,
        username: "admin",
        password: "",
        notes: "Blank password on older firmware; check device sticker on v7+.",
    },
    DefaultCredential {
        id: "ubiquiti-unifi",
        brand: "Ubiquiti",
        model: "UniFi (AP / Switch / Gateway)",
        category: DeviceCategory::Ap,
        protocol: "ssh",
        port: 22,
        username: "ubnt",
        password: "ubnt",
        notes: "Before adoption. Adopted devices use controller SSH credentials.",
    },
    DefaultCredential {
        id: "ubiquiti-edgerouter",
        brand: "Ubiquiti",
        model: "EdgeRouter / EdgeMAX",
        category: DeviceCategory::Router,
        protocol: "ssh",
        port: 22,
        username: "ubnt",
        password: "ubnt",
        notes: "EdgeOS default CLI & Web UI login.",
    },
    DefaultCredential {
        id: "ubiquiti-airos",
        brand: "Ubiquiti",
        model: "airOS / NanoStation / LiteBeam",
        category: DeviceCategory::Ap,
        protocol: "ssh",
        port: 22,
        username: "ubnt",
        password: "ubnt",
        notes: "airMAX default login.",
    },
    DefaultCredential {
        id: "cisco-ios",
        brand: "Cisco",
        model: "IOS / Catalyst / ISR",
        category: DeviceCategory::Switch,
        protocol: "ssh",
        port: 22,
        username: "cisco",
        password: "cisco",
        notes: "Enable secret often unset or 'cisco' on lab hardware.",
    },
    DefaultCredential {
        id: "cisco-smb",
        brand: "Cisco",
        model: "Small Business (SG / CBS / RV)",
        category: DeviceCategory::Switch,
        protocol: "ssh",
        port: 22,
        username: "cisco",
        password: "cisco",
        notes: "Prompts to change password on first login.",
    },
    DefaultCredential {
        id: "juniper-junos",
        brand: "Juniper",
        model: "Junos (EX / QFX / SRX)",
        category: DeviceCategory::Router,
        protocol: "ssh",
        port: 22,
        username: "root",
        password: "",
        notes: "Factory console/SSH uses blank root password before commit.",
    },
    DefaultCredential {
        id: "fortinet-fortigate",
        brand: "Fortinet",
        model: "FortiGate / FortiOS",
        category: DeviceCategory::Firewall,
        protocol: "ssh",
        port: 22,
        username: "admin",
        password: "",
        notes: "No password initially; forces change on first login.",
    },
    DefaultCredential {
        id: "paloalto-panos",
        brand: "Palo Alto",
        model: "PAN-OS Firewall",
        category: DeviceCategory::Firewall,
        protocol: "ssh",
        port: 22,
        username: "admin",
        password: "admin",
        notes: "Management interface default.",
    },
    DefaultCredential {
        id: "pfsense",
        brand: "Netgate",
        model: "pfSense",
        category: DeviceCategory::Firewall,
        protocol: "ssh",
        port: 22,
        username: "admin",
        password: "pfsense",
        notes: "SSH disabled by default; enable in System > Advanced.",
    },
    DefaultCredential {
        id: "opnsense",
        brand: "Deciso",
        model: "OPNsense",
        category: DeviceCategory::Firewall,
        protocol: "ssh",
        port: 22,
        username: "root",
        password: "opnsense",
        notes: "Console/SSH default on fresh install.",
    },
    DefaultCredential {
        id: "openwrt",
        brand: "OpenWrt",
        model: "OpenWrt Router",
        category: DeviceCategory::Router,
        protocol: "ssh",
        port: 22,
        username: "root",
        password: "",
        notes: "Dropbear SSH with blank password until set.",
    },
    DefaultCredential {
        id: "ddwrt",
        brand: "DD-WRT",
        model: "DD-WRT Firmware",
        category: DeviceCategory::Router,
        protocol: "ssh",
        port: 22,
        username: "root",
        password: "admin",
        notes: "SSH uses 'root' with Web UI password.",
    },
    DefaultCredential {
        id: "glinet",
        brand: "GL.iNet",
        model: "Travel Router (OpenWrt)",
        category: DeviceCategory::Router,
        protocol: "ssh",
        port: 22,
        username: "root",
        password: "goodlife",
        notes: "Newer models require setting password in Web UI first.",
    },
    DefaultCredential {
        id: "tplink-omada",
        brand: "TP-Link",
        model: "Omada / JetStream / Archer",
        category: DeviceCategory::Switch,
        protocol: "ssh",
        port: 22,
        username: "admin",
        password: "admin",
        notes: "Common default for EAP, JetStream, and Archer devices.",
    },
    DefaultCredential {
        id: "netgear-default",
        brand: "Netgear",
        model: "Router / Smart Switch",
        category: DeviceCategory::Router,
        protocol: "http",
        port: 80,
        username: "admin",
        password: "password",
        notes: "ProSAFE switches sometimes use blank password.",
    },
    DefaultCredential {
        id: "asuswrt",
        brand: "ASUS",
        model: "ASUSWRT / Merlin",
        category: DeviceCategory::Router,
        protocol: "ssh",
        port: 22,
        username: "admin",
        password: "admin",
        notes: "Enable SSH in Administration > System.",
    },
    DefaultCredential {
        id: "dlink-default",
        brand: "D-Link",
        model: "DIR / DGS Switch & Router",
        category: DeviceCategory::Switch,
        protocol: "telnet",
        port: 23,
        username: "admin",
        password: "",
        notes: "Older D-Link hardware uses blank password; some use 'admin'.",
    },
    DefaultCredential {
        id: "linksys-default",
        brand: "Linksys",
        model: "WRT / EA / Velop",
        category: DeviceCategory::Router,
        protocol: "http",
        port: 80,
        username: "admin",
        password: "admin",
        notes: "Legacy Web UI default.",
    },
    DefaultCredential {
        id: "aruba-default",
        brand: "Aruba",
        model: "ArubaOS / Instant AP / CX",
        category: DeviceCategory::Ap,
        protocol: "ssh",
        port: 22,
        username: "admin",
        password: "admin",
        notes: "Instant APs often use serial number on newer firmware.",
    },
    DefaultCredential {
        id: "zyxel-default",
        brand: "Zyxel",
        model: "USG / GS / VMG",
        category: DeviceCategory::Firewall,
        protocol: "ssh",
        port: 22,
        username: "admin",
        password: "1234",
        notes: "Some VMG gateways use unique sticker password.",
    },
    DefaultCredential {
        id: "sonicwall-default",
        brand: "SonicWall",
        model: "TZ / NSa Firewall",
        category: DeviceCategory::Firewall,
        protocol: "ssh",
        port: 22,
        username: "admin",
        password: "password",
        notes: "HTTPS management default matches SSH.",
    },
    DefaultCredential {
        id: "draytek-default",
        brand: "DrayTek",
        model: "Vigor Router",
        category: DeviceCategory::Router,
        protocol: "ssh",
        port: 22,
        username: "admin",
        password: "admin",
        notes: "Factory Vigor Web/SSH login.",
    },
    DefaultCredential {
        id: "huawei-vrp",
        brand: "Huawei",
        model: "VRP / CloudEngine / AR",
        category: DeviceCategory::Switch,
        protocol: "ssh",
        port: 22,
        username: "admin",
        password: "admin@huawei.com",
        notes: "Older models use 'Admin@huawei' or 'admin123'.",
    },
    DefaultCredential {
        id: "ruckus-default",
        brand: "Ruckus",
        model: "Unleashed / ZoneFlex / ICX",
        category: DeviceCategory::Ap,
        protocol: "ssh",
        port: 22,
        username: "super",
        password: "sp-admin",
        notes: "ICX switches use super/sp-admin or admin/sp-admin.",
    },
    // SBC & Embedded Linux
    DefaultCredential {
        id: "raspberry-pi",
        brand: "Raspberry Pi",
        model: "Raspberry Pi OS (Legacy)",
        category: DeviceCategory::Sbc,
        protocol: "ssh",
        port: 22,
        username: "pi",
        password: "raspberry",
        notes: "Bullseye+ requires custom user via Raspberry Pi Imager.",
    },
    DefaultCredential {
        id: "dietpi",
        brand: "DietPi",
        model: "DietPi SBC Image",
        category: DeviceCategory::Sbc,
        protocol: "ssh",
        port: 22,
        username: "root",
        password: "dietpi",
        notes: "Alternate user 'dietpi' uses password 'dietpi'.",
    },
    DefaultCredential {
        id: "armbian",
        brand: "Armbian",
        model: "Armbian Linux",
        category: DeviceCategory::Sbc,
        protocol: "ssh",
        port: 22,
        username: "root",
        password: "1234",
        notes: "Forces password change on initial login.",
    },
    DefaultCredential {
        id: "beaglebone",
        brand: "BeagleBoard",
        model: "BeagleBone Debian",
        category: DeviceCategory::Sbc,
        protocol: "ssh",
        port: 22,
        username: "debian",
        password: "temppwd",
        notes: "Default Debian image user.",
    },
    DefaultCredential {
        id: "orangepi",
        brand: "Orange Pi",
        model: "Orange Pi OS / Ubuntu",
        category: DeviceCategory::Sbc,
        protocol: "ssh",
        port: 22,
        username: "orangepi",
        password: "orangepi",
        notes: "Root password is also 'orangepi'.",
    },
    DefaultCredential {
        id: "nvidia-jetson",
        brand: "NVIDIA",
        model: "Jetson Nano / Orin (JetPack)",
        category: DeviceCategory::Sbc,
        protocol: "ssh",
        port: 22,
        username: "nvidia",
        password: "nvidia",
        notes: "Older L4T images also used ubuntu/ubuntu.",
    },
    DefaultCredential {
        id: "home-assistant-os",
        brand: "Home Assistant",
        model: "HAOS / SSH Add-on",
        category: DeviceCategory::Sbc,
        protocol: "ssh",
        port: 22,
        username: "root",
        password: "",
        notes: "Console uses root with no password; SSH add-on needs key/pw.",
    },
    DefaultCredential {
        id: "kali-linux",
        brand: "Kali",
        model: "Kali Linux VM / Live",
        category: DeviceCategory::Sbc,
        protocol: "ssh",
        port: 22,
        username: "kali",
        password: "kali",
        notes: "Pre-2020 releases used root/toor.",
    },
    DefaultCredential {
        id: "ubuntu-server",
        brand: "Ubuntu",
        model: "Ubuntu Image / Raspberry Pi",
        category: DeviceCategory::Sbc,
        protocol: "ssh",
        port: 22,
        username: "ubuntu",
        password: "ubuntu",
        notes: "Forces password change on first login.",
    },
    DefaultCredential {
        id: "alpine-linux",
        brand: "Alpine",
        model: "Alpine Linux Console",
        category: DeviceCategory::Sbc,
        protocol: "ssh",
        port: 22,
        username: "root",
        password: "",
        notes: "No password on fresh install console.",
    },
    // Server & BMC / IPMI
    DefaultCredential {
        id: "dell-idrac",
        brand: "Dell",
        model: "iDRAC 6/7/8/9",
        category: DeviceCategory::ServerBmc,
        protocol: "ssh",
        port: 22,
        username: "root",
        password: "calvin",
        notes: "Newer iDRAC9 ships with unique password on pull-out tag.",
    },
    DefaultCredential {
        id: "hpe-ilo",
        brand: "HPE",
        model: "iLO 4/5/6",
        category: DeviceCategory::ServerBmc,
        protocol: "ssh",
        port: 22,
        username: "Administrator",
        password: "",
        notes: "Factory password is printed on the chassis pull-out tag.",
    },
    DefaultCredential {
        id: "supermicro-ipmi",
        brand: "Supermicro",
        model: "IPMI / BMC",
        category: DeviceCategory::ServerBmc,
        protocol: "ssh",
        port: 22,
        username: "ADMIN",
        password: "ADMIN",
        notes: "Case-sensitive. Newer boards use unique sticker password.",
    },
    DefaultCredential {
        id: "lenovo-xclarity",
        brand: "Lenovo",
        model: "XClarity / IMM",
        category: DeviceCategory::ServerBmc,
        protocol: "ssh",
        port: 22,
        username: "USERID",
        password: "PASSW0RD",
        notes: "Zero '0' in PASSW0RD; uppercase USERID.",
    },
    DefaultCredential {
        id: "cisco-cimc",
        brand: "Cisco",
        model: "UCS CIMC",
        category: DeviceCategory::ServerBmc,
        protocol: "ssh",
        port: 22,
        username: "admin",
        password: "password",
        notes: "Default UCS C-Series BMC login.",
    },
    DefaultCredential {
        id: "openbmc",
        brand: "OpenBMC",
        model: "OpenBMC Baseboard",
        category: DeviceCategory::ServerBmc,
        protocol: "ssh",
        port: 22,
        username: "root",
        password: "0penBmc",
        notes: "Zero '0' in 0penBmc.",
    },
    // NAS & Storage
    DefaultCredential {
        id: "synology-dsm",
        brand: "Synology",
        model: "DiskStation DSM",
        category: DeviceCategory::Nas,
        protocol: "ssh",
        port: 22,
        username: "admin",
        password: "",
        notes: "SSH disabled by default; uses DSM admin password once set.",
    },
    DefaultCredential {
        id: "qnap-qts",
        brand: "QNAP",
        model: "QTS / QuTS hero",
        category: DeviceCategory::Nas,
        protocol: "ssh",
        port: 22,
        username: "admin",
        password: "admin",
        notes: "QTS 4.4.2+ uses first-MAC address without colons.",
    },
    DefaultCredential {
        id: "truenas",
        brand: "TrueNAS",
        model: "TrueNAS CORE / SCALE",
        category: DeviceCategory::Nas,
        protocol: "ssh",
        port: 22,
        username: "root",
        password: "",
        notes: "SCALE defaults to 'truenas_admin' set during install.",
    },
    DefaultCredential {
        id: "wd-mycloud",
        brand: "Western Digital",
        model: "My Cloud NAS",
        category: DeviceCategory::Nas,
        protocol: "ssh",
        port: 22,
        username: "sshd",
        password: "welc0me",
        notes: "Zero '0' in welc0me; enable SSH in dashboard.",
    },
    // Hypervisors
    DefaultCredential {
        id: "proxmox-ve",
        brand: "Proxmox",
        model: "Proxmox VE / PBS",
        category: DeviceCategory::Hypervisor,
        protocol: "ssh",
        port: 22,
        username: "root",
        password: "",
        notes: "Password is set during ISO installation (PAM realm).",
    },
    DefaultCredential {
        id: "vmware-esxi",
        brand: "VMware",
        model: "ESXi Host",
        category: DeviceCategory::Hypervisor,
        protocol: "ssh",
        port: 22,
        username: "root",
        password: "",
        notes: "Enable SSH service in DCUI or vSphere Host Client.",
    },
    DefaultCredential {
        id: "xcpng",
        brand: "XCP-ng",
        model: "XCP-ng / XenServer",
        category: DeviceCategory::Hypervisor,
        protocol: "ssh",
        port: 22,
        username: "root",
        password: "",
        notes: "Password is set during host installation.",
    },
    // Cameras, VoIP & UPS
    DefaultCredential {
        id: "hikvision-cam",
        brand: "Hikvision",
        model: "IP Camera / NVR",
        category: DeviceCategory::Camera,
        protocol: "http",
        port: 80,
        username: "admin",
        password: "12345",
        notes: "Legacy firmware default; newer cameras require activation.",
    },
    DefaultCredential {
        id: "dahua-cam",
        brand: "Dahua",
        model: "IP Camera / NVR",
        category: DeviceCategory::Camera,
        protocol: "http",
        port: 80,
        username: "admin",
        password: "admin",
        notes: "Legacy default before initialization wizard.",
    },
    DefaultCredential {
        id: "axis-cam",
        brand: "Axis",
        model: "IP Camera (AXIS OS)",
        category: DeviceCategory::Camera,
        protocol: "http",
        port: 80,
        username: "root",
        password: "pass",
        notes: "Legacy models only; newer models prompt on first visit.",
    },
    DefaultCredential {
        id: "amcrest-cam",
        brand: "Amcrest",
        model: "IP Camera / NVR",
        category: DeviceCategory::Camera,
        protocol: "http",
        port: 80,
        username: "admin",
        password: "admin",
        notes: "Prompts to change password on first login.",
    },
    DefaultCredential {
        id: "grandstream-voip",
        brand: "Grandstream",
        model: "GXP / GRP / UCM VoIP",
        category: DeviceCategory::Voip,
        protocol: "ssh",
        port: 22,
        username: "admin",
        password: "admin",
        notes: "User panel default may be 123/123.",
    },
    DefaultCredential {
        id: "yealink-voip",
        brand: "Yealink",
        model: "SIP-T / W Series Phone",
        category: DeviceCategory::Voip,
        protocol: "http",
        port: 80,
        username: "admin",
        password: "admin",
        notes: "Standard Yealink Web UI default.",
    },
    DefaultCredential {
        id: "polycom-voip",
        brand: "Polycom",
        model: "VVX / SoundPoint IP",
        category: DeviceCategory::Voip,
        protocol: "http",
        port: 80,
        username: "Polycom",
        password: "456",
        notes: "User login default is 123.",
    },
    DefaultCredential {
        id: "apc-ups",
        brand: "APC",
        model: "UPS Network Mgmt Card",
        category: DeviceCategory::Voip,
        protocol: "ssh",
        port: 22,
        username: "apc",
        password: "apc",
        notes: "Also works for Telnet/HTTP on AP9630/AP9640 cards.",
    },
    // Printers
    DefaultCredential {
        id: "brother-printer",
        brand: "Brother",
        model: "Network Printer Web UI",
        category: DeviceCategory::Printer,
        protocol: "http",
        port: 80,
        username: "admin",
        password: "access",
        notes: "Newer models use 'initpass' or password on rear sticker.",
    },
];

pub fn all_credentials() -> &'static [DefaultCredential] {
    DEFAULT_CREDENTIALS
}

pub fn find_by_id(id: &str) -> Option<&'static DefaultCredential> {
    DEFAULT_CREDENTIALS.iter().find(|c| c.id == id)
}

pub fn search_credentials(
    query: &str,
    category: Option<DeviceCategory>,
) -> Vec<&'static DefaultCredential> {
    let tokens: Vec<String> = query
        .split_whitespace()
        .map(|t| t.to_ascii_lowercase())
        .collect();
    DEFAULT_CREDENTIALS
        .iter()
        .filter(|cred| category.map(|c| c == cred.category).unwrap_or(true))
        .filter(|cred| {
            if tokens.is_empty() {
                return true;
            }
            let hay = format!(
                "{} {} {} {} {} {} {}",
                cred.id,
                cred.brand,
                cred.model,
                cred.category.label(),
                cred.protocol,
                cred.username,
                cred.notes
            )
            .to_ascii_lowercase();
            tokens.iter().all(|tok| hay.contains(tok))
        })
        .collect()
}

pub fn suggest_for_device(vendor: &str, hint: &str) -> Vec<&'static DefaultCredential> {
    let hay = format!("{vendor} {hint}").to_ascii_lowercase();
    let keyword_map: &[(&[&str], &[&str])] = &[
        (&["mikrotik", "routeros", "rosssh"], &["mikrotik"]),
        (&["ubiquiti", "unifi", "ubnt", "edgerouter", "airos"], &["ubiquiti"]),
        (&["cisco"], &["cisco"]),
        (&["raspberry pi", "raspbian"], &["raspberry pi", "ubuntu", "dietpi"]),
        (&["dell", "idrac"], &["dell"]),
        (&["hpe", "hewlett", "ilo", "proliant"], &["hpe", "aruba"]),
        (&["supermicro", "ipmi"], &["supermicro"]),
        (&["lenovo", "xclarity"], &["lenovo"]),
        (&["synology", "diskstation"], &["synology"]),
        (&["qnap"], &["qnap"]),
        (&["western digital", "my cloud"], &["western digital"]),
        (&["fortinet", "fortigate"], &["fortinet"]),
        (&["juniper", "junos"], &["juniper"]),
        (&["palo alto", "pan-os"], &["palo alto"]),
        (&["netgate", "pfsense"], &["netgate"]),
        (&["opnsense", "deciso"], &["deciso"]),
        (&["openwrt", "dropbear"], &["openwrt"]),
        (&["dd-wrt"], &["dd-wrt"]),
        (&["gl.inet", "glinet"], &["gl.inet"]),
        (&["tp-link", "tplink", "omada"], &["tp-link"]),
        (&["netgear"], &["netgear"]),
        (&["asus"], &["asus"]),
        (&["d-link", "dlink"], &["d-link"]),
        (&["linksys"], &["linksys"]),
        (&["aruba"], &["aruba"]),
        (&["zyxel"], &["zyxel"]),
        (&["sonicwall"], &["sonicwall"]),
        (&["draytek"], &["draytek"]),
        (&["huawei"], &["huawei"]),
        (&["ruckus"], &["ruckus"]),
        (&["proxmox"], &["proxmox"]),
        (&["vmware", "esxi"], &["vmware"]),
        (&["xen", "xcp-ng"], &["xcp-ng"]),
        (&["hikvision"], &["hikvision"]),
        (&["dahua"], &["dahua"]),
        (&["axis"], &["axis"]),
        (&["amcrest"], &["amcrest"]),
        (&["grandstream"], &["grandstream"]),
        (&["yealink"], &["yealink"]),
        (&["polycom"], &["polycom"]),
        (&["apc", "schneider"], &["apc"]),
        (&["nvidia", "jetson"], &["nvidia"]),
        (&["orange pi", "orangepi"], &["orange pi"]),
        (&["beagle"], &["beagleboard"]),
        (&["brother"], &["brother"]),
        (&["truenas", "freenas"], &["truenas"]),
    ];

    let mut matched: Vec<&'static DefaultCredential> = Vec::new();
    for (needles, brands) in keyword_map {
        if needles.iter().any(|n| hay.contains(n)) {
            for cred in DEFAULT_CREDENTIALS {
                let brand_lc = cred.brand.to_ascii_lowercase();
                if brands.iter().any(|b| brand_lc == *b) && !matched.iter().any(|m| m.id == cred.id)
                {
                    matched.push(cred);
                }
            }
        }
    }
    matched
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn credential_ids_are_unique_and_non_empty() {
        let mut seen = HashSet::new();
        assert!(DEFAULT_CREDENTIALS.len() >= 45);
        for cred in DEFAULT_CREDENTIALS {
            assert!(!cred.id.is_empty());
            assert!(seen.insert(cred.id), "duplicate id: {}", cred.id);
            assert!(!cred.brand.is_empty());
            assert!(!cred.model.is_empty());
            assert!(!cred.username.is_empty());
            assert!(cred.port > 0);
        }
    }

    #[test]
    fn searches_by_query_and_category() {
        let mt = search_credentials("mikrotik", Some(DeviceCategory::Router));
        assert_eq!(mt.len(), 1);
        assert_eq!(mt[0].username, "admin");
        assert_eq!(mt[0].password_display(), "(blank)");

        let cams = search_credentials("", Some(DeviceCategory::Camera));
        assert!(cams.len() >= 3);
        assert!(cams.iter().all(|c| c.category == DeviceCategory::Camera));

        let multi = search_credentials("dell idrac", None);
        assert_eq!(multi.len(), 1);
        assert_eq!(multi[0].password, "calvin");
    }

    #[test]
    fn suggests_credentials_for_vendor_and_hint() {
        let pi = suggest_for_device("Raspberry Pi Trading", "");
        assert!(pi.iter().any(|c| c.id == "raspberry-pi"));

        let mt = suggest_for_device("Unknown", "MikroTik RouterOS");
        assert!(mt.iter().any(|c| c.id == "mikrotik-routeros"));

        let empty = suggest_for_device("Unrecognized Vendor XYZ", "");
        assert!(empty.is_empty());
    }
}
