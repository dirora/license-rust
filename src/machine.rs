use crate::Error;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::process::Command;

fn run(cmd: &str, args: &[&str]) -> Option<String> {
    Command::new(cmd).args(args).output().ok().map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
}

fn after<'a>(text: &'a str, marker: &str) -> Option<&'a str> {
    text.lines().find(|l| l.contains(marker)).map(|l| l.trim())
}

fn read(p: &str) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

fn machine_id() -> Option<String> {
    if cfg!(target_os = "windows") {
        let out = run("reg", &["query", r"HKLM\SOFTWARE\Microsoft\Cryptography", "/v", "MachineGuid"])?;
        return after(&out, "MachineGuid")?.split_whitespace().last().map(String::from);
    }
    if cfg!(target_os = "macos") {
        let out = run("ioreg", &["-rd1", "-c", "IOPlatformExpertDevice"])?;
        let line = after(&out, "IOPlatformUUID")?;
        return line.rsplit('"').nth(1).map(String::from);
    }
    ["/etc/machine-id", "/var/lib/dbus/machine-id"]
        .iter()
        .map(|p| read(p).trim().to_string())
        .find(|s| !s.is_empty())
}

/// Salted SHA-256 of one hardware value (the raw value never leaves the machine).
pub fn hash_component(salt: &str, name: &str, value: &str) -> String {
    let v = value.trim().to_lowercase();
    let input = if name.is_empty() { format!("{salt}:{v}") } else { format!("{salt}:{name}:{v}") };
    hex::encode(Sha256::digest(input))
}

/// SHA-256 of the OS machine id salted with `salt`: 64 hex characters.
pub fn machine_fingerprint(salt: &str) -> Result<String, Error> {
    let id = machine_id().ok_or_else(|| Error::Config("machine id not found".into()))?;
    Ok(hash_component(salt, "", &id))
}

const VM_MARKERS: &[&str] = &[
    "vmware", "virtualbox", "kvm", "qemu", "xen", "hyper-v", "virtual machine",
    "parallels", "bochs", "bhyve", "google compute engine", "amazon ec2", "openstack",
];

pub fn looks_virtual(s: &str) -> bool {
    let l = s.to_lowercase();
    VM_MARKERS.iter().any(|m| l.contains(m))
}

/// Whether this machine is a virtual machine or a container.
pub fn is_virtual() -> bool {
    if cfg!(target_os = "linux") {
        if ["/sys/class/dmi/id/product_name", "/sys/class/dmi/id/sys_vendor", "/sys/class/dmi/id/board_vendor"]
            .iter()
            .any(|f| looks_virtual(&read(f)))
        {
            return true;
        }
        if std::path::Path::new("/.dockerenv").exists() {
            return true;
        }
        let cg = read("/proc/1/cgroup");
        return ["docker", "kubepods", "containerd", "lxc"].iter().any(|w| cg.contains(w));
    }
    if cfg!(target_os = "macos") {
        return run("sysctl", &["-n", "kern.hv_vmm_present"]).is_some_and(|s| s.trim() == "1");
    }
    if cfg!(target_os = "windows") {
        return ["SystemProductName", "SystemManufacturer"].iter().any(|v| {
            run("reg", &["query", r"HKLM\HARDWARE\DESCRIPTION\System\BIOS", "/v", v]).is_some_and(|s| looks_virtual(&s))
        });
    }
    false
}

fn primary_mac() -> String {
    if !cfg!(target_os = "linux") {
        return String::new();
    }
    let Ok(rd) = std::fs::read_dir("/sys/class/net") else { return String::new() };
    let mut names: Vec<String> = rd.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    for n in names {
        if n == "lo" || ["docker", "veth", "br-", "virbr"].iter().any(|p| n.starts_with(p)) {
            continue;
        }
        let mac = read(&format!("/sys/class/net/{n}/address")).trim().to_string();
        if !mac.is_empty() && mac != "00:00:00:00:00:00" {
            return mac;
        }
    }
    String::new()
}

fn cpu_model() -> String {
    if cfg!(target_os = "linux") {
        return read("/proc/cpuinfo")
            .lines()
            .find(|l| (l.starts_with("model name") || l.starts_with("Hardware")) && l.contains(':'))
            .map(|l| l.split_once(':').unwrap().1.trim().to_string())
            .unwrap_or_default();
    }
    if cfg!(target_os = "macos") {
        return run("sysctl", &["-n", "machdep.cpu.brand_string"]).unwrap_or_default().trim().to_string();
    }
    if cfg!(target_os = "windows") {
        if let Some(out) = run("reg", &["query", r"HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0", "/v", "ProcessorNameString"]) {
            if let Some(l) = after(&out, "REG_SZ") {
                return l.split_once("REG_SZ").map(|(_, v)| v.trim().to_string()).unwrap_or_default();
            }
        }
    }
    String::new()
}

/// What the app tells the shop: salted hashes of hardware components and the VM flag.
#[derive(Debug, Clone, Default)]
pub struct HardwareInfo {
    pub components: BTreeMap<String, String>,
    pub r#virtual: bool,
}

/// Hashed components (machine_id, hostname, mac, cpu, os) and the VM flag.
pub fn collect_hardware(salt: &str) -> HardwareInfo {
    let mut components = BTreeMap::new();
    let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0);
    let values = [
        ("machine_id", machine_id().unwrap_or_default()),
        ("hostname", hostname()),
        ("mac", primary_mac()),
        ("cpu", format!("{}|{cpus}", cpu_model())),
        ("os", format!("{}|{}", std::env::consts::OS, std::env::consts::ARCH)),
    ];
    for (name, value) in values {
        if !value.trim().is_empty() {
            components.insert(name.to_string(), hash_component(salt, name, &value));
        }
    }
    HardwareInfo { components, r#virtual: is_virtual() }
}

pub(crate) fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok().map(|s| s.trim().to_string()))
        .unwrap_or_default()
}

/// This OS as the licence API names it.
pub fn platform() -> &'static str {
    match std::env::consts::OS {
        "windows" => "windows",
        "macos" => "macos",
        "linux" => "linux",
        "android" => "android",
        "ios" => "ios",
        _ => "any",
    }
}

/// This CPU as the licence API names it.
pub fn arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        "x86" => "x86",
        _ => "any",
    }
}
