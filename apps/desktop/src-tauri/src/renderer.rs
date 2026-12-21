// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0

//! The WebKitGTK renderer choice, made before GTK or WebKit start (0.12.0,
//! finding F-04).
//!
//! On the owner's Kali machine (VMware SVGA II with no 3D acceleration,
//! software-rendered WebKitGTK, XFCE on X11), narrowing the window and
//! widening it again left the page at the smaller size beside a dead,
//! transparent region. The same package, resized the same way on WebKitGTK
//! 2.52.6 under Xvfb with xfwm4 compositing and no GPU, redrew correctly, so
//! the fault most likely follows the virtual GPU, not the page (the page
//! itself fills whatever size the window gives it). Not yet confirmed on the
//! owner's machine: the likely cause is WebKitGTK's DMA-BUF renderer, which
//! shares frame buffers with the display driver; Tauri's Linux graphics guide
//! lists turning it off among its WebKitGTK workarounds, at the cost of the
//! faster rendering path. Aegis turns it off only on a VMware or VirtualBox
//! display, where the fault was seen, and never when the operator has set
//! the variable themselves.
//!
//! The workspace forbids `unsafe`, and changing the environment of a running
//! process is unsafe, so the choice is applied by replacing the process image
//! with itself and the variable set (`exec`), before any thread exists.

use std::path::Path;

/// WebKitGTK reads this; "1" turns the DMA-BUF renderer off.
pub(crate) const DMABUF_VAR: &str = "WEBKIT_DISABLE_DMABUF_RENDERER";
/// Set on the replaced process, so the choice is made once.
const DECIDED_VAR: &str = "AEGIS_RENDERER_DECIDED";

/// What the machine looks like, read from /sys.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Display {
    /// The DMI system vendor and product name, such as "VMware, Inc.".
    pub(crate) system: String,
    /// The kernel drivers of the DRM devices, such as "vmwgfx".
    pub(crate) drm_drivers: Vec<String>,
}

/// Virtual GPUs that are known to draw WebKitGTK's DMA-BUF frames badly.
const VIRTUAL_DRIVERS: &[&str] = &["vmwgfx", "vboxvideo"];
const VIRTUAL_SYSTEMS: &[&str] = &["vmware", "virtualbox", "innotek"];

/// Whether to turn the DMA-BUF renderer off. Never when the operator has
/// already chosen either way.
pub(crate) fn wants_dmabuf_off(already_set: bool, display: &Display) -> bool {
    if already_set {
        return false;
    }
    let driver = display
        .drm_drivers
        .iter()
        .any(|d| VIRTUAL_DRIVERS.contains(&d.as_str()));
    let system = display.system.to_ascii_lowercase();
    driver || VIRTUAL_SYSTEMS.iter().any(|v| system.contains(v))
}

fn read_trimmed(path: &Path) -> String {
    std::fs::read_to_string(path)
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

/// Reads the display facts from a /sys tree (the real one is "/sys").
pub(crate) fn read_display(sys: &Path) -> Display {
    let dmi = sys.join("class/dmi/id");
    let system = format!(
        "{} {}",
        read_trimmed(&dmi.join("sys_vendor")),
        read_trimmed(&dmi.join("product_name"))
    );
    let mut drm_drivers = Vec::new();
    if let Ok(entries) = std::fs::read_dir(sys.join("class/drm")) {
        for entry in entries.flatten() {
            if let Ok(target) = std::fs::read_link(entry.path().join("device/driver"))
                && let Some(name) = target.file_name().and_then(|n| n.to_str())
                && !drm_drivers.iter().any(|d| d == name)
            {
                drm_drivers.push(name.to_owned());
            }
        }
    }
    Display {
        system: system.trim().to_owned(),
        drm_drivers,
    }
}

/// Makes the choice for this process. Returns only when no change is needed
/// or the replacement failed (then Aegis carries on with the defaults).
#[allow(clippy::print_stderr)]
pub(crate) fn choose() {
    if std::env::var_os(DECIDED_VAR).is_some() {
        return;
    }
    let display = read_display(Path::new("/sys"));
    if !wants_dmabuf_off(std::env::var_os(DMABUF_VAR).is_some(), &display) {
        return;
    }
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    use std::os::unix::process::CommandExt as _;
    // exec returns only on failure. It replaces this process with the same
    // Aegis binary and arguments, so no other program runs.
    #[allow(clippy::disallowed_methods)]
    let error = std::process::Command::new(exe)
        .args(std::env::args_os().skip(1))
        .env(DMABUF_VAR, "1")
        .env(DECIDED_VAR, "1")
        .exec();
    // Logging is not set up yet, so this one line goes straight to stderr.
    eprintln!(
        "aegis-desktop: could not restart with the DMA-BUF renderer off ({error}); carrying on"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn display(system: &str, drivers: &[&str]) -> Display {
        Display {
            system: system.to_owned(),
            drm_drivers: drivers.iter().map(|d| (*d).to_owned()).collect(),
        }
    }

    #[test]
    fn turns_dmabuf_off_on_vmware_and_virtualbox_only() {
        assert!(wants_dmabuf_off(
            false,
            &display("VMware, Inc. VMware Virtual Platform", &[])
        ));
        assert!(wants_dmabuf_off(false, &display("", &["vmwgfx"])));
        assert!(wants_dmabuf_off(
            false,
            &display("innotek GmbH VirtualBox", &["vboxvideo"])
        ));
        assert!(!wants_dmabuf_off(false, &display("LENOVO 21A0", &["i915"])));
        assert!(!wants_dmabuf_off(
            false,
            &display("QEMU Standard PC", &["virtio_gpu"])
        ));
        assert!(!wants_dmabuf_off(false, &Display::default()));
    }

    #[test]
    fn leaves_the_operators_own_choice_alone() {
        assert!(!wants_dmabuf_off(
            true,
            &display("VMware, Inc.", &["vmwgfx"])
        ));
    }

    #[test]
    fn reads_vendor_and_drivers_from_sys() {
        let root = tempfile::tempdir().expect("temp dir");
        let dmi = root.path().join("class/dmi/id");
        std::fs::create_dir_all(&dmi).expect("dmi dir");
        std::fs::write(dmi.join("sys_vendor"), "VMware, Inc.\n").expect("vendor");
        std::fs::write(dmi.join("product_name"), "VMware Virtual Platform\n").expect("product");
        let drivers = root.path().join("bus/pci/drivers/vmwgfx");
        std::fs::create_dir_all(&drivers).expect("driver dir");
        let device = root.path().join("devices/card0");
        std::fs::create_dir_all(&device).expect("device dir");
        std::os::unix::fs::symlink(&drivers, device.join("driver")).expect("driver link");
        let card = root.path().join("class/drm/card0");
        std::fs::create_dir_all(&card).expect("card dir");
        std::os::unix::fs::symlink(&device, card.join("device")).expect("device link");
        let read = read_display(root.path());
        assert_eq!(read.system, "VMware, Inc. VMware Virtual Platform");
        assert_eq!(read.drm_drivers, vec!["vmwgfx".to_owned()]);
        assert_eq!(
            read_display(&root.path().join("missing")),
            Display::default()
        );
    }
}
