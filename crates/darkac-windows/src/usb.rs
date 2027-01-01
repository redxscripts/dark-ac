//! USB device history from the Enum registry keys (read-only).

use crate::helpers::{hklm, reg_enum_subkeys_view, reg_get_string, VIEW_64};
use darkac_core::UsbDeviceInfo;

fn parse_ven_prod(key: &str) -> (String, String) {
    let mut vendor = String::new();
    let mut product = String::new();
    for part in key.split('&') {
        let lower = part.to_ascii_lowercase();
        if let Some(rest) = lower
            .strip_prefix("ven_")
            .or_else(|| lower.strip_prefix("vid_"))
        {
            vendor = rest.to_string();
        } else if let Some(rest) = lower
            .strip_prefix("prod_")
            .or_else(|| lower.strip_prefix("pid_"))
        {
            product = rest.to_string();
        }
    }
    (vendor.to_ascii_uppercase(), product.to_ascii_uppercase())
}

/// Enumerate USB storage devices and USB devices recorded in the registry.
pub fn enumerate_usb_devices() -> Vec<UsbDeviceInfo> {
    let mut out = Vec::new();
    let usbstor = "SYSTEM\\CurrentControlSet\\Enum\\USBSTOR";
    for dev in reg_enum_subkeys_view(hklm(), usbstor, VIEW_64) {
        let (vendor, product) = parse_ven_prod(&dev);
        for instance in reg_enum_subkeys_view(hklm(), &format!("{}\\{}", usbstor, dev), VIEW_64) {
            let path = format!("{}\\{}\\{}", usbstor, dev, instance);
            let friendly = reg_get_string(hklm(), &path, "FriendlyName")
                .or_else(|| reg_get_string(hklm(), &path, "DeviceDesc"))
                .unwrap_or_default();
            out.push(UsbDeviceInfo {
                id: format!("USBSTOR\\{}\\{}", dev, instance),
                category: "storage".into(),
                friendly_name: friendly,
                vendor: vendor.clone(),
                product: product.clone(),
                serial: instance.rsplit('&').next().unwrap_or(&instance).to_string(),
                instance_id: format!("USB\\{}\\{}", dev, instance),
            });
            if out.len() >= 500 {
                return out;
            }
        }
    }
    let usb = "SYSTEM\\CurrentControlSet\\Enum\\USB";
    for dev in reg_enum_subkeys_view(hklm(), usb, VIEW_64) {
        let (vendor, product) = parse_ven_prod(&dev);
        for instance in reg_enum_subkeys_view(hklm(), &format!("{}\\{}", usb, dev), VIEW_64) {
            let path = format!("{}\\{}\\{}", usb, dev, instance);
            let friendly = reg_get_string(hklm(), &path, "FriendlyName")
                .or_else(|| reg_get_string(hklm(), &path, "DeviceDesc"))
                .unwrap_or_default();
            out.push(UsbDeviceInfo {
                id: format!("USB\\{}\\{}", dev, instance),
                category: "usb".into(),
                friendly_name: friendly,
                vendor: vendor.clone(),
                product: product.clone(),
                serial: instance.rsplit('&').next().unwrap_or(&instance).to_string(),
                instance_id: format!("USB\\{}\\{}", dev, instance),
            });
            if out.len() >= 800 {
                return out;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vendor_product_from_keys() {
        assert_eq!(
            parse_ven_prod("Disk&Ven_SanDisk&Prod_Cruzer&Rev_1.00"),
            ("SANDISK".into(), "CRUZER".into())
        );
        assert_eq!(
            parse_ven_prod("VID_046D&PID_C52B"),
            ("046D".into(), "C52B".into())
        );
    }

    #[test]
    fn enumeration_is_bounded() {
        let devices = enumerate_usb_devices();
        assert!(devices.len() <= 800);
    }
}
