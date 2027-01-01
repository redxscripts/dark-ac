//! Offline Authenticode verification through the documented WinVerifyTrust API.

use darkac_core::SignatureInfo;
use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::{Mutex, OnceLock};

#[repr(C)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[repr(C)]
struct WintrustFileInfo {
    cb_struct: u32,
    path: *const u16,
    file: isize,
    known_subject: *mut Guid,
}

#[repr(C)]
struct WintrustData {
    cb_struct: u32,
    policy_callback_data: *mut c_void,
    sip_client_data: *mut c_void,
    ui_choice: u32,
    revocation_checks: u32,
    union_choice: u32,
    file: *mut WintrustFileInfo,
    state_action: u32,
    state_data: isize,
    url_reference: *mut u16,
    provider_flags: u32,
    ui_context: u32,
    signature_settings: *mut c_void,
}

#[link(name = "wintrust")]
extern "system" {
    fn WinVerifyTrust(hwnd: isize, action_id: *mut Guid, data: *mut c_void) -> i32;
}

const WTD_UI_NONE: u32 = 2;
const WTD_REVOKE_NONE: u32 = 0;
const WTD_CHOICE_FILE: u32 = 1;
const WTD_STATEACTION_VERIFY: u32 = 1;
const WTD_STATEACTION_CLOSE: u32 = 2;
/// Keep verification offline; never fetch revocation data from the network.
const WTD_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x0000_1000;

/// Verify the embedded Authenticode signature of a file without network access.
/// Catalog-signed files (many Windows binaries) report `unsigned` because catalogs
/// are not checked; this limitation is stated in the returned note.
pub fn verify_embedded(path: &str) -> SignatureInfo {
    // WinVerifyTrust reports non-PE data files as a bad digest; a data file has no
    // integrity to be "invalid", it simply cannot carry an embedded signature.
    let mut magic = [0u8; 2];
    let is_pe = std::fs::File::open(path)
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut magic))
        .map(|_| &magic == b"MZ")
        .unwrap_or(false);
    if !is_pe {
        let mut info = SignatureInfo::unsigned();
        info.note =
            "File has no PE header, so it cannot carry an embedded Authenticode signature.".into();
        return info;
    }
    let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    if wide.len() > 32767 {
        return SignatureInfo::unknown(0);
    }
    // WINTRUST_ACTION_GENERIC_VERIFY_V2 {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
    let mut action = Guid {
        data1: 0x00AA_C56B,
        data2: 0xCD44,
        data3: 0x11d0,
        data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
    };
    let mut file_info = WintrustFileInfo {
        cb_struct: std::mem::size_of::<WintrustFileInfo>() as u32,
        path: wide.as_ptr(),
        file: 0,
        known_subject: std::ptr::null_mut(),
    };
    let mut data = WintrustData {
        cb_struct: std::mem::size_of::<WintrustData>() as u32,
        policy_callback_data: std::ptr::null_mut(),
        sip_client_data: std::ptr::null_mut(),
        ui_choice: WTD_UI_NONE,
        revocation_checks: WTD_REVOKE_NONE,
        union_choice: WTD_CHOICE_FILE,
        file: &mut file_info,
        state_action: WTD_STATEACTION_VERIFY,
        state_data: 0,
        url_reference: std::ptr::null_mut(),
        provider_flags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ui_context: 0,
        signature_settings: std::ptr::null_mut(),
    };
    let status = unsafe {
        WinVerifyTrust(
            0,
            &mut action,
            &mut data as *mut WintrustData as *mut c_void,
        )
    };
    // Release WinVerifyTrust state.
    data.state_action = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrust(
            0,
            &mut action,
            &mut data as *mut WintrustData as *mut c_void,
        );
    }
    classify(status)
}

pub fn classify(status: i32) -> SignatureInfo {
    if status == 0 {
        return SignatureInfo::valid();
    }
    let code = status as u32;
    match code {
        // TRUST_E_NOSIGNATURE (file is not signed) and related "no signature" codes.
        0x800B_0100 | 0x800B_000C => SignatureInfo::unsigned(),
        // TRUST_E_BAD_DIGEST, CERT_E_EXPIRED, CERT_E_UNTRUSTEDROOT, TRUST_E_CERT_SIGNATURE,
        // TRUST_E_SUBJECT_NOT_TRUSTED, CERT_E_CHAINING, CERT_E_REVOKED, TRUST_E_EXPLICIT_DISTRUST,
        // TRUST_E_SUBJECT_FORM_UNKNOWN, CRYPT_E_FILE_ERROR.
        0x8009_6010 | 0x800B_0101 | 0x800B_0109 | 0x8009_6004 | 0x800B_0004 | 0x800B_010A
        | 0x800B_010C | 0x800B_0111 | 0x800B_0003 | 0x8009_2003 => SignatureInfo::invalid(),
        _ => SignatureInfo::unknown(status),
    }
}

fn cache() -> &'static Mutex<HashMap<String, SignatureInfo>> {
    static CACHE: OnceLock<Mutex<HashMap<String, SignatureInfo>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Cached verification: the same path is only verified once per session.
pub fn verify_cached(path: &str) -> SignatureInfo {
    let key = path.to_ascii_lowercase();
    if let Ok(map) = cache().lock() {
        if let Some(hit) = map.get(&key) {
            return hit.clone();
        }
    }
    let result = if std::path::Path::new(path).is_file() {
        verify_embedded(path)
    } else {
        SignatureInfo::unknown(0)
    };
    if let Ok(mut map) = cache().lock() {
        if map.len() < 20_000 {
            map.insert(key, result.clone());
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_known_status_codes() {
        assert_eq!(classify(0).status, "valid");
        assert_eq!(classify(0x800B_0100u32 as i32).status, "unsigned");
        assert_eq!(classify(0x8009_6010u32 as i32).status, "invalid");
        assert_eq!(classify(0x8000_4005u32 as i32).status, "unknown");
    }

    #[test]
    fn unsigned_temp_file_is_reported_unsigned() {
        let p = std::env::temp_dir().join(format!("darkac-unsigned-{}.bin", std::process::id()));
        std::fs::write(&p, b"not signed").unwrap();
        let info = verify_embedded(&p.to_string_lossy());
        assert_eq!(info.status, "unsigned");
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn signed_windows_binary_verifies() {
        // explorer.exe carries an embedded Authenticode signature. Many other inbox
        // binaries (notepad.exe, powershell.exe) are only catalog-signed and therefore
        // report "unsigned" with this embedded-signature-only check.
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        let explorer = format!("{}\\explorer.exe", root);
        if !std::path::Path::new(&explorer).exists() {
            return;
        }
        let info = verify_embedded(&explorer);
        assert_eq!(info.status, "valid", "note: {}", info.note);
    }
}
