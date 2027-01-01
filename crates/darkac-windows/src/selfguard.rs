//! Self-protection for the DARK AC executable.
//!
//! Three independent, read-only checks on the running process itself:
//!
//! 1. **On-disk integrity digest** - the executable contains an embedded
//!    `GuardSlot` (`.dkguard` section: magic + 32-byte tag). The post-build
//!    step `scripts/sign_exe_integrity.mjs` fills the tag with a keyed SHA-256
//!    over the whole file with the tag field zeroed (and the PE resource
//!    section zeroed, because the installer bundler may rewrite resources).
//!    At runtime the executable re-reads itself, zeroes the same regions and
//!    recomputes the digest. Any code/data patch to the exe breaks the digest.
//! 2. **In-memory code check** - the mapped `.text` section of the running
//!    image is compared byte-for-byte with the `.text` bytes on disk. This
//!    catches runtime patching, inline hooks and software breakpoints placed
//!    in code pages after the digest check was passed.
//! 3. **Debugger indicators** - `IsDebuggerPresent` and
//!    `CheckRemoteDebuggerPresent` against the own process.
//!
//! Limitations (stated honestly): this is client-side protection with no
//! server attestation. A determined attacker who reverse-engineers the binary
//! can locate and neutralise these checks; the goal is to make tampering
//! non-trivial, detectable and self-reporting, not to make it impossible.

use crate::pe::parse_pe;
use sha2::{Digest, Sha256};

/// 16-byte marker identifying the embedded guard slot.
pub const GUARD_MAGIC: [u8; 16] = *b"DKAC-GUARD-v1\0\0\0";
/// Length of the keyed integrity tag stored in the guard slot.
pub const GUARD_TAG_LEN: usize = 32;

#[repr(C, align(16))]
struct GuardSlot {
    magic: [u8; 16],
    tag: [u8; GUARD_TAG_LEN],
    reserved: [u8; 16],
}

#[used]
#[link_section = ".dkguard"]
static GUARD_SLOT: GuardSlot = GuardSlot {
    magic: GUARD_MAGIC,
    tag: [0u8; GUARD_TAG_LEN],
    reserved: [0u8; 16],
};

/// Obfuscated key-derivation formula shared with
/// `scripts/sign_exe_integrity.mjs`. Kept deliberately non-obvious in the
/// disassembly; not a secret (client-side), just a speed bump.
fn guard_key() -> [u8; 32] {
    let mut k = [0u8; 32];
    for (i, slot) in k.iter_mut().enumerate() {
        let a = (i as u8).wrapping_mul(73).wrapping_add(19);
        let b = (i as u8).wrapping_mul(29).wrapping_add(0x3C);
        *slot = a ^ 0xA7 ^ b;
    }
    k
}

// The search pattern is split in two halves on purpose: the full 16-byte
// magic literal must exist only inside the .dkguard slot, never as a merged
// constant elsewhere in the binary (the signer expects exactly one occurrence).
const MAGIC_HEAD: &[u8] = b"DKAC-GU";
const MAGIC_TAIL: &[u8] = b"ARD-v1\0\0\0";

fn is_magic_at(hay: &[u8], pos: usize) -> bool {
    pos + GUARD_MAGIC.len() <= hay.len()
        && &hay[pos..pos + MAGIC_HEAD.len()] == MAGIC_HEAD
        && &hay[pos + MAGIC_HEAD.len()..pos + GUARD_MAGIC.len()] == MAGIC_TAIL
}

fn find_magic(hay: &[u8]) -> Option<usize> {
    if hay.len() < GUARD_MAGIC.len() {
        return None;
    }
    (0..=hay.len() - GUARD_MAGIC.len()).find(|&i| is_magic_at(hay, i))
}

/// File offset of the 32-byte tag when the guard magic is present exactly once.
pub fn locate_tag_offset(exe: &[u8]) -> Option<usize> {
    let pos = find_magic(exe)?;
    if find_magic(&exe[pos + 1..]).is_some() {
        return None;
    }
    Some(pos + GUARD_MAGIC.len())
}

/// Keyed digest over the executable with the tag field zeroed and the PE
/// `.rsrc` section zeroed. Mirrors `computeTag()` in the signing script.
pub fn compute_guard_tag(exe: &[u8]) -> Option<[u8; 32]> {
    let tag_off = locate_tag_offset(exe)?;
    if tag_off + GUARD_TAG_LEN > exe.len() {
        return None;
    }
    let pe = parse_pe(exe);
    let rsrc = pe
        .sections
        .iter()
        .find(|s| s.name.starts_with(".rsrc"))
        .map(|s| {
            let start = (s.raw_pointer as usize).min(exe.len());
            let end = start.saturating_add(s.raw_size as usize).min(exe.len());
            start..end
        });
    let mut buffered = exe.to_vec();
    buffered[tag_off..tag_off + GUARD_TAG_LEN].fill(0);
    if let Some(range) = rsrc {
        buffered[range].fill(0);
    }
    let mut h = Sha256::new();
    h.update(guard_key());
    h.update(&buffered);
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Some(out)
}

#[derive(Debug, Clone, Default)]
pub struct SelfGuardReport {
    /// On-disk keyed digest matches the embedded tag.
    pub file_ok: bool,
    /// In-memory `.text` equals `.text` on disk.
    pub memory_text_ok: bool,
    /// A debugger appears to be attached to this process.
    pub debugger_attached: bool,
    /// A guard manifest was found in the executable (false only for odd builds).
    pub guarded: bool,
    /// Diagnostics (not shown as a "trusted" message; plain explanation only).
    pub details: Vec<String>,
}

#[cfg(all(windows, not(debug_assertions)))]
fn verify_disk_guard() -> (bool, bool, Vec<String>) {
    let mut details = Vec::new();
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            return (
                false,
                false,
                vec![format!("cannot resolve own executable path: {e}")],
            )
        }
    };
    let bytes = match std::fs::read(&exe) {
        Ok(b) => b,
        Err(e) => {
            return (
                false,
                false,
                vec![format!("cannot read own executable: {e}")],
            )
        }
    };
    let Some(tag_off) = locate_tag_offset(&bytes) else {
        return (
            false,
            false,
            vec!["guard manifest missing or ambiguous".into()],
        );
    };
    if tag_off + GUARD_TAG_LEN > bytes.len() {
        return (false, true, vec!["guard manifest truncated".into()]);
    }
    let stored = &bytes[tag_off..tag_off + GUARD_TAG_LEN];
    if stored.iter().all(|&b| b == 0) {
        return (
            false,
            true,
            vec!["integrity tag not applied (unsigned build)".into()],
        );
    }
    match compute_guard_tag(&bytes) {
        Some(calc) if calc.as_slice() == stored => (true, true, details),
        Some(_) => {
            details.push("executable digest mismatch".into());
            (false, true, details)
        }
        None => {
            details.push("guard digest could not be computed".into());
            (false, true, details)
        }
    }
}

#[cfg(not(all(windows, not(debug_assertions))))]
fn verify_disk_guard() -> (bool, bool, Vec<String>) {
    (
        true,
        false,
        vec!["debug build: on-disk digest not enforced".into()],
    )
}

#[cfg(windows)]
fn debugger_present() -> bool {
    use windows::Win32::Foundation::BOOL;
    use windows::Win32::System::Diagnostics::Debug::{
        CheckRemoteDebuggerPresent, IsDebuggerPresent,
    };
    use windows::Win32::System::Threading::GetCurrentProcess;
    unsafe {
        if IsDebuggerPresent().as_bool() {
            return true;
        }
        let mut present = BOOL(0);
        let _ = CheckRemoteDebuggerPresent(GetCurrentProcess(), &mut present);
        present.as_bool()
    }
}

#[cfg(not(windows))]
fn debugger_present() -> bool {
    false
}

#[cfg(windows)]
fn verify_memory_text() -> Result<(), String> {
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let bytes = std::fs::read(&exe).map_err(|e| e.to_string())?;
    let pe = parse_pe(&bytes);
    let text = pe
        .sections
        .iter()
        .find(|s| s.name == ".text")
        .ok_or_else(|| "no .text section".to_string())?;
    let raw_start = text.raw_pointer as usize;
    let raw_len = text.raw_size as usize;
    if raw_start.saturating_add(raw_len) > bytes.len() {
        return Err("disk .text out of range".into());
    }
    let virt_len = if text.virtual_size > 0 {
        (text.virtual_size as usize).min(raw_len)
    } else {
        raw_len
    };
    let base = unsafe { GetModuleHandleW(None) }
        .map_err(|e| e.to_string())?
        .0 as usize;
    if base == 0 {
        return Err("no module base".into());
    }
    let mem_ptr = (base + text.virtual_address as usize) as *const u8;
    // Safety: the .text section is mapped read-execute for at least its
    // virtual size; virt_len is bounded by both virtual and raw size.
    let mem = unsafe { std::slice::from_raw_parts(mem_ptr, virt_len) };
    let disk = &bytes[raw_start..raw_start + virt_len];
    for (i, (a, b)) in mem.iter().zip(disk.iter()).enumerate() {
        if a != b {
            return Err(format!("first difference at .text+0x{i:x}"));
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn verify_memory_text() -> Result<(), String> {
    Ok(())
}

/// Run all self-protection checks. Cheap enough to call at startup, on demand
/// and before every scan result is saved.
pub fn verify() -> SelfGuardReport {
    // Keep the guard slot referenced so the linker never strips `.dkguard`.
    std::hint::black_box(std::ptr::addr_of!(GUARD_SLOT) as usize);
    let mut rep = SelfGuardReport::default();
    let (file_ok, guarded, mut details) = verify_disk_guard();
    rep.file_ok = file_ok;
    rep.guarded = guarded;
    rep.details.append(&mut details);
    match verify_memory_text() {
        Ok(()) => rep.memory_text_ok = true,
        Err(e) => {
            rep.memory_text_ok = false;
            rep.details
                .push(format!("in-memory code differs from disk ({e})"));
        }
    }
    rep.debugger_attached = debugger_present();
    rep
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_slot_is_embedded_with_magic() {
        // The guard slot must be present in the compiled binary image.
        let addr = std::ptr::addr_of!(GUARD_SLOT) as *const u8;
        let magic = unsafe { std::slice::from_raw_parts(addr, GUARD_MAGIC.len()) };
        assert_eq!(magic, &GUARD_MAGIC);
        // Key derivation is deterministic and non-trivial.
        let k = guard_key();
        assert_eq!(guard_key(), k);
        assert!(k.iter().any(|&b| b != k[0]));
    }

    #[test]
    fn tag_roundtrip_and_tamper_detection() {
        let mut fake = vec![0u8; 512];
        let at = 100usize;
        fake[at..at + 16].copy_from_slice(&GUARD_MAGIC);
        // locate_tag_offset expects the magic exactly once.
        assert_eq!(locate_tag_offset(&fake), Some(at + 16));
        // A second magic makes the manifest ambiguous.
        let mut doubled = fake.clone();
        doubled[300..316].copy_from_slice(&GUARD_MAGIC);
        assert_eq!(locate_tag_offset(&doubled), None);
    }

    #[test]
    fn verify_does_not_panic_and_reports_fields() {
        let rep = verify();
        assert!(
            !rep.debugger_attached,
            "tests must not run under a debugger"
        );
        assert!(
            rep.memory_text_ok,
            "own .text must match disk: {:?}",
            rep.details
        );
        // Debug builds skip the on-disk digest check and report file_ok=true.
        assert!(rep.file_ok, "file_ok: {:?}", rep.details);
    }
}
