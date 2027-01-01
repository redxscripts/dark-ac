//! TCP endpoint metadata through GetExtendedTcpTable (read-only).

use serde::{Deserialize, Serialize};
use std::ffi::c_void;
use std::net::Ipv4Addr;
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TcpConnection {
    pub pid: u32,
    pub local: String,
    pub remote: String,
    pub state: String,
    pub is_loopback: bool,
}

fn state_name(state: u32) -> &'static str {
    match state {
        1 => "ESTABLISHED",
        2 => "SYN_SENT",
        3 => "SYN_RECEIVED",
        4 => "FIN_WAIT1",
        5 => "FIN_WAIT2",
        6 => "TIME_WAIT",
        7 => "CLOSE",
        8 => "CLOSE_WAIT",
        9 => "LAST_ACK",
        10 => "LISTEN",
        11 => "CLOSING",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

fn addr_string(addr: u32) -> Ipv4Addr {
    let b = addr.to_le_bytes();
    Ipv4Addr::new(b[0], b[1], b[2], b[3])
}

fn port_of(port_field: u32) -> u16 {
    let raw = (port_field & 0xffff) as u16;
    u16::from_be(raw)
}

/// List IPv4 TCP connections with owning PIDs. IPv6 is not collected (documented limitation).
pub fn list_tcp_connections() -> Vec<TcpConnection> {
    let mut out = Vec::new();
    unsafe {
        let mut size: u32 = 0;
        let _ = GetExtendedTcpTable(
            None,
            &mut size,
            false,
            2, /* AF_INET */
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if size == 0 || size > 16 * 1024 * 1024 {
            return out;
        }
        let mut buf = vec![0u8; size as usize + 64];
        let mut size2 = buf.len() as u32;
        let status = GetExtendedTcpTable(
            Some(buf.as_mut_ptr() as *mut c_void),
            &mut size2,
            false,
            2,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if status != 0 {
            return out;
        }
        let table = buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
        let count = (*table).dwNumEntries as usize;
        let rows = std::ptr::addr_of!((*table).table) as *const MIB_TCPROW_OWNER_PID;
        if rows.is_null() {
            return out;
        }
        let max_rows =
            (size2 as usize).saturating_sub(4) / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
        for i in 0..count.min(max_rows).min(20_000) {
            let row = &*rows.add(i);
            let local_ip = addr_string(row.dwLocalAddr);
            let remote_ip = addr_string(row.dwRemoteAddr);
            let local = format!("{}:{}", local_ip, port_of(row.dwLocalPort));
            let remote = format!("{}:{}", remote_ip, port_of(row.dwRemotePort));
            out.push(TcpConnection {
                pid: row.dwOwningPid,
                local,
                remote,
                state: state_name(row.dwState).to_string(),
                is_loopback: local_ip.is_loopback()
                    || remote_ip.is_loopback()
                    || remote_ip.is_unspecified(),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_byte_order() {
        // 0x5000 (20480) in network order appears as 0x0050 when read little-endian.
        assert_eq!(port_of(0x0050), 0x5000);
        assert_eq!(port_of(0x0001), 0x0100);
    }

    #[test]
    fn addr_byte_order() {
        // 127.0.0.1 in network order read as little-endian u32 is 0x0100007F.
        assert_eq!(addr_string(0x0100_007F).to_string(), "127.0.0.1");
    }

    #[test]
    fn enumeration_runs() {
        let conns = list_tcp_connections();
        for c in conns {
            assert!(!c.state.is_empty());
        }
    }
}
