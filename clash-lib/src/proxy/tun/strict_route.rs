//! Lifetime-bound Windows Filtering Platform rules for strict TUN routing.
use crate::config::{config::TunConfig, def::TunDnsMode};
use std::{io, net::Ipv6Addr, os::windows::ffi::OsStrExt, ptr};
use windows::{
    Win32::{
        Foundation::HANDLE, NetworkManagement::WindowsFilteringPlatform::*,
        System::Rpc::RPC_C_AUTHN_DEFAULT,
    },
    core::{GUID, PCWSTR, PWSTR, w},
};

pub(super) struct Policy(HANDLE);

// The dynamic engine is an OS handle without thread affinity. Only the owning
// task closes it.
unsafe impl Send for Policy {}

impl Drop for Policy {
    fn drop(&mut self) {
        // Closing the session removes all its filters, including after a
        // partial install.
        unsafe {
            FwpmEngineClose0(self.0);
        }
    }
}

fn status(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

fn condition(
    field: GUID,
    kind: FWP_DATA_TYPE,
    value: FWP_CONDITION_VALUE0_0,
) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: kind,
            Anonymous: value,
        },
    }
}

impl Policy {
    pub(super) fn install(index: u32, cfg: &TunConfig) -> io::Result<Self> {
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };
        let mut handle = HANDLE::default();
        // All pointed-to values outlive their synchronous WFP calls; WFP copies
        // filter inputs.
        unsafe {
            status(FwpmEngineOpen0(
                PCWSTR::null(),
                RPC_C_AUTHN_DEFAULT as u32,
                None,
                Some(&session),
                &mut handle,
            ))?;
        }
        let engine = Self(handle);
        let id = GUID::from_u128(uuid::Uuid::new_v4().as_u128());
        let display = FWPM_DISPLAY_DATA0 {
            name: PWSTR(w!("ClashRS strict TUN routing").as_ptr().cast_mut()),
            ..Default::default()
        };
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: id,
            displayData: display,
            weight: u16::MAX,
            ..Default::default()
        };
        unsafe {
            status(FwpmTransactionBegin0(handle, 0))?;
            status(FwpmSubLayerAdd0(handle, &sublayer, None))?;
        }
        let add =
            |layer, action, weight, conditions: &mut [FWPM_FILTER_CONDITION0]| {
                let filter = FWPM_FILTER0 {
                    displayData: display,
                    layerKey: layer,
                    subLayerKey: id,
                    action: FWPM_ACTION0 {
                        r#type: action,
                        ..Default::default()
                    },
                    weight: FWP_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_VALUE0_0 { uint8: weight },
                    },
                    numFilterConditions: conditions.len() as u32,
                    filterCondition: if conditions.is_empty() {
                        ptr::null_mut()
                    } else {
                        conditions.as_mut_ptr()
                    },
                    ..Default::default()
                };
                unsafe { status(FwpmFilterAdd0(handle, &filter, None, None)) }
            };

        let path: Vec<u16> = std::env::current_exe()?
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        let mut app_id = ptr::null_mut();
        unsafe {
            status(FwpmGetAppIdFromFileName0(
                PCWSTR(path.as_ptr()),
                &mut app_id,
            ))?;
        }
        let blob = app_id;
        crate::defer! { unsafe { FwpmFreeMemory0((&mut app_id as *mut *mut FWP_BYTE_BLOB).cast()); } };
        let app = condition(
            FWPM_CONDITION_ALE_APP_ID,
            FWP_BYTE_BLOB_TYPE,
            FWP_CONDITION_VALUE0_0 { byteBlob: blob },
        );
        let via_tun = condition(
            FWPM_CONDITION_INTERFACE_INDEX,
            FWP_UINT32,
            FWP_CONDITION_VALUE0_0 { uint32: index },
        );
        let dns = condition(
            FWPM_CONDITION_IP_REMOTE_PORT,
            FWP_UINT16,
            FWP_CONDITION_VALUE0_0 { uint16: 53 },
        );

        for layer in [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        ] {
            add(layer, FWP_ACTION_PERMIT, 15, &mut [app])?;
            add(layer, FWP_ACTION_PERMIT, 11, &mut [via_tun])?;
            if cfg.dns_mode == Some(TunDnsMode::Hijack) {
                add(layer, FWP_ACTION_BLOCK, 10, &mut [dns])?;
            }
        }
        if cfg.gateway_v6.is_none() {
            let mut loopback = FWP_BYTE_ARRAY16 {
                byteArray16: Ipv6Addr::LOCALHOST.octets(),
            };
            add(
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                FWP_ACTION_PERMIT,
                14,
                &mut [condition(
                    FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    FWP_BYTE_ARRAY16_TYPE,
                    FWP_CONDITION_VALUE0_0 {
                        byteArray16: &mut loopback,
                    },
                )],
            )?;
            // IPv6 has no tunnel route. Preserve neighbour discovery so the
            // physical link still works.
            let mut routers = FWP_BYTE_ARRAY16 {
                byteArray16: Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2).octets(),
            };
            for kind in [133, 135, 136] {
                let mut ndp = [
                    condition(
                        FWPM_CONDITION_IP_PROTOCOL,
                        FWP_UINT8,
                        FWP_CONDITION_VALUE0_0 { uint8: 58 },
                    ),
                    condition(
                        FWPM_CONDITION_IP_LOCAL_PORT,
                        FWP_UINT16,
                        FWP_CONDITION_VALUE0_0 { uint16: kind },
                    ),
                    condition(
                        FWPM_CONDITION_IP_REMOTE_PORT,
                        FWP_UINT16,
                        FWP_CONDITION_VALUE0_0 { uint16: 0 },
                    ),
                    condition(
                        FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        FWP_BYTE_ARRAY16_TYPE,
                        FWP_CONDITION_VALUE0_0 {
                            byteArray16: &mut routers,
                        },
                    ),
                ];
                let count = if kind == 133 { 4 } else { 3 };
                add(
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    FWP_ACTION_PERMIT,
                    14,
                    &mut ndp[..count],
                )?;
            }
            add(
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                FWP_ACTION_BLOCK,
                12,
                &mut [],
            )?;
        }
        unsafe {
            status(FwpmTransactionCommit0(handle))?;
        }
        Ok(engine)
    }
}

#[cfg(test)]
#[test]
#[ignore = "installs WFP rules; run in an isolated Windows guest"]
fn strict_route_allows_ipv6_loopback() -> io::Result<()> {
    let listener = std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    let connect = || {
        std::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-Command",
                &format!(
                    "$ErrorActionPreference='Stop'; \
                     $c=[Net.Sockets.TcpClient]::new([Net.Sockets.\
                     AddressFamily]::InterNetworkV6); \
                     $c.Connect([Net.IPAddress]::IPv6Loopback,{port})"
                ),
            ])
            .status()
    };
    assert!(connect()?.success());
    let _policy = Policy::install(1, &TunConfig::default())?;
    assert!(connect()?.success());
    Ok(())
}
