use crate::net;
use serde_json::{json, Value};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    net::TcpStream,
    sync::{mpsc, Notify, RwLock},
    time::timeout,
};

#[derive(Clone)]
pub struct State {
    pub port: u16,
    pub ready: bool,
    pub needs_protection: bool,
    pub reason: String,
    pub seen: Instant,
}
impl State {
    pub fn parse(command: &Value) -> net::Result<Self> {
        let port = command["port"]
            .as_u64()
            .filter(|p| *p <= 65535 && net::gateway_port_allowed(*p as u16))
            .ok_or("无效网关端口")? as u16;
        for key in ["ready", "firewall", "manual", "tun", "vpn"] {
            if !command[key].is_boolean() {
                return Err("网关状态不完整".into());
            }
        }
        let firewall = command["firewall"] == true;
        let ready = command["ready"] == true
            && firewall
            && command["tun"] == true
            && command["vpn"] == true
            && command["manual"] == false;
        let reason = if !firewall {
            "尚未启用系统保护，请先在保护状态中启用".into()
        } else if command["manual"] == true {
            "已手动断网，请在保护状态中重新检测并恢复".into()
        } else if command["tun"] != true {
            "TUN 未就绪，请检查 Clash TUN 开关".into()
        } else {
            command["reason"]
                .as_str()
                .unwrap_or("等待网关检查通过")
                .chars()
                .take(256)
                .collect()
        };
        Ok(Self {
            port,
            ready,
            needs_protection: !firewall,
            reason,
            seen: Instant::now(),
        })
    }
    pub fn current(&self) -> bool {
        self.seen.elapsed() < Duration::from_secs(6)
    }
    pub fn blocked_status(&self) -> Value {
        json!({"event":"status","ready":false,"port":self.port,"reason":self.reason,"needs_protection":self.needs_protection,"backend":"rust"})
    }
}
pub type Shared = Arc<RwLock<Option<State>>>;

pub fn constrain_status(value: Value, state: Option<&State>) -> Value {
    if value["ready"] != true {
        return value;
    }
    if let Some(state) = state {
        if state.current() && state.ready && value["port"] == state.port {
            return value;
        }
        if state.current() && !state.ready {
            return state.blocked_status();
        }
    }
    json!({"event":"status","ready":false,"port":value["port"],"reason":"控制台状态已过期，等待重新确认","backend":"rust"})
}

pub fn permission(state: &State, expected: u16, tun: &net::Result<String>, socket: bool) -> bool {
    state.current()
        && state.ready
        && state.port == expected
        && net::gateway_port_allowed(expected)
        && tun.is_ok()
        && socket
}

pub async fn observe(fixed: u16, sender: mpsc::Sender<Value>, shared: Shared, wake: Arc<Notify>) {
    loop {
        let state = shared.read().await.clone();
        let expected = if fixed > 0 {
            fixed
        } else {
            net::saved_port().unwrap_or(0)
        };
        let value = if let Some(state) = state {
            if !state.current() {
                json!({"event":"status","ready":false,"port":expected,"reason":"控制台状态已过期，等待重新确认","backend":"rust"})
            } else if !state.ready {
                state.blocked_status()
            } else {
                let tun = net::inspect_protection().await;
                let socket =
                    if tun.is_ok() && state.port == expected && net::gateway_port_allowed(expected)
                    {
                        matches!(
                            timeout(
                                Duration::from_millis(500),
                                TcpStream::connect(("127.0.0.1", expected))
                            )
                            .await,
                            Ok(Ok(_))
                        )
                    } else {
                        false
                    };
                let ready = permission(&state, expected, &tun, socket);
                let reason = if ready {
                    "通过现有受保护网关检测".to_owned()
                } else if let Err(reason) = &tun {
                    reason.clone()
                } else {
                    "网关端口未就绪，等待控制台恢复".into()
                };
                json!({"event":"status","ready":ready,"port":expected,"device":tun.ok().unwrap_or_default(),"reason":reason,"backend":"rust"})
            }
        } else {
            json!({"event":"status","ready":false,"port":expected,"reason":"等待控制台确认网关状态","backend":"rust"})
        };
        if sender.send(value).await.is_err() {
            return;
        }
        tokio::select! {_=tokio::time::sleep(Duration::from_secs(1))=>(),_=wake.notified()=>()}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn command() -> Value {
        json!({"port":55065,"ready":true,"firewall":true,"manual":false,"tun":true,"vpn":true,"reason":"ready"})
    }
    #[test]
    fn requires_all_parent_conditions_and_fresh_matching_gateway() {
        let value = command();
        let state = State::parse(&value).unwrap();
        assert!(permission(&state, 55065, &Ok("utun4".into()), true));
        for key in ["ready", "firewall", "tun", "vpn"] {
            let mut value = command();
            value[key] = json!(false);
            assert!(!State::parse(&value).unwrap().ready);
        }
        let mut value = command();
        value["manual"] = json!(true);
        assert!(!State::parse(&value).unwrap().ready);
        assert!(!permission(&state, 55066, &Ok("utun4".into()), true));
        assert!(!permission(&state, 55065, &Err("TUN off".into()), true));
        assert!(!permission(&state, 55065, &Ok("utun4".into()), false));
        let mut expired = state;
        expired.seen = Instant::now() - Duration::from_secs(7);
        assert!(!permission(&expired, 55065, &Ok("utun4".into()), true));
        let mut value = command();
        value["port"] = json!(7893);
        assert!(State::parse(&value).is_err());
    }
    #[test]
    fn missing_protection_is_explained_and_never_authorizes_requests() {
        let mut value = command();
        value["firewall"] = json!(false);
        let state = State::parse(&value).unwrap();
        assert!(!state.ready);
        assert_eq!(state.blocked_status()["needs_protection"], true);
        assert!(state.reason.contains("尚未启用系统保护"));
    }
    #[test]
    fn old_tun_result_cannot_override_newer_parent_block() {
        let mut value = command();
        value["firewall"] = json!(false);
        let state = State::parse(&value).unwrap();
        let old = json!({"event":"status","ready":true,"port":55065});
        assert_eq!(constrain_status(old.clone(), Some(&state))["ready"], false);
        assert_eq!(constrain_status(old, None)["ready"], false);
    }
}
