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
    pub internal_port: Option<u16>,
    pub proxy_auth: Option<net::ProxyAuth>,
    pub managed: bool,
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
        let internal_port = net::parse_internal_port(&command["internal_port"], port)?;
        let proxy_auth = net::ProxyAuth::from_json(&command["proxy_auth"])?;
        if internal_port.is_some() && proxy_auth.is_none() {
            return Err("内部代理端口需要认证凭据".into());
        }
        let managed = match command.get("managed") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(v)) => *v,
            Some(_) => return Err("网关状态不完整".into()),
        };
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
            internal_port,
            proxy_auth,
            managed,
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

fn uses_authenticated_070_path(state: &State) -> bool {
    state.internal_port.is_some() && state.proxy_auth.is_some()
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
                // 0.7.0 authenticated callers (Listener 1B `internal_port` + `proxy_auth`)
                // always take precedence over any leftover 0.6.2 `/var/run/clash-chromium-<uid>`
                // directory on disk during upgrades.
                let tun = if uses_authenticated_070_path(&state) {
                    if state.managed {
                        Ok(net::APP_SCOPE.into())
                    } else {
                        net::inspect_tun().await
                    }
                } else {
                    net::inspect_protection().await
                };
                let connect_port = state.internal_port.unwrap_or(expected);
                let socket = if tun.is_ok()
                    && state.port == expected
                    && net::gateway_port_allowed(expected)
                    && net::gateway_port_allowed(connect_port)
                {
                    matches!(
                        timeout(
                            Duration::from_millis(500),
                            TcpStream::connect(("127.0.0.1", connect_port))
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

        // 0.7.0 authenticated built-in and external states take the explicit 0.7.0 path
        // independent of any leftover 0.6.2 `/var/run/clash-chromium-<uid>` directory.
        let mut v070_builtin = command();
        v070_builtin["managed"] = json!(true);
        v070_builtin["internal_port"] = json!(55123);
        v070_builtin["proxy_auth"] = json!({"user": "checks", "pass": "tok"});
        let parsed_builtin = State::parse(&v070_builtin).unwrap();
        assert!(uses_authenticated_070_path(&parsed_builtin) && parsed_builtin.managed);

        let mut v070_external = command();
        v070_external["managed"] = json!(false);
        v070_external["internal_port"] = json!(55123);
        v070_external["proxy_auth"] = json!({"user": "checks", "pass": "tok"});
        let parsed_external = State::parse(&v070_external).unwrap();
        assert!(uses_authenticated_070_path(&parsed_external) && !parsed_external.managed);

        let legacy = State::parse(&command()).unwrap();
        assert!(!uses_authenticated_070_path(&legacy));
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

    #[test]
    fn gateway_state_supports_optional_internal_port_and_proxy_auth() {
        let legacy = State::parse(&command()).unwrap();
        assert_eq!(legacy.internal_port, None);
        assert_eq!(legacy.proxy_auth, None);
        assert!(!legacy.managed);

        let mut v07 = command();
        v07["internal_port"] = json!(55123);
        v07["proxy_auth"] = json!({"user": "checks", "pass": "secret-token"});
        v07["managed"] = json!(true);
        let state = State::parse(&v07).unwrap();
        assert_eq!(state.port, 55065);
        assert_eq!(state.internal_port, Some(55123));
        assert!(state.managed);
        assert_eq!(
            state.proxy_auth,
            Some(net::ProxyAuth::new("checks", "secret-token").unwrap())
        );

        let mut bad_managed = v07.clone();
        bad_managed["managed"] = json!("true");
        assert!(State::parse(&bad_managed).is_err());

        let mut missing_auth = command();
        missing_auth["internal_port"] = json!(55123);
        assert!(State::parse(&missing_auth).is_err());

        let mut same_port = v07.clone();
        same_port["internal_port"] = json!(55065);
        assert!(State::parse(&same_port).is_err());
    }
}
