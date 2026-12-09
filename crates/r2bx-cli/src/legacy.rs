//! Remove a leftover V2bX once this machine runs R2bX.
//!
//! Both cores speak the same machine protocol, so a V2bX that is still running
//! with the same panel credentials fights R2bX for the panel connection (the
//! panel keeps one per machine) and for the node ports. R2bX replaces V2bX for
//! good: at startup in machine mode it stops and deletes V2bX, but only when
//! every panel machine V2bX serves is also served here, so a V2bX that still
//! carries another site's nodes is left alone.

use std::path::Path;
use std::time::Duration;

use r2bx_common::config::{Conf, MachineConfig};
use tracing::{info, warn};

const V2BX_CONFIG: &str = "/etc/V2bX/config.json";

/// Stops V2bX (systemd or OpenRC), deletes its service, program, management
/// command and config. `/etc/V2bX/cert` is kept: nodes set up by older panels
/// may still read their certificates from there.
const REMOVE_SCRIPT: &str = r#"
set +e
[ -e /usr/local/V2bX ] || [ -e /etc/systemd/system/V2bX.service ] || [ -e /etc/init.d/V2bX ] \
  || pgrep -x V2bX >/dev/null 2>&1 || exit 0
if command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now V2bX >/dev/null 2>&1
fi
rm -f /etc/systemd/system/V2bX.service /etc/systemd/system/multi-user.target.wants/V2bX.service
rm -rf /etc/systemd/system/V2bX.service.d
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1
  systemctl reset-failed V2bX >/dev/null 2>&1
fi
if [ -e /etc/init.d/V2bX ]; then
  rc-service V2bX stop >/dev/null 2>&1 || service V2bX stop >/dev/null 2>&1
  rc-update del V2bX default >/dev/null 2>&1
  rm -f /etc/init.d/V2bX
fi
if pgrep -x V2bX >/dev/null 2>&1; then
  pkill -x V2bX >/dev/null 2>&1
  sleep 1
  pkill -9 -x V2bX >/dev/null 2>&1
fi
rm -rf /usr/local/V2bX
rm -f /usr/bin/V2bX /usr/bin/v2bx
if [ -d /etc/V2bX ]; then
  find /etc/V2bX -mindepth 1 -maxdepth 1 ! -name cert -exec rm -rf {} + 2>/dev/null
  rmdir /etc/V2bX 2>/dev/null
fi
echo __REMOVED__
"#;

/// Why V2bX must stay, or `None` when everything it serves is served here.
fn v2bx_still_needed(ours: &[MachineConfig], theirs: Option<&Conf>) -> Option<String> {
    let Some(theirs) = theirs else {
        // No (readable) config: nothing it could still be serving.
        return None;
    };
    if !theirs.nodes.is_empty() {
        return Some(format!("{V2BX_CONFIG} has {} standalone node(s)", theirs.nodes.len()));
    }
    let covered = |m: &MachineConfig| {
        ours.iter()
            .any(|o| o.panel_key() == m.panel_key() && o.machine_id == m.machine_id)
    };
    theirs
        .enabled_machines()
        .iter()
        .find(|m| !covered(m))
        .map(|m| format!("V2bX still serves machine #{} of {}", m.machine_id, m.api_host))
}

/// Remove V2bX if this R2bX has taken over all of its panel machines.
pub async fn remove_replaced_v2bx(conf: &Conf) {
    if !cfg!(target_os = "linux") {
        return;
    }
    let ours = conf.enabled_machines();
    if ours.is_empty() {
        return;
    }
    let present = ["/usr/local/V2bX", "/etc/systemd/system/V2bX.service", "/etc/init.d/V2bX"]
        .iter()
        .any(|p| Path::new(p).exists());
    if !present {
        return;
    }
    let theirs = match Path::new(V2BX_CONFIG).exists() {
        true => match Conf::load_from_path(V2BX_CONFIG) {
            Ok(c) => Some(c),
            Err(e) => {
                warn!("Leftover V2bX kept: cannot read {V2BX_CONFIG} ({e:#}); remove it by hand if unused");
                return;
            }
        },
        false => None,
    };
    if let Some(why) = v2bx_still_needed(&ours, theirs.as_ref()) {
        warn!("Leftover V2bX kept: {why}. Switch that machine to R2bX too, or remove V2bX by hand");
        return;
    }
    let run = tokio::process::Command::new("sh")
        .args(["-c", REMOVE_SCRIPT])
        .kill_on_drop(true)
        .output();
    match tokio::time::timeout(Duration::from_secs(60), run).await {
        Ok(Ok(out)) if String::from_utf8_lossy(&out.stdout).contains("__REMOVED__") => {
            info!("Removed the leftover V2bX: this machine now runs R2bX only");
        }
        Ok(Ok(_)) => {}
        Ok(Err(e)) => warn!("Could not remove the leftover V2bX: {e}"),
        Err(_) => warn!("Removing the leftover V2bX timed out"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn machine(host: &str, id: i64) -> MachineConfig {
        serde_json::from_value(serde_json::json!({
            "ApiHost": host, "MachineID": id, "Token": "t"
        }))
        .unwrap()
    }

    #[test]
    fn keeps_v2bx_only_while_it_serves_something_else() {
        let ours = vec![machine("https://a.example", 1), machine("https://b.example/", 7)];
        let conf = |ms: Vec<MachineConfig>| Conf {
            machine: ms.first().cloned(),
            machines: ms.into_iter().skip(1).collect(),
            ..Conf::default()
        };
        assert_eq!(v2bx_still_needed(&ours, None), None);
        assert_eq!(v2bx_still_needed(&ours, Some(&conf(vec![machine("https://a.example/", 1)]))), None);
        assert_eq!(
            v2bx_still_needed(&ours, Some(&conf(vec![machine("https://a.example", 1), machine("https://b.example", 7)]))),
            None
        );
        // Another site's machine, or the same site's other machine id: keep V2bX.
        assert!(v2bx_still_needed(&ours, Some(&conf(vec![machine("https://c.example", 1)]))).is_some());
        assert!(v2bx_still_needed(&ours, Some(&conf(vec![machine("https://a.example", 2)]))).is_some());
    }
}
