//! `ssync service install|uninstall` — systemd unit management for plain-binary
//! deployments (issue #26). Pure unit rendering + path/mode decisions, with thin
//! `systemctl` wrappers around them.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::Result;

use crate::systemd::{self, Activation, RemoveSpec, UnitFile, UnitSet, hardening};

/// Everything that varies between the user-mode and system-mode unit.
pub struct ServiceSpec<'a> {
    /// Absolute path of the ssync binary to run.
    pub exec: &'a Path,
    /// Config file the daemon runs with (embedded in `ExecStart`).
    pub config_path: &'a Path,
    /// Dirs the sandbox may write: the agents' session dirs plus `data_dir`.
    pub read_write_paths: Vec<PathBuf>,
    /// `Some(name)` renders a system unit with `User=`; `None` a user unit.
    pub user: Option<&'a str>,
}

/// Render the full `ssync.service` unit text for a spec.
pub fn render_unit(spec: &ServiceSpec<'_>) -> String {
    // system units pull network-online.target in; user managers don't have it,
    // so a user unit only orders after it if something else provides it.
    let wants = if spec.user.is_some() {
        "Wants=network-online.target\n"
    } else {
        ""
    };
    let user = spec.user.map(|u| format!("User={u}\n")).unwrap_or_default();
    let wanted_by = if spec.user.is_some() {
        "multi-user.target"
    } else {
        "default.target"
    };
    let rw_paths = spec
        .read_write_paths
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "[Unit]\n\
         Description=ssync coding-agent session sync\n\
         {wants}\
         After=network-online.target\n\
         \n\
         [Service]\n\
         ExecStart=\"{exec}\" --config \"{config}\" daemon\n\
         {user}\
         Restart=on-failure\n\
         RestartSec=5\n\
         Environment=\"MALLOC_ARENA_MAX=2\"\n\
         Environment=\"XDG_RUNTIME_DIR=%t/ssync\"\n\
         RuntimeDirectory=ssync\n\
         ReadWritePaths={rw_paths}\n\
         {hardening}\
         \n\
         [Install]\n\
         WantedBy={wanted_by}\n",
        exec = spec.exec.display(),
        config = spec.config_path.display(),
        hardening = hardening(),
    )
}

const UNIT_NAME: &str = "ssync.service";

pub fn cmd_service_install(
    config_path: &Path,
    config_explicit: bool,
    user: Option<String>,
) -> Result<()> {
    let installed = systemd::install(config_path, config_explicit, user, |config, context| {
        let read_write_paths = config
            .agents
            .iter()
            .map(|a| a.session_dir.clone())
            .chain([config.data_dir.clone()])
            .collect();
        let spec = ServiceSpec {
            exec: context.exec,
            config_path: context.config_path,
            read_write_paths,
            user: context.user,
        };
        let contents = render_unit(&spec);
        Ok(UnitSet {
            files: vec![UnitFile {
                name: UNIT_NAME,
                contents,
            }],
            write_paths: spec.read_write_paths,
            activation: Activation::Restart(UNIT_NAME),
        })
    })?;

    if installed.user_mode {
        // without linger the user manager (and the daemon with it) dies at
        // logout and is absent after boot until the next login. Best effort:
        // needs a logind session, which sandboxes and CI lack.
        let lingered = Command::new("loginctl")
            .arg("enable-linger")
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        if !lingered {
            eprintln!(
                "ssync: could not enable linger; the daemon stops at logout — \
                 run `loginctl enable-linger` manually"
            );
        }
    }

    let scope = if installed.user_mode { "--user " } else { "" };
    let unit_path = installed.unit_dir.join(UNIT_NAME);
    println!("installed and started {}", unit_path.display());
    println!("check: systemctl {scope}status ssync");
    Ok(())
}

pub fn cmd_service_uninstall() -> Result<()> {
    let path = systemd::remove(RemoveSpec {
        primary: UNIT_NAME,
        files: &[UNIT_NAME],
        missing_action: "uninstall",
    })?;
    println!("removed {}", path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(user: Option<&'static str>) -> ServiceSpec<'static> {
        ServiceSpec {
            exec: Path::new("/opt/bin/ssync"),
            config_path: Path::new("/home/alice/.config/ssync/config.toml"),
            read_write_paths: vec![
                PathBuf::from("/home/alice/.pi/agent/sessions"),
                PathBuf::from("/home/alice/.local/share/ssync"),
            ],
            user,
        }
    }

    #[test]
    fn user_unit_runs_daemon_with_config() {
        let unit = render_unit(&spec(None));
        assert!(unit.contains(
            "ExecStart=\"/opt/bin/ssync\" --config \"/home/alice/.config/ssync/config.toml\" daemon"
        ));
        assert!(unit.contains("WantedBy=default.target"));
        assert!(!unit.contains("\nUser="));
        // user managers have no network-online.target to pull in
        assert!(!unit.contains("Wants=network-online.target"));
    }

    #[test]
    fn system_unit_sets_user_and_system_target() {
        let unit = render_unit(&spec(Some("alice")));
        assert!(unit.contains("\nUser=alice\n"));
        assert!(unit.contains("WantedBy=multi-user.target"));
        assert!(unit.contains("Wants=network-online.target"));
    }

    #[test]
    fn unit_opens_exactly_the_needed_write_paths() {
        let unit = render_unit(&spec(None));
        // full line: nothing beyond the spec'd paths may be writable
        assert!(unit.contains(
            "\nReadWritePaths=/home/alice/.pi/agent/sessions /home/alice/.local/share/ssync\n"
        ));
    }

    /// The sandbox contract, asserted independently of the data file — a
    /// deliberate second copy, the way nix/module-contract-test.nix is one for
    /// the nix modules. Weakening a property in `systemd-hardening.toml` must
    /// fail here, so the plain-binary tier does not depend on `nix flake check`
    /// (DECISIONS §11) to notice. Before this existed, 20 of the 26 properties
    /// could be weakened with the whole suite staying green.
    #[test]
    fn unit_carries_the_hardening_contract() {
        let unit = render_unit(&spec(None));
        for property in [
            "AmbientCapabilities=",
            "CapabilityBoundingSet=",
            "LockPersonality=yes",
            "MemoryDenyWriteExecute=yes",
            "NoNewPrivileges=yes",
            "PrivateDevices=yes",
            "PrivateTmp=yes",
            "ProcSubset=pid",
            "ProtectClock=yes",
            "ProtectControlGroups=yes",
            "ProtectHome=read-only",
            "ProtectHostname=yes",
            "ProtectKernelLogs=yes",
            "ProtectKernelModules=yes",
            "ProtectKernelTunables=yes",
            "ProtectProc=invisible",
            "ProtectSystem=strict",
            "RemoveIPC=yes",
            "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK",
            "RestrictNamespaces=yes",
            "RestrictRealtime=yes",
            "RestrictSUIDSGID=yes",
            "SystemCallArchitectures=native",
            "SystemCallErrorNumber=EPERM",
            "SystemCallFilter=@system-service",
            "SystemCallFilter=~@privileged",
            "SystemCallFilter=~@resources",
            "UMask=0077",
        ] {
            assert!(
                unit.contains(&format!("\n{property}\n")),
                "missing {property} in unit:\n{unit}"
            );
        }
    }

    /// Nothing in the data file may go unrendered: a property the renderer
    /// drops would silently leave the sandbox weaker than the file claims.
    #[test]
    fn every_hardening_property_reaches_the_unit() {
        let unit = render_unit(&spec(None));
        for line in hardening().lines() {
            assert!(unit.contains(line), "missing {line} in unit:\n{unit}");
        }
    }

    #[test]
    fn unit_carries_runtime_environment() {
        let unit = render_unit(&spec(None));
        for needle in [
            "RuntimeDirectory=ssync",
            "Environment=\"XDG_RUNTIME_DIR=%t/ssync\"",
            "Environment=\"MALLOC_ARENA_MAX=2\"",
        ] {
            assert!(unit.contains(needle), "missing {needle} in unit:\n{unit}");
        }
    }

    /// The nix modules must keep importing the shared data file rather than
    /// growing their own copy: an inlined property drifts silently, and the
    /// old name-only comparison could not see a changed value at all.
    #[test]
    fn nix_modules_import_the_shared_hardening_data() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let keys: Vec<&str> = hardening()
            .lines()
            .filter_map(|line| line.split_once('='))
            .map(|(key, _)| key)
            .collect();
        for module in ["nix/nixos-module.nix", "nix/hm-module.nix"] {
            let nix = std::fs::read_to_string(root.join(module)).unwrap();
            assert!(
                nix.contains("importTOML ../crates/ssync/systemd-hardening.toml"),
                "{module} no longer imports the shared hardening data"
            );
            for key in &keys {
                assert!(
                    !nix.contains(&format!("{key} =")),
                    "{module} inlines hardening property {key} instead of importing it"
                );
            }
        }
    }
}
