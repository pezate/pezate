// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The parts of the configuration (`pezate_config::Config`) that the
//! executor (`pezate_exec::Config`) takes.
//!
//! The conversion lives here, in the daemon that depends on both crates,
//! so that `pezate-config` does not depend on `pezate-exec`: the root tool
//! `pezate-config-apply` links `pezate-config` and must link only the
//! configuration and plan-model checks.

/// What the executor takes from the configuration.
///
/// The other fields of `pezate_exec::Config` come from elsewhere:
/// `host_id` from the host, `format` from the host's package manager,
/// `signers` from the keys read from `approval.signers`, and
/// `max_pending` from the daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecSettings {
    /// `allow.file_paths`, unchanged.
    pub file_allow: Vec<String>,
    /// `allow.units`, unchanged.
    pub unit_allow: Vec<String>,
    /// `allow.packages`, unchanged.
    pub package_allow: Vec<String>,
    /// `allow.packages_all_security`.
    pub packages_all_security: bool,
    /// The names of `healthcheck.profiles`, in order.
    pub healthcheck_allow: Vec<String>,
    /// `approval.second_signer`.
    pub second_signer: pezate_exec::SecondSigner,
    /// `rollback.mode`.
    pub rollback_mode: pezate_exec::RollbackMode,
    /// `healthcheck.second_check_after`, in seconds.
    pub second_check_after: u64,
    /// `healthcheck.settle`, `ignore_ports` and `ignore_units`.
    pub defaults: pezate_exec::DefaultChecks,
    /// `snapshot.backend`. `none` only when the file says so.
    pub restore_backend: pezate_exec::RestoreBackend,
    /// `host.protection_level`, as declared (not declared or invalid
    /// included: the executor treats both as `PL2`).
    pub protection_level: pezate_exec::Declaration,
    /// `repositories.custom_packages`.
    pub custom_packages: pezate_exec::CustomPackages,
}

impl ExecSettings {
    /// Overwrite the matching fields of an executor configuration.
    pub fn apply(self, cfg: &mut pezate_exec::Config) {
        cfg.file_allow = self.file_allow;
        cfg.unit_allow = self.unit_allow;
        cfg.package_allow = self.package_allow;
        cfg.packages_all_security = self.packages_all_security;
        cfg.healthcheck_allow = self.healthcheck_allow;
        cfg.second_signer = self.second_signer;
        cfg.rollback_mode = self.rollback_mode;
        cfg.second_check_after = self.second_check_after;
        cfg.defaults = self.defaults;
        cfg.restore_backend = self.restore_backend;
        cfg.protection_level = self.protection_level;
        cfg.custom_packages = self.custom_packages;
    }
}

/// What the executor needs from `cfg`.
pub fn exec_settings(cfg: &pezate_config::Config) -> ExecSettings {
    ExecSettings {
        file_allow: cfg.allow.file_paths.clone(),
        unit_allow: cfg.allow.units.clone(),
        package_allow: cfg.allow.packages.clone(),
        packages_all_security: cfg.allow.packages_all_security,
        healthcheck_allow: cfg
            .healthcheck
            .profiles
            .iter()
            .map(|p| p.name.clone())
            .collect(),
        second_signer: match cfg.approval.second_signer {
            pezate_config::SecondSigner::Same => pezate_exec::SecondSigner::Same,
            pezate_config::SecondSigner::Other => pezate_exec::SecondSigner::Other,
        },
        rollback_mode: match cfg.rollback.mode {
            pezate_config::RollbackMode::Auto => pezate_exec::RollbackMode::Auto,
            pezate_config::RollbackMode::Manual => pezate_exec::RollbackMode::Manual,
        },
        second_check_after: cfg.healthcheck.second_check_after,
        defaults: pezate_exec::DefaultChecks {
            settle: cfg.healthcheck.settle,
            ignore_ports: cfg.healthcheck.ignore_ports.clone(),
            ignore_units: cfg.healthcheck.ignore_units.clone(),
        },
        restore_backend: match cfg.snapshot.backend {
            pezate_config::SnapshotBackend::Snapper => pezate_exec::RestoreBackend::Snapper,
            pezate_config::SnapshotBackend::None => pezate_exec::RestoreBackend::None,
            pezate_config::SnapshotBackend::DiffBackup => pezate_exec::RestoreBackend::DiffBackup,
        },
        protection_level: cfg.host.protection_level,
        custom_packages: match cfg.repositories.custom_packages {
            pezate_config::CustomPackages::Mark => pezate_exec::CustomPackages::Mark,
            pezate_config::CustomPackages::Refuse => pezate_exec::CustomPackages::Refuse,
        },
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use pezate_pkgver::Format;

    fn ok(s: &str) -> pezate_config::Config {
        pezate_config::parse(s.as_bytes()).unwrap()
    }

    #[test]
    fn exec_settings_mapping() {
        let c = ok("[approval]\nsecond_signer = \"other\"\n\
             [allow]\nunits = [\"nginx.service\", \"ssh.service\"]\n\
             packages = [\"nginx\", \"openssl\"]\npackages_all_security = true\n\
             file_paths = [\"/etc/nginx\", \"/srv/www\"]\n");
        let x = exec_settings(&c);
        assert_eq!(x.file_allow, ["/etc/nginx", "/srv/www"]);
        assert_eq!(x.unit_allow, ["nginx.service", "ssh.service"]);
        assert_eq!(x.package_allow, ["nginx", "openssl"]);
        assert!(x.packages_all_security);
        assert_eq!(x.second_signer, pezate_exec::SecondSigner::Other);

        let mut cfg = pezate_exec::Config {
            host_id: "0".repeat(32),
            format: Format::Deb,
            signers: Vec::new(),
            second_signer: pezate_exec::SecondSigner::Same,
            max_pending: 4,
            file_allow: vec!["/old".to_string()],
            unit_allow: vec!["old.service".to_string()],
            package_allow: vec!["old".to_string()],
            packages_all_security: false,
            healthcheck_allow: vec!["old".to_string()],
            rollback_mode: pezate_exec::RollbackMode::Manual,
            second_check_after: 1,
            defaults: pezate_exec::DefaultChecks {
                settle: 1,
                ignore_ports: vec![1],
                ignore_units: vec!["old.service".into()],
            },
            restore_backend: pezate_exec::RestoreBackend::None,
            protection_level: pezate_exec::Declaration::Invalid,
            custom_packages: pezate_exec::CustomPackages::Refuse,
        };
        x.apply(&mut cfg);
        assert_eq!(cfg.custom_packages, pezate_exec::CustomPackages::Mark);
        assert_eq!(cfg.protection_level, pezate_exec::Declaration::NotDeclared);
        assert_eq!(cfg.restore_backend, pezate_exec::RestoreBackend::Snapper);
        assert_eq!(cfg.rollback_mode, pezate_exec::RollbackMode::Auto);
        assert_eq!(cfg.file_allow, ["/etc/nginx", "/srv/www"]);
        assert_eq!(cfg.unit_allow, ["nginx.service", "ssh.service"]);
        assert_eq!(cfg.package_allow, ["nginx", "openssl"]);
        assert!(cfg.packages_all_security);
        assert!(cfg.healthcheck_allow.is_empty());
        assert_eq!(cfg.second_signer, pezate_exec::SecondSigner::Other);
        assert_eq!(cfg.max_pending, 4);
        assert_eq!(cfg.second_check_after, 300);
        assert_eq!(cfg.defaults, pezate_exec::DefaultChecks::default());

        let d = exec_settings(&ok(""));
        assert!(d.file_allow.is_empty());
        assert!(d.unit_allow.is_empty());
        assert!(d.package_allow.is_empty());
        assert!(!d.packages_all_security);
        assert_eq!(d.second_signer, pezate_exec::SecondSigner::Same);
        assert_eq!(d.rollback_mode, pezate_exec::RollbackMode::Auto);
        assert_eq!(d.restore_backend, pezate_exec::RestoreBackend::Snapper);
        for (text, want) in [
            ("[snapshot]\n", pezate_exec::RestoreBackend::Snapper),
            (
                "[snapshot]\nbackend = \"snapper\"\n",
                pezate_exec::RestoreBackend::Snapper,
            ),
            (
                "[snapshot]\nbackend = \"none\"\n",
                pezate_exec::RestoreBackend::None,
            ),
        ] {
            assert_eq!(exec_settings(&ok(text)).restore_backend, want, "{text}");
        }
        assert_eq!(d.custom_packages, pezate_exec::CustomPackages::Mark);
        for (text, want) in [
            ("[repositories]\n", pezate_exec::CustomPackages::Mark),
            (
                "[repositories]\ncustom_packages = \"mark\"\n",
                pezate_exec::CustomPackages::Mark,
            ),
            (
                "[repositories]\ncustom_packages = \"refuse\"\n",
                pezate_exec::CustomPackages::Refuse,
            ),
        ] {
            assert_eq!(exec_settings(&ok(text)).custom_packages, want, "{text}");
        }
        let m = exec_settings(&ok("[rollback]\nmode = \"manual\"\n"));
        assert_eq!(m.rollback_mode, pezate_exec::RollbackMode::Manual);
        let h = exec_settings(&ok("[healthcheck]\nsecond_check_after = \"30s\"\n"));
        assert_eq!(h.second_check_after, 30);
        let p = exec_settings(&ok(
            "[healthcheck]\nprofiles = [\"nginx\", \"api\"]\nnet_profiles = [\"api\"]\n",
        ));
        assert_eq!(p.healthcheck_allow, ["nginx", "api"]);
        let d = exec_settings(&ok("[healthcheck]\nsettle = \"90s\"\n\
             ignore_ports = [111]\nignore_units = [\"rpc-statd.service\"]\n"));
        assert_eq!(
            d.defaults,
            pezate_exec::DefaultChecks {
                settle: 90,
                ignore_ports: vec![111],
                ignore_units: vec!["rpc-statd.service".into()],
            }
        );
    }
}
