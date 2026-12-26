// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The executor runs with `ProtectHome=` and `PrivateTmp=`: what it sees
//! at `/home`, `/root`, `/tmp` and `/var/tmp` is its sandbox's own
//! version, not the host's. A file step there is refused by the allow
//! list check (`path_not_allowed`), even when `[allow] file_paths` covers
//! it, so a write never lands in a private or hidden copy.

use super::*;

fn file(path: &str) -> Step {
    Step::File(FileStep {
        path: path.into(),
        before_sha256: None,
        content: "x".into(),
    })
}

#[test]
fn the_list_is_fixed() {
    assert_eq!(SANDBOX_PRIVATE_DIRS, ["/home", "/root", "/tmp", "/var/tmp"]);
}

#[test]
fn whole_components_at_or_below_each_directory() {
    for p in [
        "/tmp",
        "/tmp/x",
        "/tmp/a/b.conf",
        "/var/tmp",
        "/var/tmp/x",
        "/home",
        "/home/u/x",
        "/root",
        "/root/x",
    ] {
        assert!(in_sandbox_private_dir(p), "{p}");
    }
    for p in [
        "/tmpx",
        "/tmpx/a",
        "/var/tmpx/a",
        "/var/x/tmp",
        "/srv/tmp/a",
        "/data/home/a",
        "/rootfs/a",
        "/var",
    ] {
        assert!(!in_sandbox_private_dir(p), "{p}");
    }
    // The allow list's answer: an entry that covers the place, even `/`'s
    // children such as `/var`, does not allow it.
    let all = vec!["/var".to_string(), "/tmp".to_string(), "/srv".to_string()];
    assert!(!allowed_file_target(&all, "/var/tmp/x"));
    assert!(!allowed_file_target(&all, "/tmp/x"));
    assert!(allowed_file_target(&all, "/var/lib/app/x"));
    assert!(allowed_file_target(&all, "/srv/app/x"));
    assert!(!allowed_file_target(&[], "/srv/app/x"));
}

#[test]
fn v1_refuses_a_file_step_in_a_place_the_sandbox_replaces() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.cfg.file_allow = vec!["/tmp".into(), "/var".into(), "/srv".into()];
    for (i, p) in ["/tmp/app.conf", "/var/tmp/app/app.conf"]
        .into_iter()
        .enumerate()
    {
        let id = format!("pp-{i}");
        assert_eq!(
            submit(&mut x, &procedure(&id, vec![file(p)])),
            Err(no("path_not_allowed")),
            "{p}"
        );
        assert_eq!(x.state(&id), None, "{p}: nothing stored");
    }
    // Homes stay refused as places a file step may never write, before the
    // allow list is asked.
    x.cfg.file_allow = vec!["/home".into(), "/root".into()];
    for p in ["/home/u/app.conf", "/root/app.conf"] {
        assert_eq!(
            submit(&mut x, &procedure("pp-9", vec![file(p)])),
            Err(no("refused_path")),
            "{p}"
        );
    }
    // Next to them, the same allow list still allows.
    x.cfg.file_allow = vec!["/var".into(), "/srv".into()];
    assert!(submit(
        &mut x,
        &procedure("pp-5", vec![file("/var/lib/app/app.conf")])
    )
    .is_ok());
    assert!(submit(&mut x, &procedure("pp-6", vec![file("/srv/app/app.conf")])).is_ok());
}
