// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Every unit pezate ships (services, timers and paths) is both a refused
//! unit and in the protected-stop list, so a plan can never stop pezate
//! itself, and a unit added later without a list entry fails here. A
//! template unit is checked with an instance name.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

#[test]
fn every_shipped_unit_is_refused_and_protected_from_stop() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/systemd");
    let mut seen = 0;
    for entry in std::fs::read_dir(&dir).expect("packaging/systemd") {
        let name = entry.expect("entry").file_name();
        let name = name.to_str().expect("ASCII unit name").to_string();
        let Some((base, kind)) = name.rsplit_once('.') else {
            panic!("{name} has no unit type");
        };
        assert!(
            ["service", "timer", "path"].contains(&kind),
            "{name}: a new unit type; decide how it is guarded"
        );
        let unit = match base.strip_suffix('@') {
            Some(template) => format!("{template}@x.{kind}"),
            None => name.clone(),
        };
        assert!(
            pezate_unit_policy::is_refused_unit(&unit),
            "{name} is shipped but not a refused unit"
        );
        assert!(
            pezate_unit_policy::is_protected_stop_unit(&unit),
            "{name} is shipped but not protected from stop"
        );
        seen += 1;
    }
    assert!(seen >= 16, "only {seen} units found");
}
