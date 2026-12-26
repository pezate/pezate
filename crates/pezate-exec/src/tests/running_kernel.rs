// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `running_kernel_older`: read only, from the running release and the
//! installed image packages. Never given when either is unknown.

use super::*;

use pezate_ipc::warning::RUNNING_KERNEL_OLDER;

fn images(v: &[(&str, &str)]) -> Vec<(String, String)> {
    v.iter()
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect()
}

fn release(x: &mut Executor<Fake>, r: &str) {
    x.host.kernel = Some(Ok(RunningKernel {
        release: r.into(),
        modules: true,
    }));
}

#[test]
fn older_running_kernel_is_warned_in_status_and_show() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    // The fake runs 6.8.0-48-generic by default.
    x.host.kernel_images = images(&[
        ("linux-image-6.8.0-48-generic", "6.8.0-48.48"),
        ("linux-image-6.8.0-50-generic", "6.8.0-50.51"),
        ("linux-image-generic", "6.8.0.50.51"),
    ]);
    assert_eq!(x.warnings(), [RUNNING_KERNEL_OLDER]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    let shown = x.show("pp-1").unwrap();
    assert_eq!(shown.warnings, [RUNNING_KERNEL_OLDER.to_string()]);
    // In the order of warning::ALL, after host_id_cloned.
    x.set_host_id_cloned(true);
    assert_eq!(
        x.warnings(),
        [pezate_ipc::warning::HOST_ID_CLONED, RUNNING_KERNEL_OLDER]
    );
    // The unsigned image is the running one too.
    x.set_host_id_cloned(false);
    x.host.kernel_images = images(&[
        ("linux-image-unsigned-6.8.0-48-generic", "6.8.0-48.48"),
        ("linux-image-6.8.0-50-generic", "6.8.0-50.51"),
    ]);
    assert_eq!(x.warnings(), [RUNNING_KERNEL_OLDER]);
}

#[test]
fn no_warning_when_newest_or_unknown() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    // Default fake: no images read at all.
    assert!(x.warnings().is_empty());
    // Running the newest.
    x.host.kernel_images = images(&[
        ("linux-image-6.8.0-47-generic", "6.8.0-47.47"),
        ("linux-image-6.8.0-48-generic", "6.8.0-48.48"),
    ]);
    assert!(x.warnings().is_empty());
    // A newer image of another flavour, or only a newer meta package.
    x.host.kernel_images = images(&[
        ("linux-image-6.8.0-48-generic", "6.8.0-48.48"),
        ("linux-image-6.8.0-50-lowlatency", "6.8.0-50.51"),
        ("linux-image-generic", "6.8.0.99.99"),
    ]);
    assert!(x.warnings().is_empty());
    // The running image is not installed: unknown, no warning.
    x.host.kernel_images = images(&[("linux-image-6.8.0-50-generic", "6.8.0-50.51")]);
    assert!(x.warnings().is_empty());
    // The images could not be read.
    x.host.kernel_images = images(&[
        ("linux-image-6.8.0-48-generic", "6.8.0-48.48"),
        ("linux-image-6.8.0-50-generic", "6.8.0-50.51"),
    ]);
    assert_eq!(x.warnings(), [RUNNING_KERNEL_OLDER]);
    x.host.kernel_images_error = Some("dpkg_status_unreadable");
    assert!(x.warnings().is_empty());
    x.host.kernel_images_error = None;
    // The running kernel could not be read, or has no flavour.
    x.host.kernel = Some(Err("osrelease_unreadable"));
    assert!(x.warnings().is_empty());
    release(&mut x, "6.8.0");
    assert!(x.warnings().is_empty());
    release(&mut x, "6.8.0-48-generic");
    assert_eq!(x.warnings(), [RUNNING_KERNEL_OLDER]);
}
