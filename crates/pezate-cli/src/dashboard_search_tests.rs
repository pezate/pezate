// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The line at the top of the dashboard (a search for updates, its
//! progress and its result), the words of the warnings, the Details page
//! and the help's list of commands.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

fn unit(
    active: &'static str,
    result: &'static str,
    started: i64,
    exited: Option<i64>,
) -> units::UnitLast {
    units::UnitLast {
        active_state: active,
        result,
        started: Some(started),
        exited,
        left_inactive: Some(started),
    }
}

fn idle(exited: i64) -> units::UnitLast {
    unit("inactive", units::SUCCESS, exited - 5, Some(exited))
}

/// The units when nothing ran since `T0 - 600`.
fn at_rest() -> Units {
    Units {
        fetch: Some(idle(T0 - 900)),
        scan: Some(idle(T0 - 900)),
        collect: Some(idle(T0 - 880)),
        plan: Some(idle(T0 - 870)),
        ..Units::default()
    }
}

/// A model after one read of each of `reads` (the plans, the units, the
/// time of the read).
fn model_after(reads: Vec<(Vec<PlanStatus>, Units, i64)>) -> Model {
    let fake = Fake::one(status(vec![], &[]));
    let mut m = Model::new();
    for (plans, units, now) in reads {
        let s = status(plans.clone(), &[]);
        m.update(
            Snapshot {
                exec: Ok((s, plans)),
                local: Local {
                    units,
                    now: Some(now),
                    ..Local::default()
                },
            },
            &fake,
        );
    }
    m
}

#[test]
fn a_search_shows_its_step_then_its_result_for_ten_minutes() {
    let mut fetching = at_rest();
    fetching.fetch = Some(unit("activating", units::SUCCESS, T0, None));
    let mut collecting = at_rest();
    collecting.fetch = Some(idle(T0 + 60));
    collecting.collect = Some(unit("activating", units::SUCCESS, T0 + 61, None));
    let mut planning = collecting.clone();
    planning.collect = Some(idle(T0 + 90));
    planning.plan = Some(unit("activating", units::SUCCESS, T0 + 91, None));
    let mut done = planning.clone();
    done.plan = Some(idle(T0 + 120));
    let new = vec![plan(ID_A, State::Pending)];
    let mut m = model_after(vec![(vec![], at_rest(), T0 - 10)]);
    assert_eq!(m.top_line(), None);
    let fake = Fake::one(status(vec![], &[]));
    let step = |m: &mut Model, plans: Vec<PlanStatus>, u: Units, now: i64| {
        let s = status(plans.clone(), &[]);
        m.update(
            Snapshot {
                exec: Ok((s, plans)),
                local: Local {
                    units: u,
                    now: Some(now),
                    ..Local::default()
                },
            },
            &fake,
        );
        m.top_line()
    };
    assert_eq!(
        step(&mut m, vec![], fetching, T0 + 5).as_deref(),
        Some("Running: looking for updates since 08:00Z, 1/3 download (may take 10+ min)")
    );
    assert_eq!(
        step(&mut m, vec![], collecting, T0 + 65).as_deref(),
        Some("Running: looking for updates since 08:00Z, 2/3 reading the data")
    );
    assert_eq!(
        step(&mut m, vec![], planning, T0 + 95).as_deref(),
        Some("Running: looking for updates since 08:00Z, 3/3 planning")
    );
    // A timer's search shows its result when it made a new plan.
    assert_eq!(
        step(&mut m, new.clone(), done.clone(), T0 + 125).as_deref(),
        Some("OK Search finished at 08:02Z: 1 new, listed below.")
    );
    assert!(m
        .events
        .iter()
        .any(|e| e.text == "OK Search finished at 08:02Z: 1 new, listed below."));
    assert!(step(
        &mut m,
        new.clone(),
        done.clone(),
        T0 + 125 + RESULT_KEPT - 1
    )
    .is_some());
    assert_eq!(step(&mut m, new, done, T0 + 125 + RESULT_KEPT), None);
}

#[test]
fn a_timers_search_without_news_says_nothing_but_a_watched_one_does() {
    let mut fetching = at_rest();
    fetching.fetch = Some(unit("activating", units::SUCCESS, T0, None));
    let mut done = at_rest();
    done.fetch = Some(idle(T0 + 60));
    done.collect = Some(idle(T0 + 70));
    done.plan = Some(idle(T0 + 80));
    let m = model_after(vec![
        (vec![], at_rest(), T0 - 10),
        (vec![], fetching.clone(), T0 + 5),
        (vec![], done.clone(), T0 + 90),
    ]);
    assert_eq!(m.top_line(), None);
    // Asked for from the screen: the result is shown, whatever it is.
    let mut m = model_after(vec![(vec![], at_rest(), T0 - 10)]);
    m.watch_search(Some(T0 - 5));
    let fake = Fake::one(status(vec![], &[]));
    for (u, now) in [(fetching, T0 + 5), (done.clone(), T0 + 90)] {
        m.update(
            Snapshot {
                exec: Ok((status(vec![], &[]), vec![])),
                local: Local {
                    units: u,
                    now: Some(now),
                    ..Local::default()
                },
            },
            &fake,
        );
    }
    assert_eq!(
        m.top_line().as_deref(),
        Some("OK Search finished at 08:01Z: no new plan.")
    );
    // Over before a read saw it run: the end is still seen.
    let mut m = model_after(vec![(vec![], at_rest(), T0 - 10)]);
    m.watch_search(Some(T0 - 5));
    m.update(
        Snapshot {
            exec: Ok((status(vec![], &[]), vec![])),
            local: Local {
                units: done,
                now: Some(T0 + 90),
                ..Local::default()
            },
        },
        &fake,
    );
    assert_eq!(
        m.top_line().as_deref(),
        Some("OK Search finished at 08:01Z: no new plan.")
    );
}

#[test]
fn a_fetch_that_did_not_download_is_not_no_new_plan() {
    let result = |idle_now: Option<units::FetchIdle>, collect_result: &'static str| {
        let mut fetching = at_rest();
        fetching.fetch = Some(unit("activating", units::SUCCESS, T0, None));
        let mut done = at_rest();
        done.fetch = Some(idle(T0 + 60));
        done.fetch_idle = idle_now;
        done.collect = Some(unit("inactive", collect_result, T0 + 61, Some(T0 + 70)));
        done.plan = Some(idle(T0 + 80));
        let mut m = model_after(vec![(vec![], at_rest(), T0 - 10)]);
        m.watch_search(Some(T0 - 5));
        let fake = Fake::one(status(vec![], &[]));
        for (u, now) in [(fetching, T0 + 5), (done, T0 + 90)] {
            m.update(
                Snapshot {
                    exec: Ok((status(vec![], &[]), vec![])),
                    local: Local {
                        units: u,
                        now: Some(now),
                        ..Local::default()
                    },
                },
                &fake,
            );
        }
        m.top_line().unwrap()
    };
    assert_eq!(
        result(Some(units::FetchIdle::BackingOff(None)), units::SUCCESS),
        words::TOP_END_BACKING_OFF
    );
    assert!(result(Some(units::FetchIdle::NothingDue), units::SUCCESS)
        .starts_with("OK Search ended 08:01Z: data is recent"));
    assert!(result(None, "exit-code").starts_with("STOP "));
}

/// Who began a search, or chose it on the screen.
#[derive(Clone, Copy)]
enum By {
    /// Asked for from the screen before it began.
    Asked,
    /// Started by a timer, and nobody chose it.
    Timer,
    /// Started by a timer, and chosen on the screen ("Look for updates
    /// now") after the first read, while it went on.
    Chosen,
}

/// The line a search ends with after the reads of `reads` (the units and
/// the time of each read), with the collector's status `collector`;
/// begun or chosen as `by` says.
fn ended_with(
    reads: Vec<(Units, i64)>,
    collector: Option<pezate_plan_model::collect_status::CollectStatus>,
    by: By,
) -> Option<String> {
    let mut m = model_after(vec![(vec![], at_rest(), T0 - 10)]);
    if matches!(by, By::Asked) {
        m.watch_search(Some(T0 - 5));
    }
    let fake = Fake::one(status(vec![], &[]));
    for (i, (u, now)) in reads.into_iter().enumerate() {
        m.update(
            Snapshot {
                exec: Ok((status(vec![], &[]), vec![])),
                local: Local {
                    units: u,
                    now: Some(now),
                    collector: collector
                        .clone()
                        .map(|c| crate::status::collector::Collector {
                            status: Some(c),
                            warnings: Vec::new(),
                            now: Some(now),
                        }),
                    ..Local::default()
                },
            },
            &fake,
        );
        if i == 0 && matches!(by, By::Chosen) {
            m.watch_search(Some(now));
        }
    }
    m.top_line()
}

#[test]
fn a_search_asked_for_here_whose_planner_did_not_run_says_so() {
    let mut fetching = at_rest();
    fetching.fetch = Some(unit("activating", units::SUCCESS, T0, None));
    // The fetcher and the collector ran; the planner did not start (its
    // condition was not met), so only SEARCH_GAP ends the search.
    let mut skipped = at_rest();
    skipped.fetch = Some(idle(T0 + 60));
    skipped.collect = Some(idle(T0 + 70));
    let reads = vec![
        (fetching.clone(), T0 + 5),
        (skipped.clone(), T0 + 90),
        (skipped.clone(), T0 + 5 + SEARCH_GAP),
    ];
    assert_eq!(
        ended_with(reads.clone(), None, By::Asked).as_deref(),
        Some("WARN Search ended 08:01Z: the planning step did not run. See Flow.")
    );
    // Before SEARCH_GAP it still runs.
    assert!(ended_with(reads[..2].to_vec(), None, By::Asked)
        .unwrap()
        .starts_with("Running: "));
    // Nothing was due to download: still the planner that did not run.
    let mut recent = skipped.clone();
    recent.fetch_idle = Some(units::FetchIdle::NothingDue);
    let recent_reads = vec![
        (fetching.clone(), T0 + 5),
        (recent.clone(), T0 + 5 + SEARCH_GAP),
    ];
    assert!(ended_with(recent_reads.clone(), None, By::Asked)
        .unwrap()
        .contains("the planning step did not run"));
    // A timer's search chosen on the screen while it went on ("Look for
    // updates now" while it ran) is shown to a person too: it says so.
    assert_eq!(
        ended_with(reads.clone(), None, By::Chosen).as_deref(),
        Some("WARN Search ended 08:01Z: the planning step did not run. See Flow.")
    );
    assert!(ended_with(recent_reads.clone(), None, By::Chosen)
        .unwrap()
        .contains("the planning step did not run"));
    // A timer's search nobody chose, in the same state, says nothing of it.
    assert_eq!(ended_with(reads, None, By::Timer), None);
    assert_eq!(ended_with(recent_reads, None, By::Timer), None);
    // In Japanese.
    assert_eq!(
        words::t(Lang::Ja, words::TOP_END_PLAN_NOT_RUN),
        "WARN \u{9014}\u{4e2d}\u{3067}\u{7d42}\u{308f}\u{308a}\u{307e}\u{3057}\u{305f}\u{ff08}{time}\u{ff09}: \u{5206}\u{6790}\u{5f79}\u{306f}\u{672a}\u{5b9f}\u{884c}\u{ff08}\u{51e6}\u{7406}\u{306e}\u{6d41}\u{308c}\u{306e}\u{6b04}\u{ff09}\u{3002}"
    );
}

#[test]
fn name_not_found_is_said_only_when_every_source_failed_so() {
    use pezate_plan_model::collect_status::FETCH_RESOLVE_FAILED;
    let mut fetching = at_rest();
    fetching.fetch = Some(unit("activating", units::SUCCESS, T0, None));
    let mut done = at_rest();
    done.fetch = Some(unit("failed", "exit-code", T0, Some(T0 + 60)));
    done.collect = Some(idle(T0 + 70));
    done.plan = Some(idle(T0 + 80));
    let reads = vec![(fetching, T0 + 5), (done, T0 + 90)];
    let with = |codes: [Option<&str>; 2]| {
        let mut c = crate::status::collector::tests::fixture();
        for (x, code) in c.sources.iter_mut().zip(codes) {
            x.fetch_last_failure = code.map(str::to_string);
        }
        ended_with(reads.clone(), Some(c), By::Asked).unwrap()
    };
    let resolve = Some(FETCH_RESOLVE_FAILED);
    let connect = Some("fetch_connect_failed");
    assert_eq!(
        with([resolve, resolve]),
        "WARN Search ended 08:01Z: no download, name not found. Check the DNS."
    );
    assert_eq!(
        with([connect, connect]),
        "WARN Search ended 08:01Z: no download, no connection. Check the network."
    );
    // One source fetched, or failing otherwise: the download failed.
    let failed = "WARN Search ended 08:01Z: a download failed, so results may be out of date.";
    assert_eq!(with([resolve, None]), failed);
    assert_eq!(with([None, connect]), failed);
    assert_eq!(with([resolve, connect]), failed);
    assert_eq!(with([None, None]), failed);
}

/// The collector's status as a real install wrote it, before the
/// collector took the reason from the feed's other input, after a fetch
/// in which both of the fetcher's inputs failed to resolve their names
/// (`ubuntu-osv` and `crates-io-osv`): the one feed (`ubuntu-usn`) was
/// read again from a USN database the fetcher has no row for, so no
/// source carries `fetch_failures` or `fetch_last_failure`; the language
/// index is not a source; `fetch_last_run` has no failing source
/// skipped.
const BOTH_INPUTS_UNRESOLVED: &str = r#"{
  "fetch_last_run": {"due": 2, "failing": 0, "started": "2027-01-02T12:15:11Z"},
  "lang_osv_index": {
    "generated_at": null,
    "last_attempt": "2027-01-02T12:15:26Z",
    "last_result": "fetch_no_success",
    "last_written": null,
    "records": null
  },
  "os_support": {
    "checked": "2027-01-02",
    "eol": "2029-05-31",
    "eol_esm": "2034-04-25",
    "eol_lts": null,
    "eol_server": "2029-05-31",
    "os": "ubuntu",
    "reason": null,
    "release": "noble",
    "schema": "pezate-os-support/1",
    "status": "supported"
  },
  "schema": "pezate-collect-status/1",
  "sources": [
    {
      "last_attempt": "2027-01-02T12:15:26Z",
      "last_import": {"at": "2027-01-02T12:15:26Z", "skipped": 0, "skipped_code": null},
      "last_result": "fetch_no_success",
      "last_success": null,
      "newest_published": null,
      "osv_fallback": "osv_release_empty",
      "records": null,
      "source": "ubuntu-usn"
    }
  ],
  "written": "2027-01-02T12:15:26Z"
}"#;

/// With the status of a real install whose fetch failed for every input
/// ([`BOTH_INPUTS_UNRESOLVED`]), the reason of no source can be read
/// from the collector's status (the Flow pane shows no reason either:
/// the fetcher failed, with the collector's warnings): the download
/// failed, not a name that was not found. Given the reason on its one
/// source, it is said.
#[test]
fn a_real_status_without_a_fetch_reason_is_the_download_failed() {
    use pezate_plan_model::collect_status::{CollectStatus, FETCH_RESOLVE_FAILED};
    let real: CollectStatus = serde_json::from_str(BOTH_INPUTS_UNRESOLVED).unwrap();
    assert_eq!(real.sources.len(), 1);
    assert_eq!(real.sources[0].fetch_last_failure, None);
    let mut fetching = at_rest();
    fetching.fetch = Some(unit("activating", units::SUCCESS, T0, None));
    let mut done = at_rest();
    done.fetch = Some(unit("failed", "exit-code", T0, Some(T0 + 60)));
    done.collect = Some(idle(T0 + 70));
    let reads = vec![
        (fetching, T0 + 5),
        (done.clone(), T0 + 90),
        (done, T0 + 5 + SEARCH_GAP),
    ];
    for by in [By::Asked, By::Chosen, By::Timer] {
        assert_eq!(
            ended_with(reads.clone(), Some(real.clone()), by).as_deref(),
            Some("WARN Search ended 08:01Z: a download failed, so results may be out of date.")
        );
    }
    let mut told = real;
    told.sources[0].fetch_failures = Some(1);
    told.sources[0].fetch_last_failure = Some(FETCH_RESOLVE_FAILED.to_string());
    assert_eq!(
        ended_with(reads, Some(told), By::Chosen).as_deref(),
        Some("WARN Search ended 08:01Z: no download, name not found. Check the DNS.")
    );
}

/// The same fetch as the collector now writes it: the feed carries the
/// row of its OSV input, and the language index that of `crates-io-osv`.
/// Every input failed to resolve its name, so that is said; the index's
/// input failing otherwise, or fetched, makes it the download failed.
#[test]
fn every_input_unresolved_in_the_status_is_name_not_found() {
    use pezate_plan_model::collect_status::{CollectStatus, FETCH_RESOLVE_FAILED};
    let now = BOTH_INPUTS_UNRESOLVED
        .replace(
            r#""last_attempt": "2027-01-02T12:15:26Z",
      "last_import""#,
            r#""fetch_failures": 1,
      "fetch_last_failure": "fetch_resolve_failed",
      "last_attempt": "2027-01-02T12:15:26Z",
      "last_import""#,
        )
        .replace(
            r#""generated_at": null,"#,
            r#""fetch_failures": 1,
    "fetch_last_failure": "fetch_resolve_failed",
    "generated_at": null,"#,
        );
    let status = CollectStatus::parse(
        &pezate_plan_model::canonical_of(&serde_json::from_str::<CollectStatus>(&now).unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        status.sources[0].fetch_last_failure.as_deref(),
        Some(FETCH_RESOLVE_FAILED)
    );
    let lang = status.lang_osv_index.clone().unwrap();
    assert_eq!(
        lang.fetch_last_failure.as_deref(),
        Some(FETCH_RESOLVE_FAILED)
    );
    let mut fetching = at_rest();
    fetching.fetch = Some(unit("activating", units::SUCCESS, T0, None));
    let mut done = at_rest();
    done.fetch = Some(unit("failed", "exit-code", T0, Some(T0 + 60)));
    done.collect = Some(idle(T0 + 70));
    let reads = vec![
        (fetching, T0 + 5),
        (done.clone(), T0 + 90),
        (done, T0 + 5 + SEARCH_GAP),
    ];
    let end = |c: CollectStatus| ended_with(reads.clone(), Some(c), By::Chosen).unwrap();
    assert_eq!(
        end(status.clone()),
        "WARN Search ended 08:01Z: no download, name not found. Check the DNS."
    );
    let failed = "WARN Search ended 08:01Z: a download failed, so results may be out of date.";
    let with_lang = |n: Option<u32>, c: Option<&str>| {
        let mut s = status.clone();
        if let Some(l) = s.lang_osv_index.as_mut() {
            l.fetch_failures = n;
            l.fetch_last_failure = c.map(str::to_string);
        }
        s
    };
    // The index's input failing otherwise, or fetched: not all of them.
    assert_eq!(
        end(with_lang(Some(1), Some("fetch_connect_failed"))),
        failed
    );
    assert_eq!(end(with_lang(Some(0), None)), failed);
    // No row for it (the fetcher does not fetch it): the sources decide.
    assert_eq!(
        end(with_lang(None, None)),
        "WARN Search ended 08:01Z: no download, name not found. Check the DNS."
    );
    // The feed's reason unknown: the download failed.
    let mut unknown = status;
    unknown.sources[0].fetch_failures = None;
    unknown.sources[0].fetch_last_failure = None;
    assert_eq!(end(unknown), failed);
}

#[test]
fn the_top_line_takes_a_row_of_waiting_for_approval() {
    let mut fetching = at_rest();
    fetching.fetch = Some(unit("activating", units::SUCCESS, T0, None));
    let local = Local {
        units: fetching,
        ..Local::default()
    };
    let (mut app, _) = app_after(vec![Ok(status(vec![], &[]))], local);
    let (rows, _) = app.render(BIG, None);
    assert_eq!(rows.len(), 24);
    assert!(
        rows[0]
            .as_str()
            .starts_with(" Running: looking for updates since "),
        "{}",
        screen(&rows)
    );
    let (mut quiet, _) = app_after(
        vec![Ok(status(vec![], &[]))],
        Local {
            units: at_rest(),
            ..Local::default()
        },
    );
    let (rows2, _) = quiet.render(BIG, None);
    assert_eq!(rows2.len(), 24);
    assert!(!rows2[0].as_str().contains("Running"));
    // Without the units (not read), no search and no line.
    let (unread, _) = app_after(vec![Ok(status(vec![], &[]))], Local::default());
    assert_eq!(unread.model.search_since(None), None);
    assert_eq!(unread.model.top_line(), None);
}

#[test]
fn warnings_are_words_then_their_code_and_openat2_is_a_note() {
    let local = Local::default();
    let (app, _) = app_after(
        vec![Ok(status(
            vec![],
            &[
                "polkit_rules_outdated",
                pezate_ipc::warning::OPENAT2_FALLBACK,
            ],
        ))],
        local,
    );
    let lines: Vec<String> = app
        .model
        .server_lines()
        .iter()
        .map(|t| t.as_str().to_string())
        .collect();
    let all = lines.join("\n");
    assert!(all.contains("Warnings: 1"), "{all}");
    assert!(
        all.contains("  STOP polkit rules are out of date\n       (polkit_rules_outdated)"),
        "{all}"
    );
    assert!(
        all.contains("Notes: Files opened the slower way (see m, Details)"),
        "{all}"
    );
    assert!(!all.contains("WARN openat2_fallback"), "{all}");
    assert!(all.contains(DETAILS), "{all}");
    // Every row fits the pane.
    for l in &lines {
        assert!(
            pezate_i18n::width(l) <= 37 || l.starts_with("Notes:"),
            "{l}"
        );
    }
    // Every warning of the executor and the collector has its words.
    // But the two the Flow pane names in its Notes line.
    for (code, _) in pezate_render::heading::STATUS_WARNINGS
        .iter()
        .filter(|(c, _)| !NOTE_WARNINGS.iter().any(|(n, _)| n == c))
    {
        assert!(words::warning(Lang::En, code).is_some(), "{code}");
        assert!(words::warning(Lang::Ja, code).is_some(), "{code}");
    }
}

#[test]
fn the_details_page_puts_the_warnings_first_then_status() {
    let (mut app, _) = app_after(
        vec![Ok(status(vec![], &["host_id_cloned"]))],
        Local::default(),
    );
    app.show_details(&StatusMore::default(), false);
    assert!(app.details_open());
    let (rows, _) = app.render(BIG, None);
    let all = screen(&rows);
    assert!(all.contains("Warnings now: 1"), "{all}");
    assert!(
        all.contains("WARN Machine ID has changed (host_id_cloned)"),
        "{all}"
    );
    assert!(all.contains(words::DETAILS_BELOW), "{all}");
    assert!(all.contains("Executor: running"), "{all}");
    // q goes back to the panes; r asks a new read.
    assert!(matches!(app.key(Key::Char('r')), Action::ReadDetails));
    app.key(Key::Char('q'));
    assert!(!app.details_open());
    // Enter on the Server pane opens it.
    app.focus = Pane::Server;
    assert!(matches!(app.key(Key::Enter), Action::Details));
}

#[test]
fn the_help_begins_with_the_version_and_ends_with_the_commands() {
    let (app, _) = app_after(vec![Ok(status(vec![], &[]))], Local::default());
    let help = app.help_lines();
    assert_eq!(help[0], crate::version());
    assert_eq!(help[1], words::HELP_COMMANDS_AT);
    let head = help
        .iter()
        .position(|l| l == words::HELP_COMMANDS_HEAD)
        .unwrap();
    assert!(help.iter().position(|l| l == HELP_LINES[1].1).unwrap() < head);
    assert_eq!(
        help.len(),
        head + 1 + help_commands(Lang::En, app.approvals).len() + 2
    );
    assert_eq!(help[help.len() - 1], words::HELP_ALL_COMMANDS);
    assert!(help.contains(&words::HELP_ENTER_DETAILS.to_string()));
    for l in help_commands(Lang::En, true)
        .iter()
        .chain(help_commands(Lang::Ja, true).iter())
    {
        assert!(pezate_i18n::width(l) <= 76, "{l}");
    }
    let list = help_commands(Lang::En, true).join("\n");
    assert!(
        list.contains("  pezate list                      Menu: All plans"),
        "{list}"
    );
    assert!(
        list.contains("  pezate setup                     Not here"),
        "{list}"
    );
    // The hand-offs' entry is a place of pezate status (its list) and of
    // pezate reject (a stored hand-off's Reject), on a row of its own
    // under each, in English and Japanese; only with the commands.
    let also = format!("{}Menu: Plans prepared for you to run", " ".repeat(35));
    assert!(
        list.contains(&format!(
            "  pezate status                    Menu: Details\n{also}\n"
        )),
        "{list}"
    );
    assert!(
        list.contains(&format!(
            "  pezate reject <id>               x on an open plan; Menu: Reject\n{also}\n"
        )),
        "{list}"
    );
    assert_eq!(
        help_commands(Lang::En, true).len(),
        words::COMMANDS.len() + 2
    );
    let ja = help_commands(Lang::Ja, true).join("\n");
    let also_ja = format!("{}\u{30e1}\u{30cb}\u{30e5}\u{30fc}\u{306e}\u{300c}\u{81ea}\u{5206}\u{3067}\u{5b9f}\u{884c}\u{3059}\u{308b}\u{8a08}\u{753b}\u{300d}", " ".repeat(34));
    assert!(
        ja.contains(&format!(
            "  pezate status                   \u{30e1}\u{30cb}\u{30e5}\u{30fc}\u{306e}\u{300c}\u{8a73}\u{3057}\u{3044}\u{72b6}\u{614b}\u{300d}\n{also_ja}\n"
        )),
        "{ja}"
    );
    let rows = help_commands(Lang::Ja, true);
    let at = rows
        .iter()
        .position(|l| l.starts_with("  pezate reject <id> "))
        .unwrap();
    assert_eq!(rows[at + 1], also_ja);
    assert_eq!(ja.matches(&also_ja).count(), 2, "{ja}");
    let read_only = help_commands(Lang::En, false);
    assert_eq!(read_only.len(), words::COMMANDS.len());
    assert!(!read_only.iter().any(|l| l.contains("Plans prepared")));
    // The help keeps the line on a screen that only reads.
    assert!(help.iter().any(|l| l == HELP_READ_ONLY));
}
