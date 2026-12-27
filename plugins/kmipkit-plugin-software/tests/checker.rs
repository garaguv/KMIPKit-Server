//! The plugin passes the checker of the contract.

mod common;

use std::time::Duration;

use kmipkit_plugin::Config;
use kmipkit_plugin_check::{Options, Outcome, check_with};
use kmipkit_plugin_software::{SoftwarePlugin, create_master_key_file};

#[test]
fn the_plugin_passes_the_checker() {
    let file = common::folder("checker").join("master-1.key");
    create_master_key_file(&file).unwrap();
    let config = Config::new(common::settings(&[(1, &file)], 1, ""));

    let mut options = Options::default();
    options.endurance = Some(Duration::from_secs(5));
    let report = check_with(&SoftwarePlugin, &config, &options);
    println!("{report}");
    assert!(report.passed(), "{report}");

    // Skipped, and nothing else: the plugin has no labels, no states of
    // its own and no listing, because it stores nothing.
    let skipped: Vec<u8> = report
        .checks
        .iter()
        .filter(|check| matches!(check.outcome, Outcome::Skipped(_)))
        .map(|check| check.number)
        .collect();
    assert_eq!(skipped, [4, 9, 10], "{report}");
    // Nothing of it can go away: the rest of the endurance part was tried.
    let not_tried = report.checks.iter();
    let not_tried = not_tried.filter(|check| matches!(check.outcome, Outcome::NotTried(_)));
    let not_tried: Vec<u8> = not_tried.map(|check| check.number).collect();
    assert_eq!(not_tried, [19], "{report}");
}
