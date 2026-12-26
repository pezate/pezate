// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The procedure format (`pezate-plan-model`) checks the shape of a script
//! step without linking this parser, so it keeps its own copies of a few
//! limits. They must agree with the parser's, or the planner could sign a
//! step that the parser refuses (or the reverse).

use pezate_l3_parse::{data_name, DataId};

#[test]
fn plan_model_copies_agree() {
    assert_eq!(
        pezate_plan_model::LEVEL_B_CANON_VERSION,
        pezate_l3_parse::CANON_VERSION
    );
    assert_eq!(
        pezate_plan_model::MAX_DATA_SECTIONS,
        pezate_l3_parse::MAX_DATA_SECTIONS
    );
    assert_eq!(
        pezate_plan_model::MAX_DATA_BYTES,
        pezate_l3_parse::MAX_DATA_BYTES
    );
    // The canonical text and the human form are both read with the
    // parser's input limit.
    assert_eq!(
        pezate_plan_model::MAX_SCRIPT_BYTES,
        pezate_l3_parse::MAX_INPUT_BYTES
    );
}

/// The plan model requires the names `d1`, `d2`, ... in order; the parser
/// names its sections the same way.
#[test]
fn data_names_agree() {
    for k in 0..pezate_l3_parse::MAX_DATA_SECTIONS {
        assert_eq!(data_name(DataId(k)), format!("d{}", k + 1));
    }
}
