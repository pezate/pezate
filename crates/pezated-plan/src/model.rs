// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The model interface and the recorded backend, from `pezate-model`.
//!
//! They live in their own crate so that the auditor can use them without
//! the planner's readers of untrusted input (advisories, feeds, prompts,
//! the model's answer), which stay here. The paths under this crate are
//! unchanged.

pub use pezate_model::{
    request_key, Model, ModelError, Recorded, Request, Response, MAX_RECORDING,
};

#[cfg(test)]
mod tests {
    #![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    /// The items under this crate are the ones in `pezate-model`, not
    /// copies: a value of one type is a value of the other, and the key of
    /// a fixed request is the same through both paths.
    #[test]
    fn reexports_are_the_shared_items() {
        let req: pezate_model::Request = Request {
            model: "m".into(),
            system: "s".into(),
            user: "u".into(),
            max_output_tokens: 1,
        };
        assert_eq!(
            crate::request_key(&req).unwrap(),
            pezate_model::request_key(&req).unwrap()
        );
        let mut recorded: pezate_model::Recorded = crate::Recorded::new("/nonexistent");
        let model: &mut dyn crate::Model = &mut recorded;
        let e: pezate_model::ModelError = model.complete(&req).unwrap_err();
        assert_eq!(e.code, "no_recording");
        assert_eq!(crate::MAX_RECORDING, pezate_model::MAX_RECORDING);
        let _: pezate_model::Response = crate::Response {
            text: String::new(),
            input_tokens: 0,
            output_tokens: 0,
        };
    }
}
