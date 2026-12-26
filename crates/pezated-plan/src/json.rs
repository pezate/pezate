// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Strict JSON reading for input the planner does not trust (advisory
//! files, recordings, model output). The check itself is in
//! `pezate-model`, which the recorded backend uses as well.

pub(crate) use pezate_model::json::{check, Strict};
