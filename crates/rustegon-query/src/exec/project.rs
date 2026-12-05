// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Projection (`SELECT`, `RETURNING`): shapes one output row.
//!
//! A `missing` value omits its output field (`null` is kept); `SELECT VALUE` of `missing` is
//! `null`. *Provisional (PD pending)*: with only exclusions (`SELECT -secret`) the row is the
//! document minus the excluded paths; otherwise the listed fields are built first and the
//! exclusions are removed from that result.

use rustegon_common::Error;
use rustegon_doc::{Document, Value};

use super::ExecCtx;
use crate::{
    bind::{BoundProjection, BoundSelect},
    error::ExecResult,
    expr::{EvalCtx, Scope, Step, eval},
    plan::PhysicalPlan,
};

/// Applies `select` to `row`.
///
/// # Errors
/// Evaluation errors (engine invariants only).
pub(crate) fn project(select: &BoundSelect, row: &Value, ctx: &EvalCtx) -> Result<Value, Error> {
    let scope = Scope::new(Some(row), ctx);
    match select {
        BoundSelect::Document => Ok(row.clone()),
        BoundSelect::Value(e) => Ok(eval(e, &scope)?.unwrap_or(Value::Null)),
        BoundSelect::Items(items) => {
            let only_excludes = items
                .iter()
                .all(|p| matches!(p, BoundProjection::Exclude(_)));
            let mut out = match (only_excludes, row) {
                (true, Value::Object(d)) => d.clone(),
                _ => Document::new(),
            };
            for item in items {
                match item {
                    BoundProjection::Field { name, expr } => {
                        if let Some(v) = eval(expr, &scope)? {
                            out.insert(name.clone(), v);
                        }
                    }
                    BoundProjection::Wildcard(expr) => {
                        if let Some(Value::Object(d)) = eval(expr, &scope)? {
                            for (n, v) in d.into_fields() {
                                out.insert(n, v);
                            }
                        }
                    }
                    BoundProjection::Exclude(_) => {}
                }
            }
            for item in items {
                if let BoundProjection::Exclude(steps) = item {
                    remove_path(&mut out, steps);
                }
            }
            Ok(Value::Object(out))
        }
    }
}

/// [`project`] of a read plan's `SELECT`, with the counters it reads (`counter(name)`)
/// fetched for the row's `_id` first (PD-321).
///
/// # Errors
/// Counter reads (`RGN-1009`, transaction errors), evaluation errors.
pub(crate) fn project_plan(
    plan: &PhysicalPlan,
    row: &Value,
    cx: &mut ExecCtx<'_>,
) -> ExecResult<Value> {
    if !plan.counters.is_empty() {
        let values = match row {
            Value::Object(d) => match d.get("_id") {
                Some(id) => cx.store.counters(&plan.collection, id, &plan.counters)?,
                None => vec![None; plan.counters.len()],
            },
            _ => vec![None; plan.counters.len()],
        };
        cx.eval
            .set_counters(plan.counters.iter().cloned().zip(values).collect());
    }
    Ok(project(&plan.select, row, cx.eval)?)
}

/// Removes the field at `steps` (objects only; a missing path is a no-op).
fn remove_path(doc: &mut Document, steps: &[Step]) {
    let Some((Step::Field { name, .. }, rest)) = steps.split_first() else {
        return;
    };
    if rest.is_empty() {
        doc.remove(name);
        return;
    }
    if let Some(Value::Object(inner)) = doc.get_mut(name) {
        remove_path(inner, rest);
    }
}
