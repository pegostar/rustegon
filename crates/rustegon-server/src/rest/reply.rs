// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Successful REST responses: a JSON body plus the per-operation response headers that gRPC
//! sends as trailers (`rgn-causality-token`). The node headers (`rgn-node-id`,
//! `rgn-server-time`) are added to every response by the router middleware.

use axum::{
    Json,
    response::{IntoResponse, Response},
};
use http::HeaderValue;
use serde::Serialize;

use super::context::CAUSALITY_TOKEN;
use crate::services::RequestContext;

/// A JSON response with optional `rgn-causality-token`.
#[derive(Debug, Clone)]
pub struct Reply<T> {
    body: T,
    causality_token: Option<String>,
}

impl<T> Reply<T> {
    /// `body` without a causality token.
    pub fn new(body: T) -> Self {
        Self {
            body,
            causality_token: None,
        }
    }

    /// `body` with the causality token produced by the operation.
    #[must_use]
    pub fn with_causality_token(mut self, token: Option<String>) -> Self {
        self.causality_token = token;
        self
    }

    /// `body` with the response's causality token, as on gRPC: the largest of the client's
    /// and the timestamps the operation read or committed at; the client's token unchanged
    /// for an operation that noted none (PD-768).
    pub fn passthrough(body: T, ctx: &RequestContext) -> Self {
        Self::new(body).with_causality_token(ctx.response_token())
    }
}

impl<T: Serialize> IntoResponse for Reply<T> {
    fn into_response(self) -> Response {
        let mut response = Json(self.body).into_response();
        // Tokens are validated as visible ASCII on the way in and produced by the server
        // otherwise, so conversion cannot fail in practice; a value that did would be dropped
        // rather than turn a successful operation into an error.
        if let Some(token) = self
            .causality_token
            .and_then(|t| HeaderValue::from_str(&t).ok())
        {
            response.headers_mut().insert(CAUSALITY_TOKEN, token);
        }
        response
    }
}
