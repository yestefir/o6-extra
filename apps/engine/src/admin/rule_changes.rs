use super::*;
use crate::rule_bank::changes::{Failure, Selection};

fn answer(result: Result<serde_json::Value, Failure>) -> Response {
    match result {
        Ok(value) => private_json(value),
        Err(Failure::Conflict) => {
            api_error(StatusCode::CONFLICT, "rule version changed or unavailable")
        }
        Err(Failure::Invalid) => {
            api_error(StatusCode::UNPROCESSABLE_ENTITY, "invalid rule snapshot")
        }
        Err(Failure::Unavailable) => {
            api_error(StatusCode::SERVICE_UNAVAILABLE, "rule storage unavailable")
        }
    }
}

pub(super) async fn versions(State(state): State<AdminState>) -> Response {
    if state.proxy_modules.is_some() {
        return api_error(StatusCode::NOT_IMPLEMENTED, "external rule engine");
    }
    answer(state.rules.versions(state.events.database.as_deref()).await)
}

async fn change(state: AdminState, request: Request, activate: bool) -> Response {
    if state.proxy_modules.is_some() {
        return api_error(StatusCode::NOT_IMPLEMENTED, "external rule engine");
    }
    let invalid = || api_error(StatusCode::BAD_REQUEST, "invalid rule selection");
    let Ok(body) = bounded_body(request, 1024, state.request_body_timeout).await else {
        return invalid();
    };
    let Ok(selection) = serde_json::from_slice::<Selection>(&body) else {
        return invalid();
    };
    if !valid_hex(&selection.digest, 64) || !valid_hex(&selection.base_digest, 64) {
        return invalid();
    }
    answer(
        state
            .rules
            .change(state.events.database.as_deref(), selection, activate)
            .await,
    )
}

pub(super) async fn preview(State(state): State<AdminState>, request: Request) -> Response {
    change(state, request, false).await
}

pub(super) async fn activate(State(state): State<AdminState>, request: Request) -> Response {
    change(state, request, true).await
}
