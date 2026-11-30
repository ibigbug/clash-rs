use std::sync::Arc;

use axum::{Json, extract::State, response::IntoResponse};
use serde_json::json;

use crate::app::{api::AppState, process};

/// Like Mihomo, refuse to touch the executable of an application that embeds
/// the library: it is not clash-rs.
pub(super) fn refuse_executable_control(
    process: &process::ProcessControl,
) -> Option<axum::response::Response> {
    if crate::config::safe_paths::SafePaths::current()
        .is_some_and(|paths| paths.is_managed())
    {
        return Some(
            (
                http::StatusCode::CONFLICT,
                Json(json!({"message": "manage this core through its service"})),
            )
                .into_response(),
        );
    }
    (!process.standalone()).then(|| {
        (
            http::StatusCode::NOT_FOUND,
            Json(json!({"message": "not available when clash-rs is embedded"})),
        )
            .into_response()
    })
}

pub async fn handle(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let control = &state.process;
    if let Some(response) = refuse_executable_control(control) {
        return response;
    }
    // Held until the restart is scheduled, so that no upgrade starts in
    // between.
    let Some(_executable) = control.try_lock_executable() else {
        return (http::StatusCode::CONFLICT, "an upgrade is in progress")
            .into_response();
    };
    // Everything is stopped before starting it again, so refuse up front what
    // would fail then.
    match process::executable() {
        Ok(exe) if exe.is_file() => {}
        Ok(exe) => {
            return (
                http::StatusCode::INTERNAL_SERVER_ERROR,
                format!("cannot restart: {} not found", exe.display()),
            )
                .into_response();
        }
        Err(e) => {
            return (http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
                .into_response();
        }
    }
    control.schedule_restart();
    Json(json!({"status": "ok"})).into_response()
}
