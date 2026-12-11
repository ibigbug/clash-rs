use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::sync::broadcast::{Sender, error::RecvError};
use tokio_util::sync::CancellationToken;

use crate::app::logging::LogEvent;

const CAP: usize = 1000;

#[derive(Serialize, Clone)]
pub struct LogLine {
    pub time: DateTime<Utc>,
    pub level: String,
    pub message: String,
}

/// Keeps the most recent log lines so agents can read them without a stream.
#[derive(Default)]
pub struct LogBuffer(Mutex<VecDeque<LogLine>>);

impl LogBuffer {
    pub fn spawn(source: &Sender<LogEvent>, cancel: CancellationToken) -> Arc<Self> {
        let buf = Arc::new(Self::default());
        let mut rx = source.subscribe();
        let weak = Arc::downgrade(&buf);
        tokio::spawn(async move {
            loop {
                let evt = tokio::select! {
                    _ = cancel.cancelled() => break,
                    evt = rx.recv() => evt,
                };
                let evt = match evt {
                    Ok(evt) => evt,
                    Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => break,
                };
                let Some(buf) = weak.upgrade() else { break };
                let level = serde_json::to_value(evt.level)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_default();
                let mut q = buf.0.lock().unwrap();
                if q.len() >= CAP {
                    q.pop_front();
                }
                q.push_back(LogLine {
                    time: Utc::now(),
                    level,
                    message: evt.msg,
                });
            }
        });
        buf
    }

    pub fn snapshot(&self) -> Vec<LogLine> {
        self.0.lock().unwrap().iter().cloned().collect()
    }
}
