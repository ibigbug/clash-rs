use super::dns::ThreadSafeDNSResolver;
use crate::{
    app::net::{DEFAULT_OUTBOUND_INTERFACE, OutboundInterface, SocketMark},
    common::{
        errors::{IntoIoResultExt as _, new_io_error},
        singleflight::SingleFlight,
        timed_future::TimedFuture,
        tls::GLOBAL_ROOT_STORE,
        utils::serialize_duration,
    },
    proxy::{AnyOutboundHandler, OutboundType},
    session::Session,
};
use anyhow::Context;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures::{StreamExt, stream::FuturesUnordered};
use http_body_util::Empty;
use hyper::Request;
use hyper_util::rt::TokioIo;
use portable_atomic::AtomicU64;
use serde::Serialize;
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::{RwLock, Semaphore};
use tokio_util::sync::CancellationToken;
use tracing::{debug, instrument, trace, warn};

pub mod healthcheck;
pub mod providers;

type UrlTestResult = Result<(Duration, Duration), (std::io::ErrorKind, String)>;
/// Handler identity, proxy name, URL, timeout. The identity keeps a
/// replacement handler with the same name from joining the old one's test.
type UrlTestKey = (usize, String, String, Duration);
type FinishedUrlTest = (std::time::Instant, UrlTestResult);

/// Finished tests are kept this long so automatic checks can reuse them.
const URL_TEST_RETENTION: Duration = Duration::from_secs(3600);

static GLOBAL_TRAFFIC_RATE_BPS: AtomicU64 = AtomicU64::new(0);

pub fn get_global_traffic_rate() -> u64 {
    GLOBAL_TRAFFIC_RATE_BPS.load(Ordering::Relaxed)
}
pub fn set_global_traffic_rate(upload: u64, download: u64) {
    GLOBAL_TRAFFIC_RATE_BPS.store(upload + download, Ordering::Relaxed);
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct TrafficStats {
    /// Total bytes uploaded in this session
    pub bytes_uploaded: u64,
    /// Total bytes downloaded in this session
    pub bytes_downloaded: u64,
    /// Duration of the connection
    pub connection_duration: Duration,
    /// Average throughput in bytes per second
    pub average_throughput: f64,
    /// Peak throughput observed
    pub peak_throughput: f64,
    /// Frequency of requests per second
    pub request_frequency: f64,
    /// Whether traffic flows both ways significantly
    pub is_bidirectional: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum TrafficPatternType {
    /// Web browsing - moderate download, low upload, short-medium duration
    WebBrowsing,
    /// Video streaming - high download, low upload, long duration, steady
    /// throughput
    VideoStreaming,
    /// File download - very high download, minimal upload, variable duration
    FileDownload,
    /// File upload - minimal download, high upload, variable duration
    FileUpload,
    /// Gaming - low throughput, high frequency, bidirectional, low latency
    /// critical
    Gaming,
    /// Voice call - moderate bidirectional, steady throughput, medium duration
    VoiceCall,
    /// Video call - high bidirectional, steady throughput, medium-long duration
    VideoCall,
    /// Messaging - very low throughput, sporadic, bidirectional
    Messaging,
    /// Unknown pattern
    Unknown,
}

/// Result of traffic pattern analysis with confidence score
#[derive(Clone, Debug)]
pub struct TrafficPattern {
    pub pattern_type: TrafficPatternType,
    /// Confidence score from 0.0 to 1.0
    pub confidence: f64,
}

#[derive(Clone, Serialize)]
pub struct DelayHistory {
    time: DateTime<Utc>,
    #[serde(serialize_with = "serialize_duration")]
    delay: Duration,
}

#[derive(Default)]
struct ProxyState {
    alive: AtomicBool,
    delay_history: VecDeque<DelayHistory>,
    /// Consecutive failure count for fixed-interval backoff.
    /// Incremented on failure, reset to 0 on success.
    /// Used by `check()` to skip dead proxies: after 3+ consecutive
    /// failures, a proxy is tested only every `backoff_rounds` rounds
    /// (default 12 rounds, configurable via CLASH_RS_BACKOFF_ROUNDS env var).
    /// This minimizes the impact of permanently-dead nodes (e.g. AnyTLS
    /// servers that are down) while still detecting when they come back.
    consecutive_failures: u32,
    /// Last healthcheck round (global `check_round`) this proxy was tested
    /// in. Lets url-test groups notice a new round of results.
    last_test_round: u64,
    /// Automatic checks that included this proxy but skipped it since it was
    /// last tested. Drives the backoff together with `consecutive_failures`.
    rounds_since_test: u64,
    /// When `rounds_since_test` last advanced or the proxy was last tested.
    /// Checks within their `max_age` of it don't count another round.
    last_round_at: Option<tokio::time::Instant>,
}

/// ProxyManager is the latency registry.
#[derive(Clone)]
pub struct ProxyManager {
    pub(crate) direct: crate::proxy::utils::DirectConnector,
    pub(crate) unified_delay: Arc<AtomicBool>,
    default_interface: Arc<RwLock<Option<OutboundInterface>>>,
    proxy_state: Arc<RwLock<HashMap<String, ProxyState>>>,
    dns_resolver: ThreadSafeDNSResolver,
    /// Firewall Mark for url test
    fw_mark: Option<SocketMark>,
    /// Monotonically increasing counter, incremented each time `check()` is
    /// called. The backoff itself is counted per proxy
    /// (`ProxyState::rounds_since_test`), so checks of other groups don't
    /// shorten it.
    check_round: Arc<AtomicU64>,
    /// Rounds to wait before re-testing a consistently-failing proxy (cf>=3).
    /// Configurable via `CLASH_RS_BACKOFF_ROUNDS` env var (default 12 rounds).
    /// A dead proxy is tested once every N rounds; if it succeeds,
    /// `consecutive_failures` resets to 0 and normal per-round testing resumes.
    backoff_rounds: u64,
    /// Shared semaphore limiting concurrent healthcheck requests across all
    /// groups and providers.
    /// Configurable via `CLASH_RS_HEALTHCHECK_CONCURRENCY` env var (default 8).
    /// Limits CPU/memory burst on low-RAM routers when many proxies are alive.
    check_semaphore: Arc<Semaphore>,
    /// See [`ProxyManager::shutdown_token`].
    shutdown: CancellationToken,
    url_tests: Arc<SingleFlight<UrlTestKey, UrlTestResult>>,
    finished_url_tests: Arc<std::sync::Mutex<HashMap<UrlTestKey, FinishedUrlTest>>>,
}

#[derive(Clone, Default)]
pub struct SiteTuning {
    pub delay_weight: Option<f64>,
    pub packet_loss_weight: Option<f64>,
    pub rtt_weight: Option<f64>,
    pub alive_penalty: Option<f64>,
}

/// See [`ProxyManager::health_metrics`].
#[derive(Default)]
pub(crate) struct HealthMetrics {
    pub alive: bool,
    /// `None` while the proxy is dead.
    pub last_delay: Option<Duration>,
    pub packet_loss: Option<f64>,
    pub rtt: Option<f64>,
}

fn packet_loss(history: &VecDeque<DelayHistory>) -> Option<f64> {
    if history.is_empty() {
        return None;
    }
    let failed_count = history.iter().filter(|x| x.delay.is_zero()).count();
    Some(failed_count as f64 / history.len() as f64)
}

fn rtt(history: &VecDeque<DelayHistory>) -> Option<f64> {
    let (sum, n) = history
        .iter()
        .filter(|x| !x.delay.is_zero())
        .fold((0.0, 0usize), |(sum, n), x| {
            (sum + x.delay.as_millis_f64(), n + 1)
        });
    (n > 0).then(|| sum / n as f64)
}

fn into_io_result(r: UrlTestResult) -> std::io::Result<(Duration, Duration)> {
    r.map_err(|(kind, msg)| std::io::Error::new(kind, msg))
}

impl ProxyManager {
    pub fn new(
        dns_resolver: ThreadSafeDNSResolver,
        fw_mark: Option<SocketMark>,
    ) -> Self {
        Self::with_interface(
            dns_resolver,
            fw_mark,
            false,
            DEFAULT_OUTBOUND_INTERFACE.clone(),
            Default::default(),
        )
    }

    pub(crate) fn with_interface(
        dns_resolver: ThreadSafeDNSResolver,
        fw_mark: Option<SocketMark>,
        unified_delay: bool,
        default_interface: Arc<RwLock<Option<OutboundInterface>>>,
        direct: crate::proxy::utils::DirectConnector,
    ) -> Self {
        let backoff_rounds = std::env::var("CLASH_RS_BACKOFF_ROUNDS")
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|v: &u64| *v > 0)
            .unwrap_or(12);
        let concurrency = std::env::var("CLASH_RS_HEALTHCHECK_CONCURRENCY")
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|v: &usize| *v > 0)
            .unwrap_or(8);
        Self {
            direct,
            unified_delay: Arc::new(AtomicBool::new(unified_delay)),
            dns_resolver,
            default_interface,
            proxy_state: Default::default(),
            fw_mark,
            check_round: Arc::new(AtomicU64::new(0)),
            backoff_rounds,
            check_semaphore: Arc::new(Semaphore::new(concurrency)),
            shutdown: CancellationToken::new(),
            url_tests: Default::default(),
            finished_url_tests: Default::default(),
        }
    }

    /// Parent token of the background tasks (health checks, provider
    /// refreshes, group persistence) built for this configuration.
    pub fn shutdown_token(&self) -> &CancellationToken {
        &self.shutdown
    }

    /// Stop the background tasks built for this configuration. Called when a
    /// reload replaces it, since reference cycles between handlers, providers
    /// and the outbound registry can keep the old ones from being dropped.
    pub fn stop(&self) {
        self.shutdown.cancel();
    }

    /// Handy wrapper of `url_test` that checks multiple proxies
    /// Implements fixed-interval backoff for consistently-failing proxies
    /// to minimize the impact of dead nodes while still detecting revival.
    ///
    /// `force` controls whether backoff is applied:
    /// - `false` (automatic health checks): proxies with 3+ consecutive
    ///   failures are tested only once every `backoff_rounds` rounds, so dead
    ///   nodes don't waste CPU/bandwidth on a 78 BogoMIPS router.
    /// - `true` (manual user-triggered latency test): backoff is bypassed and
    ///   every node is tested, because the user explicitly asked for a fresh
    ///   result (e.g. after restarting a server, or to verify the backoff list
    ///   is still accurate).
    pub async fn check(
        &self,
        outbounds: &Vec<AnyOutboundHandler>,
        url: &str,
        timeout: Option<Duration>,
        force: bool,
    ) -> Vec<std::io::Result<(Duration, Duration)>> {
        self.check_with_max_age(outbounds, url, timeout, force, Duration::ZERO)
            .await
    }

    /// Like [`Self::check`], but reuses a test of the same proxy and URL
    /// that finished within `max_age`.
    #[instrument(skip(self, outbounds))]
    pub async fn check_with_max_age(
        &self,
        outbounds: &Vec<AnyOutboundHandler>,
        url: &str,
        timeout: Option<Duration>,
        force: bool,
        max_age: Duration,
    ) -> Vec<std::io::Result<(Duration, Duration)>> {
        let round = self
            .check_round
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;

        // Determine which proxies to test vs skip (exponential backoff)
        let mut to_test = Vec::with_capacity(outbounds.len());
        let mut skip_results: HashMap<
            String,
            std::io::Result<(Duration, Duration)>,
        > = HashMap::new();

        {
            let now = tokio::time::Instant::now();
            let mut state = self.proxy_state.write().await;
            for outbound in outbounds {
                let name = outbound.name();
                let entry = state.entry(name.to_owned()).or_default();
                let cf = entry.consecutive_failures;
                if !force && cf >= 3 {
                    // Fixed-interval backoff: a consistently-failing proxy is
                    // re-tested once every `backoff_rounds` automatic checks
                    // that include it (default 12 = ~60min at 5min/round,
                    // configurable via CLASH_RS_BACKOFF_ROUNDS). Rounds are
                    // counted per proxy, so other groups' checks don't
                    // shorten the backoff. On success the proxy is
                    // reactivated (consecutive_failures reset to 0).
                    // Groups sharing a proxy count one round per `max_age`.
                    let backoff = self.backoff_rounds;
                    let same_round = entry
                        .last_round_at
                        .is_some_and(|t| now.saturating_duration_since(t) < max_age);
                    let elapsed = if same_round {
                        entry.rounds_since_test
                    } else {
                        entry.rounds_since_test.saturating_add(1)
                    };
                    if elapsed < backoff {
                        if !same_round {
                            entry.rounds_since_test = elapsed;
                            entry.last_round_at = Some(now);
                        }
                        skip_results.insert(
                            name.to_owned(),
                            Err(new_io_error(format!(
                                "healthcheck skipped (backoff: {} consecutive \
                                 failures, next test in {} round(s))",
                                cf,
                                backoff - elapsed
                            ))),
                        );
                        continue;
                    }
                }
                entry.rounds_since_test = 0;
                entry.last_round_at = Some(now);
                entry.last_test_round = round;
                to_test.push(outbound.clone());
            }
        }

        let mut futs = vec![];
        // Limit concurrency to avoid burst resource consumption on low-RAM
        // routers. Configurable via CLASH_RS_HEALTHCHECK_CONCURRENCY
        // env var (default 8).
        for outbound in to_test {
            let outbound = outbound.clone();
            let url = url.to_owned();
            let manager = self.clone();
            futs.push(async move {
                let proxy_name = outbound.name().to_owned();
                let result = manager
                    .shared_url_test(outbound, &url, timeout, max_age, Some(!force))
                    .await;
                let result = into_io_result(result).inspect_err(|e| {
                    warn!("healthcheck {} -> {} failed: {}", proxy_name, url, e)
                });
                (proxy_name, result)
            });
        }

        let futs: FuturesUnordered<_> = futs.into_iter().collect();
        let r: Vec<_> = futs.collect().await;

        let mut tested_results: HashMap<
            String,
            std::io::Result<(Duration, Duration)>,
        > = r.into_iter().collect();

        // Merge results in original outbound order, including skipped proxies
        let mut results = vec![];
        for outbound in outbounds {
            let name = outbound.name();
            if let Some(r) = skip_results.remove(name) {
                results.push(r);
            } else {
                results.push(tested_results.remove(name).unwrap_or_else(|| {
                    Err(new_io_error("healthcheck result missing".to_string()))
                }));
            }
        }
        results
    }

    pub fn check_round(&self) -> u64 {
        self.check_round.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub async fn last_test_round_for<'a>(
        &self,
        names: impl IntoIterator<Item = &'a str>,
    ) -> u64 {
        let state = self.proxy_state.read().await;
        names
            .into_iter()
            .filter_map(|name| state.get(name).map(|s| s.last_test_round))
            .max()
            .unwrap_or(0)
    }

    pub async fn alive(&self, name: &str) -> bool {
        self.proxy_state
            .read()
            .await
            .get(name)
            .map(|x| x.alive.load(Ordering::Relaxed))
            .unwrap_or(true) // if not found, assume it's alive
    }

    pub(crate) async fn alive_and_last_delay(
        &self,
        name: &str,
    ) -> (bool, Option<Duration>) {
        self.proxy_state
            .read()
            .await
            .get(name)
            .map_or((true, None), |state| {
                (
                    state.alive.load(Ordering::Relaxed),
                    state.delay_history.back().map(|history| history.delay),
                )
            })
    }

    /// [`Self::alive_and_last_delay`] for each name, under one lock.
    pub(crate) async fn alive_and_last_delays<'a>(
        &self,
        names: impl IntoIterator<Item = &'a str>,
    ) -> Vec<(bool, Option<Duration>)> {
        let state = self.proxy_state.read().await;
        names
            .into_iter()
            .map(|name| {
                state.get(name).map_or((true, None), |state| {
                    (
                        state.alive.load(Ordering::Relaxed),
                        state.delay_history.back().map(|history| history.delay),
                    )
                })
            })
            .collect()
    }

    /// [`Self::alive`], [`Self::last_delay`], [`Self::get_packet_loss`] and
    /// [`Self::get_rtt`] in one lookup.
    pub(crate) async fn health_metrics(&self, name: &str) -> HealthMetrics {
        let state = self.proxy_state.read().await;
        let Some(state) = state.get(name) else {
            return HealthMetrics {
                alive: true,
                ..Default::default()
            };
        };
        let alive = state.alive.load(Ordering::Relaxed);
        HealthMetrics {
            alive,
            last_delay: state
                .delay_history
                .back()
                .map(|history| history.delay)
                .filter(|_| alive),
            packet_loss: packet_loss(&state.delay_history),
            rtt: rtt(&state.delay_history),
        }
    }

    /// Liveness and delay history read together, so a check finishing in
    /// between cannot pair a stale `alive` with fresh history.
    pub async fn alive_and_history(&self, name: &str) -> (bool, Vec<DelayHistory>) {
        self.proxy_state.read().await.get(name).map_or_else(
            || (true, Vec::new()),
            |state| {
                (
                    state.alive.load(Ordering::Relaxed),
                    state.delay_history.iter().cloned().collect(),
                )
            },
        )
    }

    pub async fn report_alive(
        &self,
        name: &str,
        alive: bool,
        history: Option<DelayHistory>,
    ) {
        let mut state = self.proxy_state.write().await;
        let entry = state.entry(name.to_owned()).or_default();
        entry.alive.store(alive, Ordering::Relaxed);
        // Reset consecutive failures on success
        if alive {
            entry.consecutive_failures = 0;
        }
        if let Some(ins) = history {
            entry.delay_history.push_back(ins);
            if entry.delay_history.len() > 10 {
                entry.delay_history.pop_front();
            }
        }
    }

    #[cfg(test)]
    pub(crate) async fn report_delay(
        &self,
        name: &str,
        alive: bool,
        delay: Duration,
    ) {
        self.report_alive(
            name,
            alive,
            Some(DelayHistory {
                time: Utc::now(),
                delay,
            }),
        )
        .await;
    }

    pub async fn delay_history(&self, name: &str) -> Vec<DelayHistory> {
        self.proxy_state
            .read()
            .await
            .get(name)
            .map(|x| x.delay_history.clone())
            .unwrap_or_default()
            .into()
    }

    pub async fn last_delay(&self, name: &str) -> Option<Duration> {
        let (alive, delay) = self.alive_and_last_delay(name).await;
        if alive { delay } else { None }
    }

    pub async fn get_packet_loss(&self, name: &str) -> Option<f64> {
        packet_loss(&self.proxy_state.read().await.get(name)?.delay_history)
    }

    /// Mean delay of successful tests; failures (zero delay) count toward
    /// [`Self::get_packet_loss`] instead.
    pub async fn get_rtt(&self, name: &str) -> Option<f64> {
        rtt(&self.proxy_state.read().await.get(name)?.delay_history)
    }

    /// This method analyzes traffic characteristics using multiple detection
    /// algorithms and applies confidence boosting based on session context.
    pub async fn analyze_traffic_pattern(
        &self,
        stats: &TrafficStats,
        sess: &Session,
    ) -> TrafficPattern {
        let mut patterns = Vec::new();

        // Early exit for minimal data
        if stats.bytes_uploaded + stats.bytes_downloaded < 1024 {
            return TrafficPattern {
                pattern_type: TrafficPatternType::Unknown,
                confidence: 0.1,
            };
        }

        // Run all pattern detection algorithms
        patterns.push(self.detect_streaming_pattern(stats, sess));
        patterns.push(self.detect_download_pattern(stats, sess));
        patterns.push(self.detect_upload_pattern(stats, sess));
        patterns.push(self.detect_gaming_pattern(stats, sess));
        patterns.push(self.detect_voip_pattern(stats, sess));
        patterns.push(self.detect_video_call_pattern(stats, sess));
        patterns.push(self.detect_web_browsing_pattern(stats, sess));
        patterns.push(self.detect_messaging_pattern(stats, sess));

        // Find the pattern with highest confidence
        let best_pattern = patterns
            .into_iter()
            .max_by(|a, b| {
                a.confidence
                    .partial_cmp(&b.confidence)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .unwrap_or(TrafficPattern {
                pattern_type: TrafficPatternType::Unknown,
                confidence: 0.0,
            });

        debug!(
            "Traffic pattern analysis for {}: {:?} (confidence: {:.2})",
            sess.destination.host(),
            best_pattern.pattern_type,
            best_pattern.confidence
        );

        best_pattern
    }

    fn detect_streaming_pattern(
        &self,
        stats: &TrafficStats,
        sess: &Session,
    ) -> TrafficPattern {
        let download_ratio = if stats.bytes_uploaded + stats.bytes_downloaded > 0 {
            stats.bytes_downloaded as f64
                / (stats.bytes_uploaded + stats.bytes_downloaded) as f64
        } else {
            0.0
        };

        let duration_secs = stats.connection_duration.as_secs();
        let mut confidence = 0.0;

        // Domain-based detection boost
        let host = sess.destination.host().to_lowercase();
        if host.contains("youtube")
            || host.contains("netflix")
            || host.contains("twitch")
            || host.contains("video")
            || host.contains("stream")
            || host.contains("hls")
        {
            confidence += 0.2;
        }

        // High download ratio (>88% download, slightly relaxed)
        if download_ratio > 0.88 {
            confidence += 0.3;
        }

        // Long duration indicates streaming
        match duration_secs {
            0..=60 => {}                      // Too short for streaming
            61..=300 => confidence += 0.1,    // Short stream
            301..=1800 => confidence += 0.25, // Medium stream
            _ => confidence += 0.3,           // Long stream
        }

        // Steady moderate to high throughput
        if stats.average_throughput > 500_000.0
            && stats.average_throughput < 100_000_000.0
        {
            confidence += 0.25;
        }

        // Consistent throughput (streaming should be relatively stable)
        if stats.peak_throughput > 0.0 && stats.average_throughput > 0.0 {
            let variance_ratio = stats.peak_throughput / stats.average_throughput;
            if variance_ratio < 4.0 {
                // Less variance indicates streaming
                confidence += 0.15;
            }
        }

        TrafficPattern {
            pattern_type: TrafficPatternType::VideoStreaming,
            confidence,
        }
    }

    fn detect_download_pattern(
        &self,
        stats: &TrafficStats,
        sess: &Session,
    ) -> TrafficPattern {
        let download_ratio = if stats.bytes_uploaded + stats.bytes_downloaded > 0 {
            stats.bytes_downloaded as f64
                / (stats.bytes_uploaded + stats.bytes_downloaded) as f64
        } else {
            0.0
        };

        let mut confidence = 0.0;
        let host = sess.destination.host().to_lowercase();

        // Domain-based detection
        if host.contains("cdn")
            || host.contains("download")
            || host.contains("files")
            || host.contains("github")
            || host.contains("releases")
        {
            confidence += 0.2;
        }

        // Very high download ratio (>94%)
        if download_ratio > 0.94 {
            confidence += 0.4;
        }

        // High sustained throughput
        if stats.average_throughput > 5_000_000.0 {
            confidence += 0.3;
        }

        // Large total download size
        match stats.bytes_downloaded {
            10_000_000..=100_000_000 => confidence += 0.2, // 10-100MB
            100_000_001.. => confidence += 0.3,            // >100MB
            _ => {}
        }

        TrafficPattern {
            pattern_type: TrafficPatternType::FileDownload,
            confidence,
        }
    }

    fn detect_upload_pattern(
        &self,
        stats: &TrafficStats,
        sess: &Session,
    ) -> TrafficPattern {
        let upload_ratio = if stats.bytes_uploaded + stats.bytes_downloaded > 0 {
            stats.bytes_uploaded as f64
                / (stats.bytes_uploaded + stats.bytes_downloaded) as f64
        } else {
            0.0
        };

        let mut confidence = 0.0;
        let host = sess.destination.host().to_lowercase();

        // Domain-based detection
        if host.contains("upload")
            || host.contains("cloud")
            || host.contains("drive")
            || host.contains("storage")
            || host.contains("backup")
        {
            confidence += 0.2;
        }

        // High upload ratio (>75%)
        if upload_ratio > 0.75 {
            confidence += 0.4;
        }

        // Sustained upload throughput
        if stats.average_throughput > 2_000_000.0 {
            confidence += 0.3;
        }

        // Large upload size
        if stats.bytes_uploaded > 20_000_000 {
            // 20MB+
            confidence += 0.3;
        }

        TrafficPattern {
            pattern_type: TrafficPatternType::FileUpload,
            confidence,
        }
    }

    fn detect_gaming_pattern(
        &self,
        stats: &TrafficStats,
        sess: &Session,
    ) -> TrafficPattern {
        let mut confidence = 0.0;
        let host = sess.destination.host().to_lowercase();
        let port = sess.destination.port();

        // Gaming-related domains and ports
        if host.contains("game")
            || host.contains("steam")
            || host.contains("riot")
            || host.contains("blizzard")
            || host.contains("xbox")
            || host.contains("playstation")
        {
            confidence += 0.3;
        }

        // Common gaming ports
        if matches!(port, 3478..=3480 | 27000..=28000 | 7777..=7784) {
            confidence += 0.2;
        }

        // High request frequency with low latency requirements
        if stats.request_frequency > 20.0 {
            confidence += 0.3;
        }

        // Low overall throughput but highly bidirectional
        if stats.average_throughput < 1_000_000.0 && stats.is_bidirectional {
            confidence += 0.3;
        }

        // Gaming sessions tend to be long
        if stats.connection_duration.as_secs() > 600 {
            // 10+ minutes
            confidence += 0.2;
        }

        TrafficPattern {
            pattern_type: TrafficPatternType::Gaming,
            confidence,
        }
    }

    fn detect_voip_pattern(
        &self,
        stats: &TrafficStats,
        sess: &Session,
    ) -> TrafficPattern {
        let upload_download_ratio = if stats.bytes_downloaded > 0 {
            stats.bytes_uploaded as f64 / stats.bytes_downloaded as f64
        } else {
            f64::INFINITY
        };

        let mut confidence = 0.0;
        let host = sess.destination.host().to_lowercase();

        // VoIP service domains
        if host.contains("skype")
            || host.contains("zoom")
            || host.contains("teams")
            || host.contains("discord")
            || host.contains("webex")
            || host.contains("voip")
        {
            confidence += 0.3;
        }

        // Balanced upload/download (0.4 to 2.5 ratio for VoIP)
        if upload_download_ratio > 0.4 && upload_download_ratio < 2.5 {
            confidence += 0.4;
        }

        // Voice codec throughput range
        if stats.average_throughput > 16_000.0
            && stats.average_throughput < 320_000.0
        {
            confidence += 0.3;
        }

        // Call duration patterns
        match stats.connection_duration.as_secs() {
            60..=3600 => confidence += 0.3, // 1 minute to 1 hour
            3601.. => confidence += 0.2,    // Very long calls
            _ => {}
        }

        TrafficPattern {
            pattern_type: TrafficPatternType::VoiceCall,
            confidence,
        }
    }

    fn detect_video_call_pattern(
        &self,
        stats: &TrafficStats,
        sess: &Session,
    ) -> TrafficPattern {
        let upload_download_ratio = if stats.bytes_downloaded > 0 {
            stats.bytes_uploaded as f64 / stats.bytes_downloaded as f64
        } else {
            f64::INFINITY
        };

        let mut confidence = 0.0;
        let host = sess.destination.host().to_lowercase();

        // Video call service domains
        if host.contains("zoom")
            || host.contains("teams")
            || host.contains("meet")
            || host.contains("webex")
            || host.contains("facetime")
            || host.contains("hangouts")
        {
            confidence += 0.3;
        }

        // Balanced but higher bandwidth than voice
        if upload_download_ratio > 0.2 && upload_download_ratio < 5.0 {
            confidence += 0.3;
        }

        // Video call throughput range
        if stats.average_throughput > 200_000.0
            && stats.average_throughput < 15_000_000.0
        {
            confidence += 0.4;
        }

        // Video call duration patterns
        if stats.connection_duration.as_secs() > 120 {
            confidence += 0.3;
        }

        TrafficPattern {
            pattern_type: TrafficPatternType::VideoCall,
            confidence,
        }
    }

    fn detect_web_browsing_pattern(
        &self,
        stats: &TrafficStats,
        sess: &Session,
    ) -> TrafficPattern {
        let mut confidence = 0.0;
        let port = sess.destination.port();
        let host = sess.destination.host().to_lowercase();

        // HTTP/HTTPS ports get strong signal
        if port == 80 || port == 443 {
            confidence += 0.4;
        }

        // Common web domains
        if host.contains("www")
            || host.contains("com")
            || host.contains("org")
            || host.contains("net")
            || host.ends_with(".io")
        {
            confidence += 0.1;
        }

        // Web browsing download preference
        let download_ratio = if stats.bytes_uploaded + stats.bytes_downloaded > 0 {
            stats.bytes_downloaded as f64
                / (stats.bytes_uploaded + stats.bytes_downloaded) as f64
        } else {
            0.0
        };

        if download_ratio > 0.65 && download_ratio < 0.93 {
            confidence += 0.3;
        }

        // Web browsing throughput characteristics
        if stats.average_throughput > 50_000.0
            && stats.average_throughput < 8_000_000.0
        {
            confidence += 0.2;
        }

        // Browsing sessions are typically shorter
        if stats.connection_duration.as_secs() < 1800 {
            // Less than 30 minutes
            confidence += 0.1;
        }

        TrafficPattern {
            pattern_type: TrafficPatternType::WebBrowsing,
            confidence,
        }
    }

    fn detect_messaging_pattern(
        &self,
        stats: &TrafficStats,
        sess: &Session,
    ) -> TrafficPattern {
        let mut confidence = 0.0;
        let host = sess.destination.host().to_lowercase();

        // Messaging service domains
        if host.contains("whatsapp")
            || host.contains("telegram")
            || host.contains("signal")
            || host.contains("messenger")
            || host.contains("slack")
            || host.contains("discord")
        {
            confidence += 0.3;
        }

        // Very low sustained throughput
        if stats.average_throughput < 100_000.0 {
            confidence += 0.4;
        }

        // Bidirectional but low volume
        if stats.is_bidirectional
            && stats.bytes_uploaded + stats.bytes_downloaded < 5_000_000
        {
            // Less than 5MB total
            confidence += 0.3;
        }

        // Messaging can have long idle connections
        if stats.connection_duration.as_secs() > 300 {
            confidence += 0.3;
        }

        TrafficPattern {
            pattern_type: TrafficPatternType::Messaging,
            confidence,
        }
    }

    /// Calculate adjustment factor based on total data transferred
    fn calculate_data_size_factor(&self, stats: &TrafficStats) -> f64 {
        let total_bytes = stats.bytes_uploaded + stats.bytes_downloaded;

        match total_bytes {
            0..=1_000_000 => 1.0,           // Small data: standard weights
            1_000_001..=100_000_000 => 1.2, // Medium data: slightly favor stability
            100_000_001..=1_000_000_000 => 1.5, // Large data: favor stability more
            _ => 2.0,                       /* Very large data: heavily favor
                                              * stability */
        }
    }

    /// returns (actual_http_round_trip_time,
    /// overall_round_trip_time_including_tls_handshake)
    pub async fn url_test(
        &self,
        outbound: AnyOutboundHandler,
        url: &str,
        timeout: Option<Duration>,
    ) -> std::io::Result<(Duration, Duration)> {
        into_io_result(
            self.shared_url_test(outbound, url, timeout, Duration::ZERO, None)
                .await,
        )
    }

    /// Joins a test of the same handler, URL and timeout that is running, or
    /// reuses one that finished within `max_age`. `health_check` is set for
    /// `check`: the test then takes a `check_semaphore` permit, and its
    /// failure counts toward backoff when the value is `true`.
    async fn shared_url_test(
        &self,
        outbound: AnyOutboundHandler,
        url: &str,
        timeout: Option<Duration>,
        max_age: Duration,
        health_check: Option<bool>,
    ) -> UrlTestResult {
        let timeout = timeout.unwrap_or(Duration::from_secs(5));
        let key = (
            Arc::as_ptr(&outbound) as *const () as usize,
            outbound.name().to_owned(),
            url.to_owned(),
            timeout,
        );
        if let Some((at, result)) = self
            .finished_url_tests
            .lock()
            .expect("finished_url_tests poisoned")
            .get(&key)
            && at.elapsed() < max_age
        {
            return result.clone();
        }
        self.url_tests
            .work(key.clone(), || async move {
                let _permit = match health_check {
                    Some(_) => Some(
                        self.check_semaphore
                            .acquire()
                            .await
                            .expect("semaphore closed"),
                    ),
                    None => None,
                };
                let result = self
                    .run_url_test(outbound, &key.2, key.3)
                    .await
                    .map_err(|e| (e.kind(), e.to_string()));
                if result.is_err() && health_check == Some(true) {
                    let mut state = self.proxy_state.write().await;
                    let entry = state.entry(key.1.clone()).or_default();
                    entry.consecutive_failures =
                        entry.consecutive_failures.saturating_add(1);
                }
                let mut finished = self
                    .finished_url_tests
                    .lock()
                    .expect("finished_url_tests poisoned");
                finished.retain(|_, (at, _)| at.elapsed() < URL_TEST_RETENTION);
                finished.insert(key, (std::time::Instant::now(), result.clone()));
                result
            })
            .await
    }

    #[instrument(skip(self, outbound))]
    async fn run_url_test(
        &self,
        outbound: AnyOutboundHandler,
        url: &str,
        timeout: Duration,
    ) -> std::io::Result<(Duration, Duration)> {
        trace!("started");
        let name = outbound.name().to_owned();
        let name_clone = name.clone();

        let dns_resolver = self.dns_resolver.clone();
        let tester = async move {
            let name = name_clone;

            let uri = url
                .parse::<http::Uri>()
                .map_err(|e| new_io_error(format!("invalid url: {url}: {e}")))?;

            let authority = uri.authority().ok_or_else(|| {
                new_io_error(format!("invalid url: {url}: no host found"))
            })?;
            let host = authority.host().to_owned();
            let port = uri.port_u16().unwrap_or(match uri.scheme_str() {
                None => 80,
                Some(s) => match s {
                    "http" => 80,
                    "https" => 443,
                    _ => {
                        return Err(new_io_error(format!(
                            "invalid url: {url}: unsupported scheme {s}"
                        )));
                    }
                },
            });

            let sess = Session {
                destination: (host.to_owned(), port)
                    .try_into()
                    .expect("must be valid destination"),
                iface: self.default_interface.read().await.clone(),
                so_mark: self.fw_mark,
                ..Default::default()
            };

            let (stream, connect_delay) = tokio::time::timeout(
                timeout,
                TimedFuture::new(
                    outbound.connect_stream(&sess, dns_resolver.clone()),
                ),
            )
            .await
            .context("URL test timeout")
            .into_io()?;

            let stream = match stream {
                Ok(s) => s,
                Err(e) => {
                    if matches!(outbound.proto(), OutboundType::Anytls) {
                        let tcp_ms = connect_delay.as_millis();
                        debug!(
                            "AnyTLS {} handshake failed ({e}, {tcp_ms}ms TCP)",
                            name
                        );
                    }
                    return Err(e);
                }
            };

            let unified = self.unified_delay.load(Ordering::Relaxed);
            let request = || {
                let target = uri.path_and_query().map_or("/", |p| p.as_str());
                let builder = if unified {
                    Request::head(target)
                } else {
                    Request::get(target)
                };
                builder
                    .header(hyper::header::HOST, authority.as_str())
                    .header(
                        hyper::header::CONNECTION,
                        if unified { "keep-alive" } else { "close" },
                    )
                    .version(hyper::Version::HTTP_11)
                    .body(Empty::<Bytes>::new())
                    .map_err(new_io_error)
            };

            let mut tls_handshake_delay = None;
            let mut sender = match uri.scheme() {
                Some(scheme) if scheme == &http::uri::Scheme::HTTP => {
                    let io = TokioIo::new(stream);
                    let (sender, conn) = tokio::time::timeout(
                        timeout,
                        hyper::client::conn::http1::handshake(io),
                    )
                    .await
                    .map_err(|_| new_io_error("HTTP handshake timed out"))?
                    .map_err(|e| {
                        new_io_error(format!("failed to handshake: {e}"))
                    })?;

                    tokio::task::spawn(async move {
                        if let Err(err) = conn.await {
                            warn!("HTTP connection error: {}", err);
                        }
                    });

                    sender
                }
                Some(scheme) if scheme == &http::uri::Scheme::HTTPS => {
                    let mut tls_config = rustls::ClientConfig::builder()
                        .with_root_certificates(GLOBAL_ROOT_STORE.clone())
                        .with_no_client_auth();

                    if std::env::var("SSLKEYLOGFILE").is_ok() {
                        debug!("Enabling TLS key logging");
                        tls_config.key_log = Arc::new(rustls::KeyLogFile::new());
                    }

                    let connector =
                        tokio_rustls::TlsConnector::from(Arc::new(tls_config));

                    let (stream, delay) = tokio::time::timeout(
                        timeout,
                        TimedFuture::new(connector.connect(
                            host.try_into().map_err(new_io_error)?,
                            stream,
                        )),
                    )
                    .await?;

                    let stream = stream?;

                    let io = TokioIo::new(stream);

                    let (sender, conn) = tokio::time::timeout(
                        timeout,
                        hyper::client::conn::http1::handshake(io),
                    )
                    .await
                    .map_err(|_| new_io_error("HTTPS handshake timed out"))?
                    .map_err(|e| {
                        new_io_error(format!("failed to handshake: {e}"))
                    })?;

                    tokio::task::spawn(async move {
                        if let Err(err) = conn.await {
                            warn!("HTTP connection error: {}", err);
                        }
                    });

                    tls_handshake_delay = Some(delay);

                    sender
                }
                _ => {
                    return Err(new_io_error(format!(
                        "invalid url: {url}: unsupported scheme"
                    )));
                }
            };

            let deadline = tokio::time::Instant::now() + timeout;
            let (first, first_delay) = tokio::time::timeout_at(
                deadline,
                TimedFuture::new(Box::pin(sender.send_request(request()?))),
            )
            .await
            .map_err(|_| new_io_error(format!("timeout for {url}")))?;
            let first = first.map_err(|e| {
                new_io_error(format!("urltest for proxy {name} failed: {e}"))
            })?;
            trace!(status = ?first.status(), delay = ?first_delay, "URL test succeeded");
            drop(first);
            let mut delay = first_delay;
            if unified {
                // If the server closes after the first response, its successful
                // measurement still counts.
                let request_for_second = request()?;
                let second = async {
                    sender.ready().await?;
                    let (reply, duration) = TimedFuture::new(Box::pin(
                        sender.send_request(request_for_second),
                    ))
                    .await;
                    reply?;
                    Ok::<_, hyper::Error>(duration)
                };
                if let Ok(Ok(second_delay)) =
                    tokio::time::timeout_at(deadline, second).await
                {
                    delay = second_delay;
                }
            }
            // Clash API clients reserve a zero delay for a failed probe.
            let minimum = Duration::from_millis(1);
            Ok((
                delay.max(minimum),
                (connect_delay + tls_handshake_delay.unwrap_or_default() + delay)
                    .max(minimum),
            ))
        };

        let result = tester.await;

        self.report_alive(
            &name,
            result.is_ok(),
            Some(DelayHistory {
                time: Utc::now(),
                delay: result
                    .as_ref()
                    .map(|(actual, _)| *actual)
                    .unwrap_or_default(),
            }),
        )
        .await;

        result
    }

    /// Based on session characteristics and traffic statistics.
    pub async fn get_site_tuning(&self, sess: &Session) -> SiteTuning {
        // Extract traffic statistics from the session if available
        let traffic_stats = sess.traffic_stats.as_ref();

        // Attempt intelligent pattern detection if traffic statistics are
        // available
        if let Some(stats) = traffic_stats {
            let pattern = self.analyze_traffic_pattern(stats, sess).await;

            // Only use pattern-specific tuning if confidence is high enough
            if pattern.confidence > 0.6 {
                // Apply pattern-specific tuning parameters optimized for each
                // traffic type
                let mut tuning = match pattern.pattern_type {
                    // Gaming: Ultra-low latency critical, high packet loss
                    // penalty
                    TrafficPatternType::Gaming => SiteTuning {
                        delay_weight: Some(0.1),
                        packet_loss_weight: Some(8000.0),
                        rtt_weight: Some(0.1),
                        alive_penalty: Some(20000.0),
                    },
                    // Voice calls: Low latency important, moderate packet loss
                    // sensitivity
                    TrafficPatternType::VoiceCall => SiteTuning {
                        delay_weight: Some(0.2),
                        packet_loss_weight: Some(6000.0),
                        rtt_weight: Some(0.2),
                        alive_penalty: Some(15000.0),
                    },
                    // Video calls: Balance between latency and stability
                    TrafficPatternType::VideoCall => SiteTuning {
                        delay_weight: Some(0.4),
                        packet_loss_weight: Some(5000.0),
                        rtt_weight: Some(0.3),
                        alive_penalty: Some(12000.0),
                    },
                    // Video streaming: Favor stability over low latency
                    TrafficPatternType::VideoStreaming => SiteTuning {
                        delay_weight: Some(0.5),
                        packet_loss_weight: Some(4000.0),
                        rtt_weight: Some(0.4),
                        alive_penalty: Some(10000.0),
                    },
                    // Web browsing: Balanced approach for general usage
                    TrafficPatternType::WebBrowsing => SiteTuning {
                        delay_weight: Some(0.6),
                        packet_loss_weight: Some(2000.0),
                        rtt_weight: Some(0.5),
                        alive_penalty: Some(6000.0),
                    },
                    // Messaging: Moderate latency tolerance, low bandwidth
                    TrafficPatternType::Messaging => SiteTuning {
                        delay_weight: Some(0.8),
                        packet_loss_weight: Some(1500.0),
                        rtt_weight: Some(0.4),
                        alive_penalty: Some(5000.0),
                    },
                    // File upload: Prioritize connection stability over speed
                    TrafficPatternType::FileUpload => SiteTuning {
                        delay_weight: Some(1.2),
                        packet_loss_weight: Some(800.0),
                        rtt_weight: Some(0.8),
                        alive_penalty: Some(4000.0),
                    },
                    // File download: Maximum stability for large transfers
                    TrafficPatternType::FileDownload => SiteTuning {
                        delay_weight: Some(1.5),
                        packet_loss_weight: Some(500.0),
                        rtt_weight: Some(1.0),
                        alive_penalty: Some(3000.0),
                    },
                    // Unknown patterns: Use fallback logic
                    _ => self.get_fallback_tuning(sess),
                };

                // Apply data size scaling factor for large transfers
                // Larger transfers benefit more from stable connections
                let data_size_factor = self.calculate_data_size_factor(stats);
                if let Some(ref mut delay_weight) = tuning.delay_weight {
                    *delay_weight *= data_size_factor;
                }
                return tuning;
            }
        }

        // Fallback to protocol and port-based tuning when no traffic data
        // is available or pattern confidence is too low
        self.get_fallback_tuning(sess)
    }

    /// Fallback tuning based on protocol and port
    fn get_fallback_tuning(&self, sess: &Session) -> SiteTuning {
        let is_udp = matches!(sess.network, crate::session::Network::Udp);
        let port = sess.destination.port();

        if is_udp {
            // UDP: games, VoIP, real-time - prioritize low latency
            SiteTuning {
                delay_weight: Some(0.3),
                packet_loss_weight: Some(3000.0),
                rtt_weight: Some(0.3),
                alive_penalty: Some(15000.0),
            }
        } else if port == 80 || port == 443 {
            // HTTP/HTTPS: balance latency and stability
            SiteTuning {
                delay_weight: Some(0.7),
                packet_loss_weight: Some(2000.0),
                rtt_weight: Some(0.7),
                alive_penalty: Some(8000.0),
            }
        } else if matches!(port, 21 | 22 | 115 | 989 | 990) {
            // FTP/SFTP: prioritize stability for file transfers
            SiteTuning {
                delay_weight: Some(1.2),
                packet_loss_weight: Some(1000.0),
                rtt_weight: Some(1.2),
                alive_penalty: Some(5000.0),
            }
        } else {
            // Default balanced tuning
            SiteTuning::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        app::{
            dispatcher::InstrumentedStreamWrapper, dns::MockClashResolver,
            remote_content_manager,
        },
        config::internal::proxy::PROXY_DIRECT,
        proxy::{direct, mocks::MockDummyOutboundHandler},
        tests::initialize,
    };
    use futures::TryFutureExt;
    use httpmock::{Method::GET, MockServer};
    use std::{net::Ipv4Addr, sync::Arc, time::Duration};

    #[tokio::test]
    async fn test_proxy_manager_alive() {
        initialize();

        let server = MockServer::start();
        server.mock(|when, then| {
            when.method(GET).path("/generate_204");
            then.status(204);
        });
        let url = server.url("/generate_204");
        let warm = server.mock(|when, then| {
            when.method(httpmock::Method::HEAD).path("/warm");
            then.status(204);
        });

        let mut mock_resolver = MockClashResolver::new();
        mock_resolver
            .expect_resolve()
            .returning(|_, _| Ok(Some(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST))));
        mock_resolver.expect_ipv6().return_const(false);

        let manager =
            remote_content_manager::ProxyManager::new(Arc::new(mock_resolver), None);

        let mock_handler = Arc::new(direct::Handler::new(PROXY_DIRECT));

        manager
            .unified_delay
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let (delay, _) = manager
            .url_test(mock_handler.clone(), &server.url("/warm"), None)
            .await
            .unwrap();
        assert!(delay >= Duration::from_millis(1));
        warm.assert_calls(2);
        manager
            .unified_delay
            .store(false, std::sync::atomic::Ordering::Relaxed);

        manager
            .url_test(mock_handler.clone(), &url, None)
            .await
            .expect("test failed");

        assert!(manager.alive(PROXY_DIRECT).await);
        assert!(
            manager
                .last_delay(PROXY_DIRECT)
                .await
                .is_some_and(|x| x.as_nanos() > 0)
        );
        assert!(!manager.delay_history(PROXY_DIRECT).await.is_empty());

        manager.report_alive(PROXY_DIRECT, false, None).await;
        assert!(!manager.alive(PROXY_DIRECT).await);

        for _ in 0..10 {
            manager
                .url_test(mock_handler.clone(), &url, None)
                .await
                .expect("test failed");
        }

        assert!(manager.alive(PROXY_DIRECT).await);
        assert!(
            manager
                .last_delay(PROXY_DIRECT)
                .await
                .is_some_and(|x| x.as_nanos() > 0)
        );
        assert_eq!(manager.delay_history(PROXY_DIRECT).await.len(), 10);
    }

    #[tokio::test]
    async fn test_proxy_manager_timeout() {
        initialize();

        let mut mock_resolver = MockClashResolver::new();
        mock_resolver.expect_resolve().returning(|_, _| {
            Ok(Some(std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))))
        });

        let manager =
            remote_content_manager::ProxyManager::new(Arc::new(mock_resolver), None);

        let mut mock_handler = MockDummyOutboundHandler::new();
        mock_handler
            .expect_name()
            .return_const(PROXY_DIRECT.to_owned());
        mock_handler
            .expect_proto()
            .return_const(crate::proxy::OutboundType::Direct);
        mock_handler.expect_connect_stream().returning(|_, _| {
            Ok(Box::new(InstrumentedStreamWrapper::new(
                tokio_test::io::Builder::new()
                    .wait(Duration::from_secs(10))
                    .build(),
            )))
        });

        let mock_handler = Arc::new(mock_handler);

        let result = manager
            .url_test(
                mock_handler.clone(),
                "http://www.gstatic.com/generate_204",
                Some(Duration::from_secs(3)),
            )
            .map_err(|x| assert!(x.to_string().contains("timeout")))
            .await;

        assert!(result.is_err());
        assert!(!manager.alive(PROXY_DIRECT).await);
        assert_eq!(manager.last_delay(PROXY_DIRECT).await, None);
        assert_eq!(manager.delay_history(PROXY_DIRECT).await.len(), 1);
    }

    /// Backoff for a dead proxy is counted in checks that include it, not in
    /// checks of any group.
    #[tokio::test]
    async fn backoff_is_not_shortened_by_other_groups() {
        use crate::proxy::{
            AnyOutboundHandler,
            utils::test_utils::noop::{NoopOutboundHandler, NoopResolver},
        };

        let manager =
            remote_content_manager::ProxyManager::new(Arc::new(NoopResolver), None);
        let backoff = manager.backoff_rounds;
        let dead: Vec<AnyOutboundHandler> = vec![Arc::new(NoopOutboundHandler {
            name: "dead".into(),
        })];
        let other: Vec<AnyOutboundHandler> = vec![Arc::new(NoopOutboundHandler {
            name: "other".into(),
        })];
        let url = "http://www.gstatic.com/generate_204";
        let skipped = |r: &std::io::Result<_>| {
            r.as_ref().is_err_and(|e| e.to_string().contains("backoff"))
        };

        // Three failures put "dead" into backoff.
        for _ in 0..3 {
            let r = manager.check(&dead, url, None, false).await;
            assert!(!skipped(&r[0]));
        }
        // Another group's checks must not advance the backoff of "dead".
        for _ in 0..backoff * 2 {
            manager.check(&other, url, None, false).await;
        }
        for _ in 1..backoff {
            let r = manager.check(&dead, url, None, false).await;
            assert!(skipped(&r[0]), "dead proxy should still be in backoff");
        }
        // The `backoff_rounds`-th check that includes it tests it again.
        let r = manager.check(&dead, url, None, false).await;
        assert!(!skipped(&r[0]));
    }

    /// A proxy in several groups backs off for as many rounds as a proxy in
    /// one group: checks within `max_age` of each other are one round.
    #[tokio::test(start_paused = true)]
    async fn backoff_counts_one_round_for_groups_sharing_a_proxy() {
        use crate::proxy::{
            AnyOutboundHandler,
            utils::test_utils::noop::{NoopOutboundHandler, NoopResolver},
        };

        let manager =
            remote_content_manager::ProxyManager::new(Arc::new(NoopResolver), None);
        let backoff = manager.backoff_rounds;
        let dead: Vec<AnyOutboundHandler> = vec![Arc::new(NoopOutboundHandler {
            name: "dead".into(),
        })];
        let url = "http://www.gstatic.com/generate_204";
        let max_age = Duration::from_secs(60);
        let skipped = |r: &std::io::Result<_>| {
            r.as_ref().is_err_and(|e| e.to_string().contains("backoff"))
        };

        for _ in 0..3 {
            manager.check(&dead, url, None, false).await;
        }
        for _ in 1..backoff {
            tokio::time::advance(max_age * 2).await;
            // Two groups containing "dead" tick in the same round.
            for _ in 0..2 {
                let r = manager
                    .check_with_max_age(&dead, url, None, false, max_age)
                    .await;
                assert!(skipped(&r[0]), "dead proxy should still be in backoff");
            }
        }
        tokio::time::advance(max_age * 2).await;
        let r = manager
            .check_with_max_age(&dead, url, None, false, max_age)
            .await;
        assert!(!skipped(&r[0]));
    }

    #[tokio::test]
    async fn batched_health_lookups_match_single_ones() {
        use crate::proxy::utils::test_utils::noop::NoopResolver;

        let manager =
            remote_content_manager::ProxyManager::new(Arc::new(NoopResolver), None);
        manager
            .report_delay("up", true, Duration::from_millis(100))
            .await;
        manager
            .report_delay("down", true, Duration::from_millis(50))
            .await;
        manager.report_delay("down", false, Duration::ZERO).await;
        let names = ["up", "down", "unknown"];
        let batch = manager.alive_and_last_delays(names).await;
        for (name, pair) in names.into_iter().zip(batch) {
            assert_eq!(manager.alive_and_last_delay(name).await, pair);
            let m = manager.health_metrics(name).await;
            assert_eq!(m.alive, manager.alive(name).await);
            assert_eq!(m.last_delay, manager.last_delay(name).await);
            assert_eq!(m.packet_loss, manager.get_packet_loss(name).await);
            assert_eq!(m.rtt, manager.get_rtt(name).await);
        }
    }

    #[tokio::test]
    async fn rtt_excludes_failed_tests() {
        use crate::proxy::utils::test_utils::noop::NoopResolver;

        let manager =
            remote_content_manager::ProxyManager::new(Arc::new(NoopResolver), None);
        manager
            .report_delay("p", true, Duration::from_millis(100))
            .await;
        manager.report_delay("p", false, Duration::ZERO).await;
        manager
            .report_delay("p", true, Duration::from_millis(300))
            .await;
        assert_eq!(manager.get_rtt("p").await, Some(200.0));
        assert_eq!(manager.get_packet_loss("p").await, Some(1.0 / 3.0));

        manager.report_delay("q", false, Duration::ZERO).await;
        assert_eq!(manager.get_rtt("q").await, None);
    }

    #[tokio::test]
    async fn concurrent_url_tests_share_one_request() {
        initialize();

        let server = MockServer::start();
        let mock = server.mock(|when, then| {
            when.method(GET).path("/generate_204");
            then.status(204).delay(Duration::from_millis(300));
        });
        let url = server.url("/generate_204");

        let mut mock_resolver = MockClashResolver::new();
        mock_resolver
            .expect_resolve()
            .returning(|_, _| Ok(Some(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST))));
        mock_resolver.expect_ipv6().return_const(false);
        let manager =
            remote_content_manager::ProxyManager::new(Arc::new(mock_resolver), None);
        let handler: crate::proxy::AnyOutboundHandler =
            Arc::new(direct::Handler::new(PROXY_DIRECT));

        let results = futures::future::join_all(
            (0..5).map(|_| manager.url_test(handler.clone(), &url, None)),
        )
        .await;
        assert!(results.iter().all(|r| r.is_ok()));
        mock.assert_calls(1);
        assert_eq!(manager.delay_history(PROXY_DIRECT).await.len(), 1);

        // A finished test is reused only by checks that accept its age.
        let proxies = vec![handler];
        manager
            .check_with_max_age(&proxies, &url, None, false, Duration::from_secs(60))
            .await;
        mock.assert_calls(1);
        manager.check(&proxies, &url, None, false).await;
        mock.assert_calls(2);

        // Queued checks join the running test instead of each holding a permit.
        let mut manager = manager;
        manager.check_semaphore = Arc::new(tokio::sync::Semaphore::new(1));
        tokio::join!(
            manager.check(&proxies, &url, None, false),
            manager.check(&proxies, &url, None, false),
        );
        mock.assert_calls(3);

        // A replacement handler with the same name gets its own test.
        let replacement: crate::proxy::AnyOutboundHandler =
            Arc::new(direct::Handler::new(PROXY_DIRECT));
        let (a, b) = tokio::join!(
            manager.url_test(proxies[0].clone(), &url, None),
            manager.url_test(replacement, &url, None),
        );
        assert!(a.is_ok() && b.is_ok());
        mock.assert_calls(5);
    }

    #[tokio::test]
    async fn overlapping_checks_count_one_failure() {
        use crate::proxy::{
            AnyOutboundHandler, utils::test_utils::noop::NoopResolver,
        };

        let manager =
            remote_content_manager::ProxyManager::new(Arc::new(NoopResolver), None);
        let mut handler = MockDummyOutboundHandler::new();
        handler.expect_name().return_const("dead".to_owned());
        handler
            .expect_proto()
            .return_const(crate::proxy::OutboundType::Direct);
        handler.expect_connect_stream().returning(|_, _| {
            Ok(Box::new(InstrumentedStreamWrapper::new(
                tokio_test::io::Builder::new()
                    .wait(Duration::from_secs(10))
                    .build(),
            )))
        });
        let dead: Vec<AnyOutboundHandler> = vec![Arc::new(handler)];
        let url = "http://www.gstatic.com/generate_204";
        let timeout = Some(Duration::from_millis(200));

        let (a, b) = tokio::join!(
            manager.check(&dead, url, timeout, false),
            manager.check(&dead, url, timeout, false),
        );
        assert!(a[0].is_err() && b[0].is_err());
        let state = manager.proxy_state.read().await;
        assert_eq!(state["dead"].consecutive_failures, 1);
    }
}
