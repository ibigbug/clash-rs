//! State management for smart proxy group
//!
//! This module provides centralized state management for the smart proxy
//! group, coordinating between different components like penalties,
//! statistics, and preferences.

use std::collections::HashMap;

use crate::{
    app::remote_content_manager::TrafficStats,
    common::utils::current_timestamp_secs, session::Session,
};
use serde::{Deserialize, Serialize};

use super::{
    penalty::ProxyPenalty,
    stats::{SiteStats, TrafficStatsCollector},
};

/// Serializable data for smart state persistence
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SmartStateData {
    /// Penalty tracking per proxy
    pub penalty: HashMap<String, ProxyPenalty>,
    /// Site-specific statistics per proxy
    pub site_stats: HashMap<String, HashMap<String, SiteStats>>,
}

/// Centralized state manager for smart proxy group
///
/// Coordinates all stateful components of the smart proxy group including
/// penalties, site statistics, traffic monitoring, and preferences.
pub struct SmartState {
    /// Penalty tracking per proxy
    penalty: HashMap<String, ProxyPenalty>,
    /// Site-specific statistics per proxy
    pub site_stats: HashMap<String, HashMap<String, SiteStats>>, /* Proxy name -> Site -> Stats */
    /// Real-time traffic statistics collector
    traffic_collector: TrafficStatsCollector,
    /// Unix second of the last [`Self::cleanup_stale_if_due`] run.
    last_cleanup_secs: Option<u64>,
}

impl SmartState {
    /// Create a new SmartState with default configuration
    ///
    /// # Returns
    /// New SmartState instance with default settings
    pub fn new() -> Self {
        Self {
            penalty: HashMap::new(),
            site_stats: HashMap::new(),
            traffic_collector: TrafficStatsCollector::new(),
            last_cleanup_secs: None,
        }
    }

    /// Create a new SmartState from imported data
    ///
    /// # Arguments
    /// * `data` - Optional `SmartStateData` to import
    ///
    /// # Returns
    /// New SmartState instance initialized from data or defaults
    pub fn new_with_imported_data(data: Option<SmartStateData>) -> Self {
        if let Some(imported_data) = data {
            Self {
                penalty: imported_data.penalty,
                site_stats: imported_data.site_stats,
                traffic_collector: TrafficStatsCollector::new(),
                last_cleanup_secs: None,
            }
        } else {
            Self::new() // Use default constructor
        }
    }

    /// Get or create penalty tracker for a proxy
    ///
    /// # Arguments
    /// * `proxy_name` - Name of the proxy
    ///
    /// # Returns
    /// Mutable reference to the proxy's penalty tracker
    pub fn get_penalty_mut(&mut self, proxy_name: &str) -> &mut ProxyPenalty {
        self.penalty.entry(proxy_name.to_string()).or_default()
    }

    /// Get penalty tracker for a proxy (read-only)
    ///
    /// # Arguments
    /// * `proxy_name` - Name of the proxy
    ///
    /// # Returns
    /// Reference to the proxy's penalty tracker, or None if not found
    pub fn get_penalty(&self, proxy_name: &str) -> Option<&ProxyPenalty> {
        self.penalty.get(proxy_name)
    }

    /// Get or create site statistics for a proxy-site combination
    ///
    /// # Arguments
    /// * `proxy_name` - Name of the proxy
    /// * `site` - Site identifier (hostname or IP)
    ///
    /// # Returns
    /// Mutable reference to the site statistics
    pub fn get_site_stats_mut(
        &mut self,
        proxy_name: &str,
        site: &str,
    ) -> &mut SiteStats {
        self.site_stats
            .entry(proxy_name.to_string())
            .or_default()
            .entry(site.to_string())
            .or_default()
    }

    /// Get site statistics for a proxy-site combination (read-only)
    ///
    /// # Arguments
    /// * `proxy_name` - Name of the proxy
    /// * `site` - Site identifier (hostname or IP)
    ///
    /// # Returns
    /// Reference to site statistics, or None if not found
    pub fn get_site_stats(
        &self,
        proxy_name: &str,
        site: &str,
    ) -> Option<&SiteStats> {
        self.site_stats
            .get(proxy_name)
            .and_then(|sites| sites.get(site))
    }

    /// Record a connection result for penalty and statistics tracking
    ///
    /// # Arguments
    /// * `proxy_name` - Name of the proxy used
    /// * `site` - Site that was accessed
    /// * `dest_ip` - Optional destination IP address
    /// * `delay` - Connection delay in milliseconds
    /// * `success` - Whether the connection was successful
    pub fn record_connection_result(
        &mut self,
        proxy_name: &str,
        site: &str,
        dest_ip: Option<&str>,
        delay: f64,
        success: bool,
    ) {
        // Update penalty
        let penalty = self.get_penalty_mut(proxy_name);
        if success {
            penalty.reward();
        } else {
            penalty.add_penalty();
        }

        // Update site statistics
        let site_stats = self.get_site_stats_mut(proxy_name, site);
        site_stats.add_result(delay, success);

        // Update IP statistics if available
        if let Some(ip) = dest_ip {
            let ip_stats = self.get_site_stats_mut(proxy_name, ip);
            ip_stats.add_result(delay, success);
        }
    }

    /// Generate session ID from session information
    ///
    /// # Arguments
    /// * `sess` - Session information
    ///
    /// # Returns
    /// Unique session identifier string
    pub fn generate_session_id(sess: &Session) -> String {
        format!("{}:{}->{}", sess.network, sess.source, sess.destination)
    }

    /// Start tracking traffic for a session
    ///
    /// # Arguments
    /// * `sess` - Session to start tracking
    pub fn start_traffic_tracking(&mut self, sess: &Session) {
        let session_id = Self::generate_session_id(sess);
        self.traffic_collector.start_session(&session_id);
    }

    /// Record traffic data for a session
    ///
    /// # Arguments
    /// * `sess` - Session information
    /// * `uploaded` - Bytes uploaded
    /// * `downloaded` - Bytes downloaded
    #[allow(dead_code)]
    pub fn record_traffic(
        &mut self,
        sess: &Session,
        uploaded: u64,
        downloaded: u64,
    ) {
        let session_id = Self::generate_session_id(sess);
        self.traffic_collector
            .record_transfer(&session_id, uploaded, downloaded);
    }

    /// Record a request event for a session
    ///
    /// # Arguments
    /// * `sess` - Session information
    pub fn record_request(&mut self, sess: &Session) {
        let session_id = Self::generate_session_id(sess);
        self.traffic_collector.record_request(&session_id);
    }

    /// Get traffic statistics for a session
    ///
    /// # Arguments
    /// * `sess` - Session information
    ///
    /// # Returns
    /// Traffic statistics if available
    pub fn get_traffic_stats(&self, sess: &Session) -> Option<TrafficStats> {
        let session_id = Self::generate_session_id(sess);
        self.traffic_collector.get_stats(&session_id)
    }

    /// [`Self::cleanup_stale`], at most once per whole Unix second. Penalty
    /// decay counts whole seconds, so a second run within one changes nothing.
    pub fn cleanup_stale_if_due(&mut self) {
        self.cleanup_stale_if_due_at(current_timestamp_secs());
    }

    fn cleanup_stale_if_due_at(&mut self, now: u64) {
        if self.last_cleanup_secs == Some(now) {
            return;
        }
        self.last_cleanup_secs = Some(now);
        self.cleanup_stale();
    }

    /// Clean up stale data to prevent memory leaks
    ///
    /// Removes outdated statistics, preferences, and other data
    /// that is no longer relevant or useful.
    pub fn cleanup_stale(&mut self) {
        // Clean up stale site statistics and remove empty proxy entries
        self.site_stats.retain(|_proxy, sites| {
            sites.retain(|_, site_stat| !site_stat.is_stale());
            !sites.is_empty() // Remove proxy entry if no sites left
        });

        // Clean up old traffic data
        self.traffic_collector.cleanup_old_sessions();

        // Clean up penalties: decay and remove negligible ones
        let negligible_threshold = 0.01;
        self.penalty.retain(|_, penalty| {
            penalty.decay();
            penalty.value() > negligible_threshold
        });
    }

    /// Export state data for persistence
    pub fn export_data(&self) -> SmartStateData {
        SmartStateData {
            penalty: self.penalty.clone(),
            site_stats: self.site_stats.clone(),
        }
    }
}

impl Default for SmartState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_smart_state_creation() {
        let state = SmartState::new();
        assert!(state.penalty.is_empty());
        assert!(state.site_stats.is_empty());
    }

    #[test]
    fn cleanup_runs_at_most_once_per_interval() {
        let mut state = SmartState::new();
        // A zero penalty is negligible, so a cleanup drops it.
        state.get_penalty_mut("a");
        state.cleanup_stale_if_due_at(100);
        assert!(state.get_penalty("a").is_none());

        state.get_penalty_mut("b");
        state.cleanup_stale_if_due_at(100);
        assert!(state.get_penalty("b").is_some());

        state.cleanup_stale_if_due_at(101);
        assert!(state.get_penalty("b").is_none());
    }

    /// A pick in a new whole second must decay penalties even if the last
    /// cleanup was under a second ago, or a following `add_penalty` resets
    /// the timestamp and the decay is lost.
    #[test]
    fn cleanup_decays_after_a_second_boundary() {
        let mut state = SmartState::new();
        let now = current_timestamp_secs();
        state.penalty.insert(
            "p".into(),
            serde_json::from_value(
                serde_json::json!({"value": 10.0, "last_update_secs": now - 1}),
            )
            .unwrap(),
        );
        // The previous cleanup ran in the previous second, possibly just
        // before the boundary.
        state.last_cleanup_secs = Some(now - 1);
        state.cleanup_stale_if_due();
        let decayed = state.get_penalty("p").unwrap().value();
        assert!(decayed < 10.0, "decay skipped: {decayed}");
        state.get_penalty_mut("p").add_penalty();
        assert!(state.get_penalty("p").unwrap().value() < 21.0);
    }

    #[test]
    fn test_penalty_tracking() {
        let mut state = SmartState::new();

        // Record a failure
        state.record_connection_result("proxy1", "example.com", None, 1000.0, false);

        let penalty = state.get_penalty("proxy1");
        assert!(penalty.is_some());
        assert!(penalty.unwrap().value() > 0.0);
    }
}
