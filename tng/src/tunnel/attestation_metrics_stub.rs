//! The browser build has no attestation metrics, so a tracker records nothing.

#[derive(Clone)]
pub struct AttemptTracker;

impl AttemptTracker {
    pub fn disabled() -> Self {
        Self
    }

    pub fn mark_started(&mut self) {}

    pub fn mark_succeeded(self) {}

    pub fn mark_failed(self) {}
}
