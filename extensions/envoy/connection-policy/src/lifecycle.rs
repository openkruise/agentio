// Copyright 2026 The Kruise Authors
// SPDX-License-Identifier: Apache-2.0

use envoy_proxy_dynamic_modules_rust_sdk::{
    BootstrapExtension, BootstrapExtensionConfig, CompletionCallback, EnvoyBootstrapExtension,
    EnvoyBootstrapExtensionConfig,
};
use std::sync::{Mutex, OnceLock};

// The HTTP and TCP filters share one bootstrap extension in this library.
// Envoy requires scheduler commits to stop before it tears down worker dispatchers.
static NOTIFICATIONS: OnceLock<Notifications> = OnceLock::new();

#[derive(Default)]
pub struct Notifications {
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    in_flight: usize,
    shutdown: Option<Vec<Box<dyn FnOnce() + Send>>>,
}

impl Notifications {
    pub fn registered() -> Result<&'static Self, String> {
        // Unit tests construct filter configs without running Envoy's bootstrap.
        #[cfg(test)]
        NOTIFICATIONS.get_or_init(Self::default);
        NOTIFICATIONS
            .get()
            .ok_or_else(|| "DNS requires the agentio.dns_lifecycle bootstrap extension".to_owned())
    }

    pub fn submit(&self, notify: impl FnOnce()) {
        {
            let mut state = self.state.lock().unwrap();
            if state.shutdown.is_some() {
                return;
            }
            state.in_flight += 1;
        }
        // commit() may synchronously destroy the last filter reference.
        let _submission = Submission(self);
        notify();
    }

    fn shutdown(&self, done: impl FnOnce() + Send + 'static) {
        let mut state = self.state.lock().unwrap();
        let busy = state.in_flight != 0;
        let callbacks = state.shutdown.get_or_insert_with(Vec::new);
        if busy {
            // Each ShutdownExit notification has its own completion callback.
            callbacks.push(Box::new(done));
        } else {
            drop(state);
            done();
        }
    }
}

struct Submission<'a>(&'a Notifications);

impl Drop for Submission<'_> {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap();
        state.in_flight -= 1;
        if state.in_flight == 0
            && let Some(callbacks) = &mut state.shutdown
        {
            let callbacks = std::mem::take(callbacks);
            drop(state);
            for done in callbacks {
                done();
            }
        }
    }
}

struct Bootstrap;

impl BootstrapExtensionConfig for Bootstrap {
    fn new_bootstrap_extension(
        &self,
        _: &mut dyn EnvoyBootstrapExtension,
    ) -> Box<dyn BootstrapExtension> {
        Box::new(Bootstrap)
    }
}

impl BootstrapExtension for Bootstrap {
    fn on_shutdown(&mut self, _: &mut dyn EnvoyBootstrapExtension, done: CompletionCallback) {
        NOTIFICATIONS.get().unwrap().shutdown(move || done.done());
    }
}

pub fn new_config(
    config: &mut dyn EnvoyBootstrapExtensionConfig,
    name: &str,
    _: &[u8],
) -> Option<Box<dyn BootstrapExtensionConfig>> {
    if name != "agentio.dns_lifecycle" {
        return None;
    }
    NOTIFICATIONS.set(Notifications::default()).ok()?;
    config.signal_init_complete();
    Some(Box::new(Bootstrap))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn repeated_shutdown_waits_for_the_last_commit_and_rejects_new_commits() {
        let notifications = Notifications::default();
        let (tx, rx) = mpsc::channel();
        notifications.submit(|| {
            notifications.submit(|| {
                for id in 0..2 {
                    let tx = tx.clone();
                    notifications.shutdown(move || tx.send(id).unwrap());
                }
                notifications.submit(|| panic!("commit during shutdown"));
            });
            assert!(rx.try_recv().is_err());
        });
        assert_eq!(rx.try_iter().collect::<Vec<_>>(), [0, 1]);
        notifications.shutdown(move || tx.send(2).unwrap());
        assert_eq!(rx.try_recv().unwrap(), 2);
        notifications.submit(|| panic!("commit after shutdown"));
    }
}
