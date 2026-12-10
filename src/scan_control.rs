use crate::config::ScannerProvider;
use std::collections::HashMap;
use std::future::{self, Future};
use std::sync::{Arc, Mutex};
use tokio::sync::watch;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ScanState {
    Running,
    Paused,
    Cancelled,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScanTarget {
    LocalStatic,
    Provider(ScannerProvider),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanOutcome {
    Complete,
    Limited,
    Skipped,
    Cancelled,
    Failed,
}

impl ScanTarget {
    pub fn label(self) -> &'static str {
        match self {
            Self::LocalStatic => "Local PE & YARA-X",
            Self::Provider(provider) => provider.short_label(),
        }
    }
}

#[derive(Clone)]
pub struct ScanControl {
    state: watch::Sender<ScanState>,
    active: Arc<Mutex<HashMap<ScanTarget, watch::Sender<bool>>>>,
    outcomes: Arc<Mutex<HashMap<ScanTarget, ScanOutcome>>>,
}

impl ScanControl {
    pub fn new() -> Self {
        Self {
            state: watch::channel(ScanState::Running).0,
            active: Arc::default(),
            outcomes: Arc::default(),
        }
    }

    pub fn state(&self) -> ScanState {
        *self.state.borrow()
    }

    pub fn toggle_pause(&self) {
        self.state.send_if_modified(|state| {
            *state = match state {
                ScanState::Running => ScanState::Paused,
                ScanState::Paused => ScanState::Running,
                ScanState::Cancelled => return false,
            };
            true
        });
    }

    pub fn cancel(&self) {
        self.state.send_replace(ScanState::Cancelled);
    }

    pub fn active_scanners(&self) -> Vec<(ScanTarget, watch::Sender<bool>)> {
        let active = self.active.lock().unwrap();
        let mut scanners: Vec<_> = active.iter()
            .filter(|(_, skip)| !*skip.borrow())
            .map(|(&target, skip)| (target, skip.clone()))
            .collect();
        scanners.sort_unstable_by_key(|(target, _)| target.label());
        scanners
    }

    pub fn record_outcome(&self, target: ScanTarget, outcome: ScanOutcome) {
        self.outcomes.lock().unwrap().insert(target, outcome);
    }

    pub fn outcomes(&self) -> HashMap<ScanTarget, ScanOutcome> {
        self.outcomes.lock().unwrap().clone()
    }

    pub async fn ready(&self) -> bool {
        self.run(future::ready(())).await.is_some()
    }

    pub async fn run<T>(&self, work: impl Future<Output = T>) -> Option<T> {
        let mut state = self.state.subscribe();
        tokio::pin!(work);
        loop {
            let current = *state.borrow_and_update();
            match current {
                ScanState::Running => tokio::select! {
                    biased;
                    _ = state.changed() => {},
                    result = &mut work => return Some(result),
                },
                ScanState::Paused => {
                    let _ = state.changed().await;
                }
                ScanState::Cancelled => return None,
            }
        }
    }

    pub async fn run_scanner<T>(
        &self,
        provider: ScannerProvider,
        work: impl Future<Output = T>,
    ) -> Option<T> {
        let mut registration = self.register(ScanTarget::Provider(provider));
        tokio::select! {
            biased;
            _ = registration.skipped.wait_for(|requested| *requested) => None,
            result = self.run(work) => result,
        }
    }

    pub fn register(&self, target: ScanTarget) -> ActiveScanner<'_> {
        let (skip, skipped) = watch::channel(false);
        self.outcomes.lock().unwrap().remove(&target);
        self.active.lock().unwrap().insert(target, skip);
        ActiveScanner { control: self, target, skipped }
    }
}

pub struct ActiveScanner<'a> {
    control: &'a ScanControl,
    target: ScanTarget,
    skipped: watch::Receiver<bool>,
}

impl ActiveScanner<'_> {
    pub fn skip_requested(&self) -> bool {
        *self.skipped.borrow()
    }
}

impl Drop for ActiveScanner<'_> {
    fn drop(&mut self) {
        self.control.active.lock().unwrap().remove(&self.target);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::oneshot;

    #[tokio::test]
    async fn pause_holds_a_running_scanner_until_resume() {
        let control = ScanControl::new();
        let (started, running) = oneshot::channel();
        let (finish, result) = oneshot::channel();
        let worker = control.clone();
        let job = tokio::spawn(async move {
            worker.run_scanner(ScannerProvider::Die, async {
                let _ = started.send(());
                result.await.unwrap()
            }).await
        });
        running.await.unwrap();
        control.toggle_pause();
        finish.send(42).unwrap();
        tokio::task::yield_now().await;
        assert!(!job.is_finished());
        control.toggle_pause();
        assert_eq!(job.await.unwrap(), Some(42));
    }

    #[tokio::test]
    async fn skip_affects_only_the_selected_run_and_cancel_works_while_paused() {
        let control = ScanControl::new();
        let first = control.run_scanner(ScannerProvider::Die, future::pending::<()>());
        let second = control.run_scanner(ScannerProvider::Capa, future::pending::<()>());
        tokio::pin!(first, second);
        tokio::select! { biased; _ = &mut first => panic!("completed"), _ = future::ready(()) => {} }
        tokio::select! { biased; _ = &mut second => panic!("completed"), _ = future::ready(()) => {} }

        control.toggle_pause();
        let (_, skip) = control.active_scanners().into_iter()
            .find(|(target, _)| *target == ScanTarget::Provider(ScannerProvider::Die)).unwrap();
        skip.send_replace(true);
        assert_eq!(first.await, None);
        let active: Vec<_> = control.active_scanners().into_iter().map(|(provider, _)| provider).collect();
        assert!(active == vec![ScanTarget::Provider(ScannerProvider::Capa)]);

        control.toggle_pause();
        let next = control.run_scanner(ScannerProvider::Die, future::ready(42));
        skip.send_replace(true);
        assert_eq!(next.await, Some(42));
        control.toggle_pause();
        control.cancel();
        assert_eq!(second.await, None);
        assert!(!control.ready().await);
        assert!(control.active_scanners().is_empty());
    }
}
