//! Limit and cleanup for one extraction job.
//!
//! A job runs in its own task. The caller waits for it up to the limit, and
//! dropping the wait — on timeout, or because the client went away and its
//! handler was dropped — aborts the task. What a job must give back whatever
//! ends it (the pool slot) hangs on an [`OnDrop`], not on reaching the last
//! line.

use std::future::Future;
use std::time::Duration;

/// Why a job ended without a result of its own.
#[derive(Debug, thiserror::Error)]
pub enum JobError {
    /// The authorization register refused the URL. Nothing was requested.
    #[error("{reason}")]
    Refused { code: &'static str, reason: String },

    /// The job did not finish within the limit and was stopped.
    #[error("extraction exceeded the {limit_secs} s limit")]
    TimedOut { limit_secs: u64 },

    /// The job's task ended without returning (a panic in an unwinding build).
    #[error("extraction ended unexpectedly")]
    Ended,
}

impl JobError {
    /// Stable machine-readable code.
    pub fn code(&self) -> &'static str {
        match self {
            JobError::Refused { code, .. } => code,
            JobError::TimedOut { .. } => "extract:timeout",
            JobError::Ended => "extract:ended",
        }
    }
}

/// Run `job` in its own task and wait for it for at most `limit`.
///
/// The task is separate so that the caller gets its answer on time and the job
/// is dropped as soon as it yields. Work that blocks its thread belongs in
/// `spawn_blocking`, as the browser launch is: a blocked runtime worker can
/// hold up the timer this limit depends on.
pub async fn run_limited<T, F>(limit: Duration, job: F) -> Result<T, JobError>
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    // A `JoinSet` aborts its tasks when it is dropped, a plain `JoinHandle`
    // would let the job run on.
    let mut running = tokio::task::JoinSet::new();
    running.spawn(job);
    match tokio::time::timeout(limit, running.join_next()).await {
        Ok(Some(Ok(value))) => Ok(value),
        Ok(Some(Err(_)) | None) => Err(JobError::Ended),
        Err(_) => Err(JobError::TimedOut {
            limit_secs: limit.as_secs(),
        }),
    }
}

/// Runs an async cleanup when dropped, in a task of its own, so it completes
/// even when the job that owned it was aborted.
///
/// Without a runtime (the process is going down) the cleanup is dropped
/// unrun, together with everything it holds.
#[must_use = "the cleanup runs as soon as this is dropped"]
pub struct OnDrop<F: Future<Output = ()> + Send + 'static>(Option<F>);

impl<F: Future<Output = ()> + Send + 'static> OnDrop<F> {
    pub fn new(cleanup: F) -> Self {
        Self(Some(cleanup))
    }
}

impl<F: Future<Output = ()> + Send + 'static> Drop for OnDrop<F> {
    fn drop(&mut self) {
        if let (Some(cleanup), Ok(runtime)) = (self.0.take(), tokio::runtime::Handle::try_current())
        {
            runtime.spawn(cleanup);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Semaphore;

    /// Longer than any test may take: a job that waits this long is stuck.
    const STUCK: Duration = Duration::from_secs(600);
    const LIMIT: Duration = Duration::from_millis(100);
    const PATIENCE: Duration = Duration::from_secs(10);

    /// One pool slot, and how often it was released.
    struct Slot {
        permits: Arc<Semaphore>,
        released: Arc<AtomicUsize>,
    }

    impl Slot {
        fn new() -> Self {
            Self {
                permits: Arc::new(Semaphore::new(1)),
                released: Arc::new(AtomicUsize::new(0)),
            }
        }

        /// A job shaped like the engine's: take the slot, arrange its release,
        /// then work. The release takes a moment, as killing a browser does.
        fn job<W>(&self, work: W) -> impl Future<Output = W::Output> + Send + 'static
        where
            W: Future + Send + 'static,
            W::Output: Send,
        {
            let permits = Arc::clone(&self.permits);
            let released = Arc::clone(&self.released);
            async move {
                let permit = permits.acquire_owned().await.expect("slot");
                let _slot = OnDrop::new(async move {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    released.fetch_add(1, Ordering::SeqCst);
                    drop(permit);
                });
                work.await
            }
        }

        /// Wait for the slot. Whoever gets it must find the release complete.
        async fn assert_released_once(&self) {
            let next = Arc::clone(&self.permits).acquire_owned();
            let _permit = tokio::time::timeout(PATIENCE, next)
                .await
                .expect("the slot never came back")
                .expect("slot");
            assert_eq!(self.released.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_finished_job_returns_its_value_and_releases_the_slot() {
        let slot = Slot::new();
        let value = run_limited(PATIENCE, slot.job(async { 7 })).await;
        assert_eq!(value.expect("value"), 7);
        slot.assert_released_once().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_limit_fires_and_releases_the_slot() {
        let slot = Slot::new();
        let work = async { tokio::time::sleep(STUCK).await };
        let outcome = tokio::time::timeout(PATIENCE, run_limited(LIMIT, slot.job(work)))
            .await
            .expect("the limit never fired");
        assert!(matches!(outcome, Err(JobError::TimedOut { .. })));
        slot.assert_released_once().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_limit_fires_while_the_job_waits_for_blocking_work() {
        let slot = Slot::new();
        let (unblock, blocked) = std::sync::mpsc::channel::<()>();
        let work = async move {
            let _ = tokio::task::spawn_blocking(move || blocked.recv()).await;
            tokio::time::sleep(STUCK).await;
        };
        // Started from a runtime worker, as an HTTP handler starts it.
        let request = tokio::spawn(run_limited(LIMIT, slot.job(work)));
        let outcome = tokio::time::timeout(PATIENCE, request)
            .await
            .expect("the limit never fired")
            .expect("request");
        assert!(matches!(outcome, Err(JobError::TimedOut { .. })));
        slot.assert_released_once().await;
        unblock.send(()).expect("the blocking work was still running");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_caller_that_goes_away_stops_the_job_and_releases_the_slot() {
        let slot = Slot::new();
        let (started, running) = tokio::sync::oneshot::channel::<()>();
        let work = async move {
            let _ = started.send(());
            tokio::time::sleep(STUCK).await;
        };
        // What the HTTP server does on disconnect: drop the handler's future.
        let request = tokio::spawn(run_limited(STUCK, slot.job(work)));
        running.await.expect("job started");
        request.abort();
        slot.assert_released_once().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_caller_that_goes_away_while_queued_leaves_the_slot_alone() {
        let slot = Slot::new();
        let held = Arc::clone(&slot.permits)
            .acquire_owned()
            .await
            .expect("slot");
        let outcome = run_limited(LIMIT, slot.job(async {})).await;
        assert!(matches!(outcome, Err(JobError::TimedOut { .. })));
        drop(held);
        let next = Arc::clone(&slot.permits).acquire_owned();
        let _permit = tokio::time::timeout(PATIENCE, next)
            .await
            .expect("the slot never came back")
            .expect("slot");
        assert_eq!(slot.released.load(Ordering::SeqCst), 0, "never taken");
    }
}
