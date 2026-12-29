use std::{
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

const CAPACITY: usize = 64;
const JOB_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) struct Jobs {
    permits: Arc<tokio::sync::Semaphore>,
    closed: AtomicBool,
}

impl Jobs {
    pub(crate) fn new() -> Self {
        Self {
            permits: Arc::new(tokio::sync::Semaphore::new(CAPACITY)),
            closed: AtomicBool::new(false),
        }
    }

    pub(crate) fn spawn(&self, work: impl Future<Output = ()> + Send + 'static) -> bool {
        if self.closed.load(Ordering::Acquire) {
            tracing::warn!("mail job queue is full or closed");
            return false;
        }
        let permit = match Arc::clone(&self.permits).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                tracing::warn!("mail job queue is full or closed");
                return false;
            }
        };
        if self.closed.load(Ordering::Acquire) {
            drop(permit);
            tracing::warn!("mail job queue is full or closed");
            return false;
        }

        tokio::spawn(async move {
            let mut job = tokio::spawn(work);
            match tokio::time::timeout(JOB_TIMEOUT, &mut job).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) if error.is_panic() => {
                    tracing::warn!("mail job panicked");
                }
                Ok(Err(_)) => {}
                Err(_) => {
                    job.abort();
                    let _ = job.await;
                    tracing::warn!("mail job timed out");
                }
            }
            drop(permit);
        });
        true
    }

    pub(crate) async fn close(&self) {
        self.closed.store(true, Ordering::Release);
        if let Ok(permits) = Arc::clone(&self.permits)
            .acquire_many_owned(CAPACITY as u32)
            .await
        {
            drop(permits);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        future::pending,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    };

    use tokio::{sync::oneshot, task::yield_now};

    use super::Jobs;

    struct OnDrop(Arc<AtomicBool>);

    impl Drop for OnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    #[tokio::test]
    async fn full_queue_rejects_jobs_and_close_waits_then_rejects_new_jobs() {
        let jobs = Arc::new(Jobs::new());
        let mut releases = Vec::new();
        for _ in 0..64 {
            let (release, wait) = oneshot::channel();
            assert!(jobs.spawn(async move {
                let _ = wait.await;
            }));
            releases.push(release);
        }
        assert!(!jobs.spawn(async {}));

        let closing = {
            let jobs = Arc::clone(&jobs);
            tokio::spawn(async move { jobs.close().await })
        };
        yield_now().await;
        assert!(!closing.is_finished());
        assert!(!jobs.spawn(async {}));
        for release in releases {
            let _ = release.send(());
        }
        assert!(closing.await.is_ok());
        assert!(
            tokio::time::timeout(Duration::from_secs(1), jobs.close())
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn concurrent_close_calls_each_wait_for_running_jobs() {
        let jobs = Arc::new(Jobs::new());
        let (release, wait) = oneshot::channel();
        assert!(jobs.spawn(async move {
            let _ = wait.await;
        }));

        let first = {
            let jobs = Arc::clone(&jobs);
            tokio::spawn(async move { jobs.close().await })
        };
        while !jobs.closed.load(Ordering::Acquire) {
            yield_now().await;
        }
        let (second_started, wait_second_started) = oneshot::channel();
        let second = {
            let jobs = Arc::clone(&jobs);
            tokio::spawn(async move {
                let _ = second_started.send(());
                jobs.close().await;
            })
        };
        assert!(wait_second_started.await.is_ok());

        assert!(!first.is_finished());
        assert!(!second.is_finished());
        assert!(!jobs.spawn(async {}));
        let _ = release.send(());
        assert!(first.await.is_ok());
        assert!(second.await.is_ok());
        assert!(!jobs.spawn(async {}));
    }

    #[tokio::test]
    async fn a_close_retry_waits_after_the_first_close_is_cancelled() {
        let jobs = Arc::new(Jobs::new());
        let (release, wait) = oneshot::channel();
        assert!(jobs.spawn(async move {
            let _ = wait.await;
        }));

        let first = {
            let jobs = Arc::clone(&jobs);
            tokio::spawn(async move { jobs.close().await })
        };
        while !jobs.closed.load(Ordering::Acquire) {
            yield_now().await;
        }
        first.abort();
        assert!(first.await.is_err());

        let (retry_started, wait_retry_started) = oneshot::channel();
        let retry = {
            let jobs = Arc::clone(&jobs);
            tokio::spawn(async move {
                let _ = retry_started.send(());
                jobs.close().await;
            })
        };
        assert!(wait_retry_started.await.is_ok());
        assert!(!retry.is_finished());
        assert!(!jobs.spawn(async {}));
        let _ = release.send(());
        assert!(retry.await.is_ok());
        assert!(!jobs.spawn(async {}));
    }

    #[tokio::test(start_paused = true)]
    async fn timed_out_job_is_stopped_and_releases_its_place() {
        let jobs = Jobs::new();
        let stopped = Arc::new(AtomicBool::new(false));
        let (started, wait_started) = oneshot::channel();
        let job_stopped = Arc::clone(&stopped);
        assert!(jobs.spawn(async move {
            let _on_drop = OnDrop(job_stopped);
            let _ = started.send(());
            pending::<()>().await;
        }));
        assert!(wait_started.await.is_ok());
        tokio::time::advance(Duration::from_secs(30)).await;
        for _ in 0..3 {
            yield_now().await;
        }

        assert!(stopped.load(Ordering::Relaxed));
        assert_eq!(jobs.permits.available_permits(), 64);
        assert!(jobs.spawn(async {}));
        jobs.close().await;
    }

    #[tokio::test]
    #[expect(
        clippy::panic,
        reason = "the test job must panic to verify permit release"
    )]
    async fn panicking_job_releases_its_place() {
        let jobs = Jobs::new();
        let stopped = Arc::new(AtomicBool::new(false));
        let (started, wait_started) = oneshot::channel();
        let mut releases = Vec::new();
        for _ in 0..63 {
            let (release, wait) = oneshot::channel();
            assert!(jobs.spawn(async move {
                let _ = wait.await;
            }));
            releases.push(release);
        }
        let panic_stopped = Arc::clone(&stopped);
        assert!(jobs.spawn(async move {
            let _on_drop = OnDrop(panic_stopped);
            let _ = started.send(());
            std::panic::panic_any("expected test panic");
        }));
        assert!(wait_started.await.is_ok());
        for _ in 0..3 {
            yield_now().await;
        }

        assert!(stopped.load(Ordering::Relaxed));
        assert_eq!(jobs.permits.available_permits(), 1);
        assert!(jobs.spawn(async {}));
        for release in releases {
            let _ = release.send(());
        }
        jobs.close().await;
    }
}
