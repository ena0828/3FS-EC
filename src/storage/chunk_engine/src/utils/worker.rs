use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Condvar, Mutex,
    },
    thread::JoinHandle,
};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum WorkerState {
    Continue,
    Pause,
    Wait(std::time::Duration),
    Stop,
}

#[derive(Default)]
pub struct WorkerBuilder {
    name: Option<String>,
    condvar: Option<Arc<Condvar>>,
}

impl WorkerBuilder {
    pub fn name(mut self, str: String) -> Self {
        self.name = Some(str);
        self
    }

    pub fn cond(mut self, condvar: Arc<Condvar>) -> Self {
        self.condvar = Some(condvar);
        self
    }

    pub fn spawn<F>(self, f: F) -> Worker
    where
        F: FnMut() -> WorkerState + Send + 'static,
    {
        Worker::new(f, self.name, self.condvar)
    }
}

#[derive(Default)]
struct StopSignal {
    stopping: AtomicBool,
    park: Mutex<()>,
}

pub struct Worker {
    signal: Arc<StopSignal>,
    condvar: Arc<Condvar>,
    handle: Option<JoinHandle<()>>,
}

impl Worker {
    pub fn new<F>(mut f: F, name: Option<String>, condvar: Option<Arc<Condvar>>) -> Worker
    where
        F: FnMut() -> WorkerState + Send + 'static,
    {
        let signal = Arc::new(StopSignal::default());
        let control = signal.clone();
        let condvar = condvar.unwrap_or_default();
        let condvar_clone = condvar.clone();

        let builder = if let Some(name) = name {
            std::thread::Builder::new().name(name)
        } else {
            std::thread::Builder::new()
        };
        let handle = Some(
            builder
                .spawn(move || {
                    while !control.stopping.load(Ordering::Acquire) {
                        let state = f();
                        match state {
                            WorkerState::Continue => continue,
                            WorkerState::Stop => break,
                            WorkerState::Pause | WorkerState::Wait(_) => {}
                        }
                        // Never hold this mutex across the callback. It protects
                        // only the handoff between rechecking stop and parking.
                        let guard = control.park.lock().unwrap_or_else(|e| e.into_inner());
                        if control.stopping.load(Ordering::Acquire) {
                            break;
                        }
                        if let WorkerState::Wait(duration) = state {
                            drop(condvar_clone.wait_timeout(guard, duration));
                        } else {
                            drop(condvar_clone.wait(guard));
                        }
                    }
                })
                .unwrap(),
        );

        Worker {
            signal,
            condvar,
            handle,
        }
    }

    pub(crate) fn request_stop(&self) {
        let _guard = self.signal.park.lock().unwrap_or_else(|e| e.into_inner());
        self.signal.stopping.store(true, Ordering::Release);
        self.condvar.notify_all();
    }

    pub(crate) fn join(&mut self) -> std::thread::Result<()> {
        self.handle.take().map_or(Ok(()), JoinHandle::join)
    }

    pub fn stop_and_join(&mut self) {
        self.request_stop();
        if let Err(cause) = self.join() {
            std::panic::resume_unwind(cause);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_stop_before_park_cannot_lose_its_wakeup() {
        use std::sync::mpsc::{channel, RecvTimeoutError};
        use std::time::Duration;

        let mut stopped = Vec::new();
        for state in [
            WorkerState::Pause,
            WorkerState::Wait(Duration::from_secs(8)),
        ] {
            let (entered, running) = channel();
            let (resume, wait) = channel();
            let (alive, exit) = channel::<()>();
            let mut worker = WorkerBuilder::default().spawn(move || {
                let _lifetime = &alive;
                entered.send(()).unwrap();
                wait.recv().unwrap();
                state
            });
            running.recv_timeout(Duration::from_secs(5)).unwrap();
            // Finish the notification while the callback has not yet
            // returned Pause or Wait. There is no scheduler race here.
            worker.request_stop();
            resume.send(()).unwrap();
            stopped.push(exit.recv_timeout(Duration::from_secs(2)));
            // A second stop also releases the old implementation on failure.
            worker.stop_and_join();
        }
        assert_eq!(stopped, [Err(RecvTimeoutError::Disconnected); 2]);
    }

    #[test]
    fn test_worker() {
        let count = Arc::new(std::sync::atomic::AtomicUsize::default());
        let condvar = Default::default();
        let count_clone = count.clone();
        let mut worker = WorkerBuilder::default()
            .name("Worker".into())
            .cond(condvar)
            .spawn(move || {
                if count_clone.fetch_add(1, Ordering::SeqCst) + 1 < 10 {
                    WorkerState::Continue
                } else {
                    WorkerState::Pause
                }
            });

        while count.load(Ordering::Acquire) < 10 {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        worker.stop_and_join();
        assert_eq!(count.load(Ordering::Acquire), 10);
    }

    #[test]
    fn test_worker_2() {
        let worker = WorkerBuilder::default().spawn(move || WorkerState::Stop);
        let _ = worker.handle.unwrap().join();
    }
}
