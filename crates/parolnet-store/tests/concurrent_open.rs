//! Stores opened at the same moment on several threads, while SQLite is being initialized.
//!
//! SQLite marks itself initialized (and lets go of its init mutex) before it runs SQLCipher's
//! part of the initialization (`SQLITE_EXTRA_INIT` = `sqlcipher_extra_init`), and later
//! `sqlite3_initialize` calls return at once on that mark. A second thread could therefore
//! reach `sqlite3_key` while SQLCipher was still being set up and get a bare `SQLITE_ERROR`
//! ("SQL logic error"); seen on CI as a conformance test's app failing to start.
//! `Database::open` initializes SQLite under a lock of its own to close that window.
//!
//! Each round shuts SQLite down (legal: no connection is open then) so the next round's
//! opens race the initialization again. The two tests here shut SQLite down, so they hold
//! [`SERIAL`] and never run at the same time; this binary has no other tests.
//!
//! - [`first_opens_on_parallel_threads_all_succeed`]: the regression test. It goes through
//!   `Database::open`; **it is expected to fail without the initialization lock**.
//! - [`raw_sqlcipher_init_race`] (`#[ignore]`): the mechanism itself, without the store and
//!   so without its lock. It documents whether the raw SQLCipher race shows on a machine and
//!   may legitimately fail; run it with `-- --include-ignored`.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::{Duration, Instant};

use parolnet_store::{Database, MemoryKeyProvider, StoreKey};
use rusqlite::ffi;

/// Held by each test: both shut SQLite down between rounds.
static SERIAL: Mutex<()> = Mutex::new(());

const ROUNDS: usize = 500;
/// Stop early (counting the rounds run so far) if the rounds take longer than this.
const TIME_BUDGET: Duration = Duration::from_secs(25);

fn thread_count() -> usize {
    let cores = std::thread::available_parallelism().map_or(4, |n| n.get());
    (cores * 4).clamp(8, 64)
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "parolnet-store-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        TempDir(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn shutdown_sqlite() {
    // SAFETY: called only between rounds, when every worker has closed its connection and
    // waits on a barrier; nothing else in this process uses SQLite meanwhile.
    assert_eq!(unsafe { ffi::sqlite3_shutdown() }, ffi::SQLITE_OK);
}

/// Up to [`ROUNDS`] rounds (within [`TIME_BUDGET`]) of: shut SQLite down, then release
/// `threads` long-lived workers at once on a barrier, each calling `work(its index)`.
/// Returns the failures and the number of rounds run.
fn race_rounds(
    threads: usize,
    work: impl Fn(usize) -> Result<(), String> + Send + Sync + 'static,
) -> (Vec<String>, usize) {
    let work = Arc::new(work);
    let start = Arc::new(Barrier::new(threads + 1));
    let done = Arc::new(Barrier::new(threads + 1));
    let stop = Arc::new(AtomicBool::new(false));
    let failures = Arc::new(Mutex::new(Vec::new()));
    let workers: Vec<_> = (0..threads)
        .map(|i| {
            let (work, start, done, stop, failures) = (
                work.clone(),
                start.clone(),
                done.clone(),
                stop.clone(),
                failures.clone(),
            );
            std::thread::spawn(move || {
                loop {
                    start.wait();
                    if stop.load(Ordering::SeqCst) {
                        return;
                    }
                    if let Err(e) = work(i) {
                        failures.lock().unwrap().push(format!("thread {i}: {e}"));
                    }
                    done.wait();
                }
            })
        })
        .collect();

    let began = Instant::now();
    let mut rounds = 0;
    while rounds < ROUNDS && began.elapsed() < TIME_BUDGET {
        shutdown_sqlite();
        start.wait();
        done.wait();
        rounds += 1;
    }
    stop.store(true, Ordering::SeqCst);
    start.wait();
    for w in workers {
        w.join().expect("a worker panicked");
    }
    let failures = std::mem::take(&mut *failures.lock().unwrap());
    (failures, rounds)
}

/// The regression test (expected to fail without the store's initialization lock). Every
/// thread opens an existing store, created before the rounds, with its key held in memory:
/// a thread goes from `sqlite3_initialize` to `sqlite3_key` with only a few file-system
/// calls (no directory creation, no key file, no fsync) in between, so nothing hides the
/// window.
#[test]
fn first_opens_on_parallel_threads_all_succeed() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let threads = thread_count();

    let stores: Arc<Vec<(TempDir, MemoryKeyProvider)>> = Arc::new(
        (0..threads)
            .map(|_| {
                let dir = TempDir::new("concurrent");
                let provider = MemoryKeyProvider::with_key(StoreKey::generate());
                drop(Database::open(&dir.0, Arc::new(provider.clone())).expect("create the store"));
                (dir, provider)
            })
            .collect(),
    );

    let s = stores.clone();
    let (failures, rounds) = race_rounds(threads, move |i| {
        let (dir, provider) = &s[i];
        let db = Database::open(&dir.0, Arc::new(provider.clone())).map_err(|e| e.to_string())?;
        db.schema_version().map_err(|e| e.to_string())?;
        Ok(())
    });
    assert!(
        failures.is_empty(),
        "{} of {} opens failed over {rounds} rounds; first: {:?}",
        failures.len(),
        rounds * threads,
        &failures[..failures.len().min(5)]
    );
    eprintln!("{rounds} rounds of {threads} parallel first opens, no failure");
}

/// The raw mechanism, without `parolnet-store` and so without its lock: each thread calls
/// `sqlite3_initialize`, opens `:memory:` and keys it. A key refused with `SQLITE_ERROR` (1)
/// is SQLCipher not yet initialized while SQLite already says it is. Not part of the suite:
/// it shows whether the race happens on a machine at all, and may fail there by design.
#[test]
// (mutant PR: run the raw race too) #[ignore = "documents the raw SQLCipher initialization race; may fail by design"]
fn raw_sqlcipher_init_race() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let threads = thread_count();
    let (failures, rounds) = race_rounds(threads, |_| {
        const KEY: &[u8] = b"parolnet raw init race test key";
        // SAFETY: plain SQLite C API calls on a handle this closure owns and closes.
        unsafe {
            let rc = ffi::sqlite3_initialize();
            if rc != ffi::SQLITE_OK {
                return Err(format!("sqlite3_initialize: rc {rc}"));
            }
            let mut db: *mut ffi::sqlite3 = std::ptr::null_mut();
            let rc = ffi::sqlite3_open_v2(
                c":memory:".as_ptr(),
                &mut db,
                ffi::SQLITE_OPEN_READWRITE | ffi::SQLITE_OPEN_CREATE,
                std::ptr::null(),
            );
            if rc != ffi::SQLITE_OK {
                ffi::sqlite3_close(db);
                return Err(format!("sqlite3_open_v2: rc {rc}"));
            }
            let rc = ffi::sqlite3_key(db, KEY.as_ptr().cast(), KEY.len() as std::ffi::c_int);
            ffi::sqlite3_close(db);
            if rc != ffi::SQLITE_OK {
                return Err(format!("sqlite3_key: rc {rc}"));
            }
        }
        Ok(())
    });
    assert!(
        failures.is_empty(),
        "raw race: {} of {} keyings failed over {rounds} rounds; first: {:?}",
        failures.len(),
        rounds * threads,
        &failures[..failures.len().min(5)]
    );
    eprintln!("raw: {rounds} rounds of {threads} parallel keyings, no failure");
}
