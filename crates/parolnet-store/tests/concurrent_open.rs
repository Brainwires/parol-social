//! Stores opened at the same moment on several threads, while SQLite is being initialized.
//!
//! Its own test binary with a single test, so nothing else in the process has touched
//! SQLite. SQLite marks itself initialized before SQLCipher's part of the initialization
//! has run, so a second thread could reach `sqlite3_key` while SQLCipher was still being set
//! up and get a bare `SQLITE_ERROR` ("SQL logic error"); seen on CI as a conformance test's
//! app failing to start. Each round shuts SQLite down (legal: no connection is open) so the
//! next round's opens race the initialization again.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};

use parolnet_store::{Database, FileKeyProvider};

const ROUNDS: usize = 25;
const THREADS: usize = 16;

fn unique_dir(tag: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    std::env::temp_dir().join(format!(
        "parolnet-store-{tag}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

#[test]
fn first_opens_on_parallel_threads_all_succeed() {
    for round in 0..ROUNDS {
        // SAFETY: every connection of the previous round is closed (its threads are
        // joined), and this test is the only code in the process using SQLite.
        assert_eq!(
            unsafe { rusqlite::ffi::sqlite3_shutdown() },
            rusqlite::ffi::SQLITE_OK
        );
        let barrier = Arc::new(Barrier::new(THREADS));
        let threads: Vec<_> = (0..THREADS)
            .map(|i| {
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    let dir = unique_dir("concurrent");
                    let _ = std::fs::remove_dir_all(&dir);
                    barrier.wait();
                    let opened = Database::open(&dir, Arc::new(FileKeyProvider::in_dir(&dir)))
                        .map(|db| db.schema_version());
                    let _ = std::fs::remove_dir_all(&dir);
                    match opened {
                        Ok(Ok(_)) => {}
                        Ok(Err(e)) => panic!("round {round}, thread {i}: read: {e}"),
                        Err(e) => panic!("round {round}, thread {i}: open: {e}"),
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().expect("an open failed");
        }
    }
}
