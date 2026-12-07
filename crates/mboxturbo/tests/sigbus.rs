//! A read of a mailbox mapping after the mbox was truncated prints one line naming the file and
//! kills the process by SIGBUS; a SIGBUS from anywhere else behaves as if mboxturbo had
//! installed nothing. Every fault happens in a child process, this test binary run again with
//! the scenario in its environment, because a SIGBUS in the test process kills every test.

#[cfg(test)]
#[cfg(unix)]
mod sigbus {
    use std::fs::{self, File, OpenOptions};
    use std::os::fd::AsRawFd as _;
    use std::os::unix::process::ExitStatusExt as _;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};
    use std::{env, ptr};

    use mboxturbo::Mailbox;
    use tempfile::TempDir;

    const SCENARIO: &str = "MBOXTURBO_SIGBUS_SCENARIO";
    const MBOX: &str = "MBOXTURBO_SIGBUS_MBOX";
    const MESSAGE: &[u8] = b"From a@example.com Mon Jan  1 00:00:00 2024\nSubject: one\n\nbody\n\n";
    const MESSAGES: usize = 200;

    struct Fixture {
        _directory: TempDir,
        path: PathBuf,
    }

    fn fixture() -> Fixture {
        let directory = TempDir::new().expect("temporary directory is created");
        let path = directory.path().join("box.mbox");
        fs::write(&path, MESSAGE.repeat(MESSAGES)).expect("fixture mbox is written");
        Fixture {
            _directory: directory,
            path,
        }
    }

    fn truncated_line(path: &Path) -> String {
        let canonical = fs::canonicalize(path).expect("the fixture mbox has a canonical path");
        format!(
            "mboxturbo: {} was truncated while it was being read; the process cannot continue\n",
            canonical.display()
        )
    }

    fn run_child(scenario: &str, path: &Path) -> Output {
        Command::new(env::current_exe().expect("the test binary knows its own path"))
            .args(["--exact", "sigbus::child_process_entry", "--nocapture"])
            .env(SCENARIO, scenario)
            .env(MBOX, path)
            .output()
            .expect("the child test process runs")
    }

    #[expect(
        unsafe_code,
        reason = "the child truncates the mbox on purpose, after the mailbox is open, to fault"
    )]
    fn open(path: &Path) -> Mailbox {
        // SAFETY: none: the scenarios break the no-truncate contract on purpose, inside a child
        // process that is expected to die by SIGBUS.
        unsafe { Mailbox::open(path) }.expect("fixture mbox opens")
    }

    fn truncate(path: &Path) {
        OpenOptions::new()
            .write(true)
            .open(path)
            .expect("the mbox opens for writing")
            .set_len(0)
            .expect("the mbox is truncated");
    }

    fn read_last_message_after_truncation(path: &Path) -> u64 {
        let mailbox = open(path);
        truncate(path);
        let raw = mailbox
            .raw(mailbox.len().saturating_sub(1))
            .expect("the index still lists the last message");
        raw.iter().copied().map(u64::from).sum()
    }

    #[expect(
        unsafe_code,
        reason = "maps a file of the child's own outside mboxturbo, truncates it and reads it"
    )]
    fn read_foreign_mapping_after_truncation(path: &Path) -> u64 {
        let _mailbox = open(path);
        let foreign = path.with_extension("foreign");
        fs::write(&foreign, MESSAGE.repeat(MESSAGES)).expect("the foreign file is written");
        let file = File::open(&foreign).expect("the foreign file opens");
        let len = MESSAGE.len().saturating_mul(MESSAGES);
        // SAFETY: a fresh read-only shared mapping of an open descriptor; the address is checked
        // against MAP_FAILED before use.
        let address = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        assert_ne!(address, libc::MAP_FAILED, "the foreign file maps");
        truncate(&foreign);
        // SAFETY: the offset is inside the `len`-byte mapping.
        let last = unsafe { address.cast::<u8>().add(len.saturating_sub(1)) };
        // SAFETY: none on purpose: the page lies past the new end of file, so the read faults.
        let byte = unsafe { last.read_volatile() };
        u64::from(byte)
    }

    // Not a test of its own: the entry point the scenarios below run in a child process.
    #[test]
    fn child_process_entry() {
        let Ok(scenario) = env::var(SCENARIO) else {
            return;
        };
        let path = PathBuf::from(env::var_os(MBOX).expect("the parent names the mbox"));
        let read = match scenario.as_str() {
            "truncated" => read_last_message_after_truncation(&path),
            "foreign" => read_foreign_mapping_after_truncation(&path),
            other => panic!("unknown scenario {other}"),
        };
        panic!("scenario {scenario} read {read} instead of dying by SIGBUS");
    }

    #[test]
    fn a_read_after_the_mbox_is_truncated_prints_the_path_and_dies_by_sigbus() {
        let fixture = fixture();
        let expected = truncated_line(&fixture.path);
        let output = run_child("truncated", &fixture.path);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.signal(),
            Some(libc::SIGBUS),
            "the child dies by SIGBUS; stderr: {stderr}"
        );
        assert_eq!(
            stderr.matches(&expected).count(),
            1,
            "the child prints the truncation line once; stderr: {stderr}"
        );
    }

    #[test]
    fn a_fault_outside_mboxturbo_mappings_dies_by_sigbus_without_the_line() {
        let fixture = fixture();
        let output = run_child("foreign", &fixture.path);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.signal(),
            Some(libc::SIGBUS),
            "the previous action still kills the child by SIGBUS; stderr: {stderr}"
        );
        assert!(
            !stderr.contains("mboxturbo:"),
            "a fault in a foreign mapping is not reported as a truncated mbox; stderr: {stderr}"
        );
    }
}
