//! A locked input exits with its own code, and a normal run prints no lock warning.

#[cfg(test)]
mod mailbox_state {
    use std::fs::{self, OpenOptions};
    use std::path::PathBuf;
    use std::process::{Command, Output};

    use tempfile::TempDir;

    const MAILBOX: &str = concat!(
        "From a@example.com Mon Jan  1 00:00:00 2024\n",
        "Subject: zero\nFrom: a@example.com\n\nbody zero\n\n",
    );

    fn export(mbox: &PathBuf, target: &PathBuf) -> Output {
        Command::new(env!("CARGO_BIN_EXE_mboxturbo"))
            .args(["export"])
            .arg(mbox)
            .args(["--format", "csv", "-o"])
            .arg(target)
            .env("NO_COLOR", "1")
            .output()
            .expect("the built mboxturbo binary runs")
    }

    fn fixture() -> (TempDir, PathBuf, PathBuf) {
        let dir = TempDir::new().expect("a temporary directory is created");
        let mbox = dir.path().join("mail.mbox");
        fs::write(&mbox, MAILBOX).expect("the fixture mailbox is written");
        let target = dir.path().join("out.csv");
        (dir, mbox, target)
    }

    #[test]
    fn an_input_held_open_for_writing_exits_75_and_names_the_file() {
        let (_dir, mbox, target) = fixture();
        let writer = OpenOptions::new()
            .write(true)
            .open(&mbox)
            .expect("the fixture mailbox opens for writing");
        writer.lock().expect("the writer takes an exclusive lock");
        let output = export(&mbox, &target);
        assert_eq!(
            output.status.code(),
            Some(75_i32),
            "a locked input exits 75"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("mail.mbox"),
            "the error line names the locked file, got: {stderr}"
        );
    }

    #[test]
    fn the_same_export_succeeds_once_the_lock_is_released() {
        let (_dir, mbox, target) = fixture();
        let writer = OpenOptions::new()
            .write(true)
            .open(&mbox)
            .expect("the fixture mailbox opens for writing");
        writer.lock().expect("the writer takes an exclusive lock");
        drop(writer);
        let output = export(&mbox, &target);
        assert_eq!(
            output.status.code(),
            Some(0_i32),
            "an unlocked input exports"
        );
    }

    #[test]
    fn a_normal_run_prints_no_lock_warning() {
        let (_dir, mbox, target) = fixture();
        let output = export(&mbox, &target);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stderr.contains("writers are not kept out"),
            "a lockable filesystem gets no warning, got: {stderr}"
        );
    }
}
