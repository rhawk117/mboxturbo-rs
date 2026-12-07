//! Clippy reads only the nearest `clippy.toml`, so the core crate's copy must keep every rule of
//! the workspace root's file unchanged and may only add to it.

#[cfg(test)]
mod lint_config {
    use std::fs;
    use std::path::{Path, PathBuf};

    fn read(file: &Path) -> String {
        fs::read_to_string(file).expect("the clippy.toml file is readable")
    }

    fn root_file() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../clippy.toml")
    }

    fn crate_file() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("clippy.toml")
    }

    // Every top-level `key = value` line, comments, blanks and multi-line arrays dropped.
    fn settings(text: &str) -> Vec<&str> {
        let mut inside_array = false;
        let mut found = Vec::new();
        for line in text.lines().map(str::trim) {
            if inside_array {
                inside_array = line != "]";
                continue;
            }
            inside_array = line.contains(" = ") && !line.starts_with('#') && line.ends_with('[');
            if !inside_array && !line.is_empty() && !line.starts_with('#') {
                found.push(line);
            }
        }
        found
    }

    /// The entries of the `disallowed-methods` table, one `{ path = ... }` line each.
    fn method_entries(text: &str) -> Vec<&str> {
        text.lines()
            .map(str::trim)
            .skip_while(|line| !line.starts_with("disallowed-methods"))
            .skip(1)
            .take_while(|line| *line != "]")
            .filter(|line| line.starts_with("{ path = "))
            .collect()
    }

    fn name_of(rule: &str) -> &str {
        rule.split(" = ").next().unwrap_or(rule)
    }

    fn path_of(entry: &str) -> &str {
        entry.split('"').nth(1).unwrap_or(entry)
    }

    fn missing<'root>(root: &[&'root str], copy: &[&str]) -> Vec<&'root str> {
        root.iter()
            .copied()
            .filter(|rule| !copy.contains(rule))
            .collect()
    }

    #[test]
    fn a_comment_line_ending_in_a_bracket_does_not_open_an_array() {
        let text =
            "# see the list [\nthreshold = 4\nmethods = [\n    { path = \"a\" },\n]\nflag = true\n";
        assert_eq!(
            settings(text),
            vec!["threshold = 4", "flag = true"],
            "the comment is dropped and the settings after it are kept"
        );
    }

    #[test]
    fn the_core_clippy_toml_keeps_every_top_level_setting_of_the_root_file_unchanged() {
        let (root, copy) = (read(&root_file()), read(&crate_file()));
        let lost = missing(&settings(&root), &settings(&copy));
        assert!(
            lost.is_empty(),
            "crates/mboxturbo/clippy.toml lacks or changes the root setting {}",
            lost.iter()
                .copied()
                .map(name_of)
                .collect::<Vec<_>>()
                .join(", ")
        );
    }

    #[test]
    fn the_core_clippy_toml_keeps_every_disallowed_method_of_the_root_file_unchanged() {
        let (root, copy) = (read(&root_file()), read(&crate_file()));
        let lost = missing(&method_entries(&root), &method_entries(&copy));
        assert!(
            lost.is_empty(),
            "crates/mboxturbo/clippy.toml lacks or changes the root disallowed method {}",
            lost.iter()
                .copied()
                .map(path_of)
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
}
