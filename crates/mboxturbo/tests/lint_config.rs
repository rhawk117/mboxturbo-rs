//! Clippy reads only the nearest `clippy.toml`, so the core crate's copy must keep every rule of
//! the workspace root's file unchanged and may only add to it.

#[cfg(test)]
mod lint_config {
    use std::fs;
    use std::path::Path;

    use toml_edit::{Datetime, DocumentMut, Item, Table, Value};

    #[derive(Debug, PartialEq)]
    enum Setting {
        Array(Vec<Self>),
        Boolean(bool),
        Datetime(Datetime),
        Float(f64),
        Integer(i64),
        Table(Vec<(String, Self)>),
        Text(String),
    }

    #[derive(Debug, PartialEq)]
    enum Problem {
        Entry(Setting),
        Missing,
        Reshaped,
    }

    #[derive(Debug, PartialEq)]
    struct Drift {
        key: String,
        problem: Problem,
    }

    fn read_document(file: &str) -> DocumentMut {
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(file))
            .expect("the clippy.toml file is readable")
            .parse()
            .expect("the clippy.toml file is valid TOML")
    }

    fn setting_of_value(value: &Value) -> Setting {
        match value {
            Value::String(text) => Setting::Text(text.value().clone()),
            Value::Integer(number) => Setting::Integer(*number.value()),
            Value::Float(number) => Setting::Float(*number.value()),
            Value::Boolean(flag) => Setting::Boolean(*flag.value()),
            Value::Datetime(moment) => Setting::Datetime(*moment.value()),
            Value::Array(array) => Setting::Array(array.iter().map(setting_of_value).collect()),
            Value::InlineTable(table) => table_of(
                table
                    .iter()
                    .map(|(key, inner)| (key.to_owned(), setting_of_value(inner)))
                    .collect(),
            ),
        }
    }

    fn table_of(mut pairs: Vec<(String, Setting)>) -> Setting {
        pairs.sort_by(|(left, _), (right, _)| left.cmp(right));
        Setting::Table(pairs)
    }

    fn setting_of_table(table: &Table) -> Setting {
        table_of(
            table
                .iter()
                .map(|(key, inner)| (key.to_owned(), setting_of_item(inner)))
                .collect(),
        )
    }

    fn setting_of_item(item: &Item) -> Setting {
        match item {
            Item::Value(value) => setting_of_value(value),
            Item::Table(table) => setting_of_table(table),
            Item::ArrayOfTables(tables) => {
                Setting::Array(tables.iter().map(setting_of_table).collect())
            },
            Item::None => Setting::Array(Vec::new()),
        }
    }

    fn entries(item: &Item) -> Vec<Setting> {
        match setting_of_item(item) {
            Setting::Array(entries) => entries,
            single @ (Setting::Boolean(_)
            | Setting::Datetime(_)
            | Setting::Float(_)
            | Setting::Integer(_)
            | Setting::Table(_)
            | Setting::Text(_)) => vec![single],
        }
    }

    fn is_list(item: &Item) -> bool {
        item.is_array() || item.is_array_of_tables()
    }

    fn lost(key: &str, root: &Item, found: Option<&Item>) -> Vec<Drift> {
        let drift = |problem| Drift {
            key: key.to_owned(),
            problem,
        };
        let Some(copy) = found else {
            return vec![drift(Problem::Missing)];
        };
        if is_list(root) != is_list(copy) {
            return vec![drift(Problem::Reshaped)];
        }
        let kept = entries(copy);
        entries(root)
            .into_iter()
            .filter(|entry| !kept.contains(entry))
            .map(|entry| drift(Problem::Entry(entry)))
            .collect()
    }

    fn drift(root: &DocumentMut, copy: &DocumentMut) -> Vec<Drift> {
        root.iter()
            .flat_map(|(key, item)| lost(key, item, copy.get(key)))
            .collect()
    }

    fn keys(drifted: &[Drift]) -> Vec<&str> {
        drifted.iter().map(|found| found.key.as_str()).collect()
    }

    fn parsed(text: &str) -> DocumentMut {
        text.parse().expect("the inline fixture is valid TOML")
    }

    #[test]
    fn the_core_clippy_toml_keeps_every_setting_and_array_entry_of_the_root_file() {
        let drifted = drift(
            &read_document("../../clippy.toml"),
            &read_document("clippy.toml"),
        );
        assert!(
            drifted.is_empty(),
            "crates/mboxturbo/clippy.toml lacks or changes these root settings: {drifted:#?}"
        );
    }

    #[test]
    fn a_root_array_other_than_disallowed_methods_is_checked_entry_by_entry() {
        let root =
            parsed("threshold = 4\nbanned = [\n    { path = \"a\" },\n    { path = \"b\" },\n]\n");
        let copy = parsed("threshold = 4\nbanned = [{ path = \"a\" }]\n");
        let drifted = drift(&root, &copy);
        assert_eq!(keys(&drifted), vec!["banned"], "only the array drifts");
        assert!(
            matches!(
                drifted.as_slice(),
                [Drift {
                    problem: Problem::Entry(_),
                    ..
                }]
            ),
            "one entry is lost, not the whole key"
        );
    }

    #[test]
    fn a_changed_or_missing_root_setting_is_reported() {
        let root = parsed("threshold = 4\nflag = true\n");
        let copy = parsed("threshold = 5\n");
        let drifted = drift(&root, &copy);
        assert_eq!(
            keys(&drifted),
            vec!["threshold", "flag"],
            "both the changed and the missing setting are reported"
        );
        assert!(
            matches!(
                drifted.as_slice(),
                [
                    Drift {
                        problem: Problem::Entry(Setting::Integer(4)),
                        ..
                    },
                    Drift {
                        problem: Problem::Missing,
                        ..
                    }
                ]
            ),
            "the first changed, the second is absent"
        );
    }

    #[test]
    fn extra_keys_and_entries_in_the_copy_are_allowed() {
        let root = parsed("methods = [{ path = \"a\" }]\n");
        let copy =
            parsed("methods = [{ path = \"b\" }, { path = \"a\" }]\ntypes = [{ path = \"c\" }]\n");
        assert_eq!(drift(&root, &copy), Vec::new(), "the copy may add");
    }

    #[test]
    fn an_inline_table_with_its_keys_in_another_order_is_the_same_entry() {
        let root = parsed("methods = [{ path = \"a\", reason = \"r\" }]\n");
        let copy = parsed("methods = [{ reason = \"r\", path = \"a\" }]\n");
        assert_eq!(
            drift(&root, &copy),
            Vec::new(),
            "key order carries no meaning"
        );
    }

    #[test]
    fn an_inline_table_key_containing_a_separator_does_not_match_two_keys() {
        let root = parsed("methods = [{ a = 1, b = 2 }]\n");
        let copy = parsed("methods = [{ \"a = 1, b\" = 2 }]\n");
        assert_eq!(
            keys(&drift(&root, &copy)),
            vec!["methods"],
            "one key named `a = 1, b` is not the two keys a and b"
        );
    }

    #[test]
    fn an_integer_and_a_float_of_the_same_number_differ() {
        let root = parsed("threshold = 4\n");
        let copy = parsed("threshold = 4.0\n");
        assert_eq!(
            keys(&drift(&root, &copy)),
            vec!["threshold"],
            "4 and 4.0 are different clippy settings"
        );
    }

    #[test]
    fn a_copy_may_add_an_entry_to_a_root_array_of_tables() {
        let root = parsed("[[banned]]\npath = \"a\"\n");
        let copy = parsed("[[banned]]\npath = \"b\"\n[[banned]]\npath = \"a\"\n");
        assert_eq!(
            drift(&root, &copy),
            Vec::new(),
            "the copy keeps the root table and adds one"
        );
        assert_eq!(
            keys(&drift(&copy, &root)),
            vec!["banned"],
            "a copy that drops a root table is reported"
        );
    }
}
