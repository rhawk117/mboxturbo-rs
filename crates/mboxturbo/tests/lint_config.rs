//! Clippy reads only the nearest `clippy.toml`, so the core crate's copy must keep every rule of
//! the workspace root's file unchanged and may only add to it.

#[cfg(test)]
mod lint_config {
    use std::fs;
    use std::path::Path;

    use toml_edit::{DocumentMut, Item, Value};

    fn read_document(file: &str) -> DocumentMut {
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(file))
            .expect("the clippy.toml file is readable")
            .parse()
            .expect("the clippy.toml file is valid TOML")
    }

    fn value_text(value: &Value) -> String {
        match value {
            Value::String(text) => format!("{:?}", text.value()),
            Value::Integer(number) => number.value().to_string(),
            Value::Float(number) => number.value().to_string(),
            Value::Boolean(flag) => flag.value().to_string(),
            Value::Datetime(moment) => moment.value().to_string(),
            Value::Array(array) => format!(
                "[{}]",
                array.iter().map(value_text).collect::<Vec<_>>().join(", ")
            ),
            Value::InlineTable(table) => {
                pairs_text(table.iter().map(|(key, inner)| (key, value_text(inner))))
            },
        }
    }

    fn pairs_text<'key>(pairs: impl Iterator<Item = (&'key str, String)>) -> String {
        let fields: Vec<String> = pairs.map(|(key, text)| format!("{key} = {text}")).collect();
        format!("{{ {} }}", fields.join(", "))
    }

    fn item_text(item: &Item) -> String {
        match item {
            Item::Value(value) => value_text(value),
            Item::Table(table) => {
                pairs_text(table.iter().map(|(key, inner)| (key, item_text(inner))))
            },
            Item::ArrayOfTables(tables) => format!(
                "[{}]",
                tables
                    .iter()
                    .map(|table| pairs_text(
                        table.iter().map(|(key, inner)| (key, item_text(inner)))
                    ))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Item::None => String::new(),
        }
    }

    fn entries(item: &Item) -> Vec<String> {
        item.as_array().map_or_else(
            || vec![item_text(item)],
            |array| array.iter().map(value_text).collect(),
        )
    }

    fn lost(key: &str, root: &Item, found: Option<&Item>) -> Vec<String> {
        let Some(copy) = found else {
            return vec![format!("{key} is missing")];
        };
        if root.is_array() != copy.is_array() {
            return vec![format!("{key} changes between an array and a single value")];
        }
        let kept = entries(copy);
        entries(root)
            .into_iter()
            .filter(|entry| !kept.contains(entry))
            .map(|entry| format!("{key} lacks or changes {entry}"))
            .collect()
    }

    fn drift(root: &DocumentMut, copy: &DocumentMut) -> Vec<String> {
        root.iter()
            .flat_map(|(key, item)| lost(key, item, copy.get(key)))
            .collect()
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
            "crates/mboxturbo/clippy.toml drifts from the root file: {drifted:?}"
        );
    }

    #[test]
    fn a_root_array_other_than_disallowed_methods_is_checked_entry_by_entry() {
        let root =
            parsed("threshold = 4\nbanned = [\n    { path = \"a\" },\n    { path = \"b\" },\n]\n");
        let copy = parsed("threshold = 4\nbanned = [{ path = \"a\" }]\n");
        assert_eq!(
            drift(&root, &copy),
            vec!["banned lacks or changes { path = \"b\" }".to_owned()],
            "the entry missing from the copy is the only drift"
        );
    }

    #[test]
    fn a_changed_or_missing_root_setting_is_reported() {
        let root = parsed("threshold = 4\nflag = true\n");
        let copy = parsed("threshold = 5\n");
        assert_eq!(
            drift(&root, &copy),
            vec![
                "threshold lacks or changes 4".to_owned(),
                "flag is missing".to_owned()
            ],
            "both the changed and the missing setting are reported"
        );
    }

    #[test]
    fn extra_keys_and_entries_in_the_copy_are_allowed() {
        let root = parsed("methods = [{ path = \"a\" }]\n");
        let copy =
            parsed("methods = [{ path = \"b\" }, { path = \"a\" }]\ntypes = [{ path = \"c\" }]\n");
        assert_eq!(
            drift(&root, &copy),
            Vec::<String>::new(),
            "the copy may add"
        );
    }
}
