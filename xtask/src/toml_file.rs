//! Fail-closed TOML lookups shared by the harness and workspace checks.

use std::fs;
use std::path::Path;

use toml::Value;
use toml::value::Table;

pub(crate) fn read_toml(path: &Path) -> Result<Value, String> {
    let source = fs::read_to_string(path)
        .map_err(|error| format!("failed to read {}: {error}", path.display()))?;
    toml::from_str(&source).map_err(|error| format!("invalid TOML {}: {error}", path.display()))
}

/// Look up a table by its dotted path, as it is written in a TOML header.
pub(crate) fn required_table<'a>(value: &'a Value, path: &str) -> Result<&'a Table, String> {
    path.split('.')
        .try_fold(value, |value, key| value.get(key))
        .and_then(Value::as_table)
        .ok_or_else(|| format!("missing [{path}] table"))
}

pub(crate) fn required_str<'a>(table: &'a Table, name: &str) -> Result<&'a str, String> {
    table
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing/non-string field {name}"))
}

pub(crate) fn required_bool(table: &Table, name: &str) -> Result<bool, String> {
    table
        .get(name)
        .and_then(Value::as_bool)
        .ok_or_else(|| format!("missing/non-boolean field {name}"))
}

pub(crate) fn required_array<'a>(table: &'a Table, name: &str) -> Result<&'a [Value], String> {
    table
        .get(name)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| format!("missing/non-array field {name}"))
}
