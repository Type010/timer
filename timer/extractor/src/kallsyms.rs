//! Recovered in-image kallsyms table.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::{ExtractError, Result};

#[derive(Debug, Default)]
pub struct Kallsyms {
    pub symbols: BTreeMap<String, BTreeSet<u64>>,
    pub types: BTreeMap<String, BTreeSet<char>>,
}

pub fn unique(symbols: &BTreeMap<String, BTreeSet<u64>>, name: &str) -> Option<u64> {
    let values = symbols.get(name)?;
    if values.len() == 1 {
        values.iter().next().copied()
    } else {
        None
    }
}

pub fn unique_or_err(symbols: &BTreeMap<String, BTreeSet<u64>>, name: &str) -> Result<u64> {
    let values = symbols.get(name).cloned().unwrap_or_default();
    if values.len() != 1 {
        let hex: Vec<String> = values.iter().map(|v| format!("{v:#x}")).collect();
        return Err(ExtractError::new(format!(
            "kallsyms symbol {name:?} not unique: {hex:?}"
        )));
    }
    Ok(*values.iter().next().unwrap())
}

pub fn unique_offset_optional(
    symbols: &BTreeMap<String, BTreeSet<u64>>,
    name: &str,
) -> Option<u64> {
    unique_or_err(symbols, name).ok()
}

pub fn find_data_symbol(
    symbols: &BTreeMap<String, BTreeSet<u64>>,
    types: &BTreeMap<String, BTreeSet<char>>,
    exact: &str,
    fragments: &[&str],
) -> Option<u64> {
    if let Some(address) = unique(symbols, exact) {
        return Some(address);
    }
    let mut matches: BTreeSet<u64> = BTreeSet::new();
    for (name, values) in symbols {
        if fragments.is_empty() {
            continue;
        }
        if !fragments.iter().all(|fragment| {
            name.to_ascii_lowercase()
                .contains(&fragment.to_ascii_lowercase())
        }) {
            continue;
        }
        let is_data = types
            .get(name)
            .map(|set| set.iter().any(|c| "dDbB".contains(*c)))
            .unwrap_or(false);
        if !is_data {
            continue;
        }
        matches.extend(values.iter().copied());
    }
    if matches.len() == 1 {
        matches.iter().next().copied()
    } else {
        None
    }
}

pub fn find_function(
    symbols: &BTreeMap<String, BTreeSet<u64>>,
    exact: &str,
    fragments: &[&str],
) -> Option<u64> {
    if let Some(address) = unique(symbols, exact) {
        return Some(address);
    }
    let mut matches: BTreeSet<u64> = BTreeSet::new();
    for (name, values) in symbols {
        if fragments.iter().all(|fragment| {
            name.to_ascii_lowercase()
                .contains(&fragment.to_ascii_lowercase())
        }) {
            matches.extend(values.iter().copied());
        }
    }
    if matches.len() == 1 {
        matches.iter().next().copied()
    } else {
        None
    }
}
