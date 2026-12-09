//! Offline kernel offset extraction for CVE-2026-98260.
//!
//! The boot/BTF/kallsyms parsers originate from GhostLock's
//! `ghostlock-extract` (Apache-2.0) and are reused here to emit the
//! PD2254 `timer` profile schema.

pub mod boot;
pub mod btf;
pub mod error;
pub mod kallsyms;
pub mod kallsyms_finder;
pub mod layout;
