//! Export sinks: one writer per output format, plus the shared row encoding and the staged,
//! atomic output they all write through.

pub(crate) mod csv_sink;
pub(crate) mod eml_sink;
pub(crate) mod encode;
pub(crate) mod ipc_sink;
pub(crate) mod jsonl_sink;
pub(crate) mod mbox_sink;
pub(crate) mod parquet;
pub(crate) mod staging;
