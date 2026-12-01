//! Export sinks: one writer per output format, plus the shared row encoding and the staged,
//! atomic output they all write through.

mod csv_sink;
mod eml_sink;
mod encode;
mod ipc_sink;
mod jsonl_sink;
mod mbox_sink;
mod parquet;
mod staging;

pub use self::csv_sink::{CsvExporter, FormulaEscaping};
pub use self::eml_sink::EmlExporter;
pub use self::ipc_sink::IpcExporter;
pub use self::jsonl_sink::JsonlExporter;
pub use self::mbox_sink::MboxExporter;
pub use self::parquet::ParquetExporter;
#[expect(
    clippy::module_name_repetitions,
    reason = "DestinationSink is the frozen public name; the module stays sink"
)]
pub use self::staging::{
    Destination, DestinationKind, DestinationSink, ExportSummary, Overwrite, Staged,
};
