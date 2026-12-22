use std::path::PathBuf;

use clap::Args;
use mboxturbo::rfc3339;

use crate::input::open::open;
use crate::process::failure::Failure;
use crate::report::events::{self, Info, Report};
use crate::report::progress::{self, Feedback};
use crate::report::stdio::{self, WriteError};

/// The arguments of `mboxturbo info`.
#[derive(Debug, Args)]
pub(crate) struct InfoArgs {
    /// Keep the message index in this file instead of beside the mailbox.
    #[arg(long, value_name = "PATH")]
    index: Option<PathBuf>,
    /// The mbox file to describe.
    mailbox: PathBuf,
}

pub(crate) fn print_mailbox_summary(
    args: &InfoArgs,
    report: Report,
    feedback: Feedback,
) -> Result<(), Failure> {
    let mailbox = open(&args.mailbox, args.index.as_deref(), report)?;
    progress::note_origin(feedback, mailbox.index_origin())?;
    let dates: Vec<i64> = (0..mailbox.len())
        .filter_map(|position| mailbox.date(position))
        .collect();
    let info = Info {
        count: mailbox.len(),
        earliest: dates.iter().min().copied(),
        latest: dates.iter().max().copied(),
        undated: mailbox.len().saturating_sub(dates.len()),
    };
    match report {
        Report::Events => events::info(&info),
        Report::Text => print_text(&info),
    }
    .map_err(Failure::from)
}

fn print_text(info: &Info) -> Result<(), WriteError> {
    stdio::write(format!("messages: {}\n", info.count).as_bytes())?;
    if let (Some(earliest), Some(latest)) = (info.earliest, info.latest) {
        stdio::write(format!("earliest: {}\n", rfc3339(earliest)).as_bytes())?;
        stdio::write(format!("latest: {}\n", rfc3339(latest)).as_bytes())?;
    }
    stdio::write(format!("undated: {}\n", info.undated).as_bytes())
}
