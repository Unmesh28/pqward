//! Log output for long-running commands: one JSON object per line on stdout, so the
//! lines can be shipped to a log system as they are. Messages for a person at a
//! terminal go to stderr instead.

/// Send events to stdout as JSON lines.
pub fn init_json() {
    tracing_subscriber::fmt()
        .json()
        .flatten_event(true)
        .with_current_span(false)
        .with_span_list(false)
        .with_target(false)
        .with_writer(std::io::stdout)
        .init();
}
