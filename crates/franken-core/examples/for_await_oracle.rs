//! Render one loop for the Node protocol differential in scripts/tests/for_await_protocol.cjs.
#![forbid(unsafe_code)]

use frankenengine_core::ts_normalization::for_await;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [header, body, labels @ ..] = args.as_slice() else {
        eprintln!("usage: for_await_oracle HEADER BODY [LABEL ...]");
        return ExitCode::from(2);
    };
    let labels: Vec<_> = labels.iter().map(String::as_str).collect();
    match for_await::lower(header, body, &labels) {
        Ok(rendered) => {
            println!("{}", rendered.source);
            ExitCode::SUCCESS
        }
        Err(reason) => {
            eprintln!("{reason}");
            ExitCode::FAILURE
        }
    }
}
