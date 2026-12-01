#![forbid(unsafe_code)]

//! The `uws-node` binary.

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.iter().any(|a| a == "--help" || a == "-h") {
        println!("{}", uws_node::USAGE);
        return ExitCode::SUCCESS;
    }
    let args = match uws_node::parse_args(&argv) {
        Ok(args) => args,
        Err(e) => {
            eprintln!("uws-node: {e}\n\n{}", uws_node::USAGE);
            return ExitCode::FAILURE;
        }
    };
    match uws_node::run(args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("uws-node: {e}");
            ExitCode::FAILURE
        }
    }
}
