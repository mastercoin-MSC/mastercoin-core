//! One command runs the whole regtest consolidation demo.

use std::env;
use std::path::PathBuf;
use std::process;

use mastercoin_regtest_slice::{run_demo, run_negative};

fn usage() -> ! {
    eprintln!("usage: mastercoin-regtest-slice demo|negative --omnicored <path> [--workdir <dir>]");
    process::exit(2);
}

fn main() {
    let mut args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }
    let cmd = args.remove(0);
    let mut omnicored = PathBuf::from("./src/omnicored");
    let mut workdir = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--omnicored" => {
                i += 1;
                omnicored = PathBuf::from(args.get(i).unwrap_or_else(|| usage()));
            }
            "--workdir" => {
                i += 1;
                workdir = Some(PathBuf::from(args.get(i).unwrap_or_else(|| usage())));
            }
            _ => usage(),
        }
        i += 1;
    }
    let result = match cmd.as_str() {
        "demo" => run_demo(&omnicored, workdir.as_deref()).map(|r| {
            println!("{}", r.summary);
        }),
        "negative" => run_negative(&omnicored, workdir.as_deref()).map(|s| {
            println!("{s}");
        }),
        _ => usage(),
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        process::exit(1);
    }
}
