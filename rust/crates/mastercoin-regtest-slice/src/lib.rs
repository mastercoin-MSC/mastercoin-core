//! Regtest consolidation slice: catalog + planner + rollover + real node fills.

pub mod json;
pub mod rpc;
pub mod slice;

pub use slice::{run_demo, run_negative, DemoReport};
