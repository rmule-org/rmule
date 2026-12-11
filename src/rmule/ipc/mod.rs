//! Cross-platform local IPC between `rmuled` (headless background daemon)
//! and `rmule` (GPUI Kit desktop frontend / CLI controller).

pub mod client;
pub mod protocol;
pub mod server;
pub mod transport;

#[cfg(test)]
mod tests;
