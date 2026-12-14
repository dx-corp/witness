#[path = "workpaper/p256.rs"]
mod p256;

use std::fs;
use witness::digest::sha256;
use workpaper_support::{DIFFERENT, Example, MEMBERS, OBSERVED, example, key, requested_example};
use zip::CompressionMethod;
#[path = "workpaper/platform.rs"]
mod platform;
#[path = "workpaper/recorded_comparison.rs"]
mod recorded_comparison;
#[path = "workpaper/replay.rs"]
mod replay_tests;
mod support;
#[path = "workpaper/support.rs"]
mod workpaper_support;
