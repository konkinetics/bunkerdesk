//! Narrow adapter modules wrapping external kernel, Netlink, tunnel lifecycle, and socket libraries.

pub mod capabilities;
pub mod dns_forwarder;
pub mod event_log;
pub mod netlink_events;
pub mod netns_inspector;
pub mod proc_inspector;
pub mod tunnel_manager;
pub mod unix_socket;
