// Event logging is part of organizations, which are not ported yet. Like upstream with
// `ORG_EVENTS_ENABLED=false`, nothing is logged.

use std::net::IpAddr;

use crate::db::{
    DbConn,
    models::{EventType, UserId},
};

pub async fn log_user_event(
    _event_type: EventType,
    _user_id: &UserId,
    _device_type: i32,
    _ip: &IpAddr,
    _conn: &DbConn,
) {
}

pub async fn log_event(
    _event_type: EventType,
    _source_uuid: &str,
    _org_id: &str,
    _act_user_id: &UserId,
    _device_type: i32,
    _ip: &IpAddr,
    _conn: &DbConn,
) {
}
