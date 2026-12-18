use std::sync::LazyLock;

use axum::{
    Router,
    extract::Query,
    http::{Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use chrono::{DateTime, TimeDelta, Utc};
use serde_json::Value;

use crate::{
    CONFIG,
    api::{ApiResult, EmptyResult, Json, JsonResult, Multipart, Notify, RateLimitedClientIp, UpdateType},
    auth::{Headers, Host, SendHeaders},
    db::{
        DbConn,
        models::{Device, Send, SendFileId, SendId, SendType, UserId},
    },
    storage::{self, StagedUpload},
    util::NumberOrString,
};

const SEND_INACCESSIBLE_MSG: &str = "Send does not exist or is no longer available";
static ANON_PUSH_DEVICE: LazyLock<Device> = LazyLock::new(|| {
    let dt = DateTime::UNIX_EPOCH.naive_utc();
    Device {
        uuid: String::from("00000000-0000-0000-0000-000000000000").into(),
        created_at: dt,
        updated_at: dt,
        user_uuid: String::from("00000000-0000-0000-0000-000000000000").into(),
        name: String::new(),
        atype: 14, // 14 == Unknown Browser
        push_uuid: Some(String::from("00000000-0000-0000-0000-000000000000").into()),
        push_token: None,
        refresh_token: String::new(),
        twofactor_remember: None,
    }
});

// The max file size allowed by Bitwarden clients and add an extra 5% to avoid issues
pub(crate) const SIZE_525_MB: i64 = 550_502_400;

pub fn routes() -> Router {
    Router::new()
        .route("/sends", get(get_sends).post(post_send))
        .route("/sends/file/v2", post(post_send_file_v2))
        .route("/sends/access", post(post_access))
        .route("/sends/access/file/{file_id}", post(post_access_file))
        .route("/sends/{send_id}", get(get_send).put(put_send).delete(delete_send))
        .route("/sends/{send_id}/remove-password", put(put_remove_password))
        .route("/sends/{send_id}/file/{file_id}", post(post_send_file_v2_data))
        .route("/sends/{send_id}/{file_id}", get(download_send))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendData {
    r#type: i32,
    pub key: String,
    password: Option<String>,
    max_access_count: Option<NumberOrString>,
    expiration_date: Option<DateTime<Utc>>,
    deletion_date: DateTime<Utc>,
    #[serde(default)]
    disabled: bool,
    hide_email: Option<bool>,
    emails: Option<String>,

    // Data field
    name: String,
    notes: Option<String>,
    text: Option<Value>,
    file: Option<Value>,
    file_length: Option<NumberOrString>,

    // Used for key rotations
    pub id: Option<SendId>,
}

/// Enforces the `Disable Send` policy. Organizations are not ported yet, so this only enforces
/// the global `SENDS_ALLOWED` setting.
fn enforce_disable_send_policy() -> EmptyResult {
    if !CONFIG.sends_allowed() {
        err!("Due to an Enterprise Policy, you are only able to delete an existing Send.")
    }
    Ok(())
}

async fn create_send(data: SendData, user_id: UserId) -> ApiResult<Send> {
    let data_val = if data.r#type == SendType::Text as i32 {
        data.text
    } else if data.r#type == SendType::File as i32 {
        data.file
    } else {
        err!("Invalid Send type")
    };

    let data_str = if let Some(mut d) = data_val {
        d.as_object_mut().and_then(|o| o.remove("response"));
        serde_json::to_string(&d)?
    } else {
        err!("Send data not provided");
    };

    if data.deletion_date > Utc::now() + TimeDelta::try_days(31).unwrap() {
        err!(
            "You cannot have a Send with a deletion date that far into the future. Adjust the Deletion Date to a value less than 31 days from now and try again."
        );
    }

    if data.emails.is_some() {
        err!("Sends with email verification is not supported");
    }

    let mut send = Send::new(data.r#type, data.name, data_str, data.key, data.deletion_date.naive_utc());
    send.user_uuid = Some(user_id);
    send.notes = data.notes;
    send.max_access_count = match data.max_access_count {
        Some(m) => Some(m.into_i32()?),
        None => None,
    };
    send.expiration_date = data.expiration_date.map(|d| d.naive_utc());
    send.disabled = data.disabled;
    send.hide_email = data.hide_email;
    send.atype = data.r#type;

    send.set_password(data.password.as_deref()).await?;

    Ok(send)
}

#[worker::send]
async fn get_sends(headers: Headers, conn: DbConn) -> JsonResult {
    let sends = Send::find_by_user(&headers.user.uuid, &conn).await?;
    let sends_json: Vec<Value> = sends.iter().map(Send::to_json).collect();

    Ok(Json(json!({
      "data": sends_json,
      "object": "list",
      "continuationToken": null
    })))
}

#[worker::send]
async fn get_send(send_id: SendId, headers: Headers, conn: DbConn) -> JsonResult {
    if let Some(send) = Send::find_by_uuid_and_user(&send_id, &headers.user.uuid, &conn).await {
        Ok(Json(send.to_json()))
    } else {
        err!("Send not found", "Invalid send uuid or does not belong to user")
    }
}

#[worker::send]
async fn post_send(data: Json<SendData>, headers: Headers, conn: DbConn, nt: Notify) -> JsonResult {
    enforce_disable_send_policy()?;

    let data: SendData = data.into_inner();

    if data.r#type == SendType::File as i32 {
        err!("File sends should use /api/sends/file/v2")
    }

    let mut send = create_send(data, headers.user.uuid).await?;
    send.save(&conn).await?;
    nt.send_send_update(UpdateType::SyncSendCreate, &send, &send.user_uuids(), &headers.device, &conn).await;

    Ok(Json(send.to_json()))
}

// Upstream: https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Api/Tools/Controllers/SendsController.cs#L165
#[worker::send]
async fn post_send_file_v2(data: Json<SendData>, headers: Headers, conn: DbConn) -> JsonResult {
    enforce_disable_send_policy()?;

    let data = data.into_inner();

    if data.r#type != SendType::File as i32 {
        err!("Send content is not a file");
    }

    // Fail before creating a DB record when the optional R2 bucket isn't bound
    storage::require_configured()?;

    let file_length = if let Some(m) = &data.file_length {
        m.into_i64()?
    } else {
        err!("Invalid send length")
    };
    if file_length < 0 {
        err!("Send size can't be negative")
    }

    let max_bytes = match CONFIG.user_send_limit() {
        Some(0) => err!("File uploads are disabled"),
        Some(limit_kb) => {
            let Some(limit_bytes) = limit_kb.checked_mul(1024) else {
                err!("Send size overflow");
            };
            if file_length > limit_bytes.min(SIZE_525_MB) {
                err!("Send storage limit exceeded with this file");
            }
            Some(limit_bytes)
        }
        None => {
            if file_length > SIZE_525_MB {
                err!("Send storage limit exceeded with this file");
            }
            None
        }
    };

    let user_uuid = headers.user.uuid;
    let mut send = create_send(data, user_uuid.clone()).await?;

    let file_id = crate::crypto::generate_send_file_id();

    let mut data_value: Value = serde_json::from_str(&send.data)?;
    let Some(o) = data_value.as_object_mut() else {
        err!("Invalid Send file data")
    };
    o.insert(String::from("id"), Value::String(file_id.clone()));
    o.insert(String::from("size"), Value::Number(file_length.into()));
    o.insert(String::from("sizeName"), Value::String(crate::util::get_display_size(file_length)));
    send.data = serde_json::to_string(&data_value)?;
    if !send.insert_file_send(&user_uuid, file_length, max_bytes, &conn).await? {
        if let Some(limit_bytes) = max_bytes {
            let Some(already_used) = Send::size_by_user(&user_uuid, &conn).await? else {
                err!("Existing sends overflow")
            };
            if limit_bytes.saturating_sub(already_used) <= 0 {
                err!("Send storage limit reached! Delete some sends to free up space")
            }
        }
        err!("Send storage limit exceeded with this file");
    }

    Ok(Json(json!({
        "fileUploadType": 0, // 0 == Direct | 1 == Azure
        "object": "send-fileUpload",
        "url": format!("/sends/{}/file/{file_id}", send.uuid),
        "sendResponse": send.to_json()
    })))
}

#[derive(Deserialize)]
#[allow(non_snake_case, reason = "Matches stored JSON casing")]
struct SendFileData {
    id: SendFileId,
    size: u64,
    fileName: String,
}

// https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Api/Tools/Controllers/SendsController.cs#L195
#[worker::send]
async fn post_send_file_v2_data(
    send_id: SendId,
    file_id: SendFileId,
    headers: Headers,
    multipart: Multipart,
    conn: DbConn,
    nt: Notify,
) -> EmptyResult {
    enforce_disable_send_policy()?;
    crate::ratelimit::check_limit_user_upload(&headers.user.uuid).await?;

    let bucket = storage::bucket()?;

    let Some(mut send) = Send::find_by_uuid_and_user(&send_id, &headers.user.uuid, &conn).await else {
        err!("Send not found. Unable to save the file.", "Invalid send uuid or does not belong to user.")
    };

    if send.atype != SendType::File as i32 {
        err!("Send is not a file type send.");
    }

    let Ok(send_data) = serde_json::from_str::<SendFileData>(&send.data) else {
        err!("Unable to decode send data as json.")
    };

    if file_id != send_data.id {
        err!("Send file does not match send data.", format!("Expected id {} got {file_id}", send_data.id));
    }

    let key = storage::send_key(&send_id, &file_id);
    if storage::exists(&bucket, &key).await? {
        err!("Send file already exists");
    }

    let mut multipart = multipart.into_stream(&["data"], send_data.size);
    let mut staged: Option<StagedUpload> = None;
    loop {
        let mut field = match multipart.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(e) => {
                if let Some(prev) = staged {
                    prev.abort().await;
                }
                return Err(e);
            }
        };
        if field.name() != Some("data") {
            continue;
        }
        if let Some(prev) = staged {
            prev.abort().await;
            err!("Multiple file fields provided.");
        }

        match field.file_name() {
            Some(raw_file_name)
                if raw_file_name == send_data.fileName
                // be less strict only if using CLI, cf. https://github.com/dani-garcia/vaultwarden/issues/5614
                || (headers.device.is_cli() && send_data.fileName.ends_with(raw_file_name)) => {}
            Some(raw_file_name) => err!(
                "Send file name does not match.",
                format!(
                    "Expected file name '{}' got '{}'",
                    send_data.fileName.escape_debug(),
                    raw_file_name.escape_debug()
                )
            ),
            None => err!("Send file name does not match or is not provided."),
        }

        let upload = StagedUpload::new_create_only(bucket.clone(), key.clone(), send_data.size);
        let Some(done) = storage::stream_multipart_field(&mut field, upload).await? else {
            err!("Send file size does not match.", format!("Uploaded file exceeded expected size {}", send_data.size))
        };
        staged = Some(done);
    }

    let Some(staged) = staged else {
        err!("Send file data not provided.")
    };

    let size = staged.total_bytes();
    if size != send_data.size {
        staged.abort().await;
        err!("Send file size does not match.", format!("Expected a file size of {} got {size}", send_data.size));
    }

    staged.finish().await?;

    // If the Send was deleted while the file was streaming, remove the orphaned R2 object.
    match send.confirm_file_upload(&headers.user.uuid, &conn).await {
        Ok(true) => {}
        Ok(false) => {
            if let Err(e) = storage::delete_key(&key).await {
                warn!("Error deleting orphaned R2 file '{key}' after concurrent send delete: {e:?}");
            }
            err!("Send not found. Unable to save the file.");
        }
        Err(e) => {
            // Only remove the R2 object when the Send row is confirmed absent; never delete on a
            // transient D1 error where the row may still exist.
            if matches!(Send::exists_checked(&send.uuid, &conn).await, Ok(false))
                && let Err(del_err) = storage::delete_key(&key).await
            {
                warn!("Error deleting R2 file '{key}' after send confirmation failure: {del_err:?}");
            }
            return Err(e);
        }
    }

    nt.send_send_update(UpdateType::SyncSendCreate, &send, &send.user_uuids(), &headers.device, &conn).await;

    Ok(())
}

#[worker::send]
async fn post_access(_ip: RateLimitedClientIp, headers: SendHeaders, conn: DbConn, nt: Notify) -> JsonResult {
    let Some(mut send) = Send::find_by_uuid(&headers.send_id, &conn).await else {
        err_code!(SEND_INACCESSIBLE_MSG, 404)
    };
    if !send.is_accessible() || send.max_access_count.is_some_and(|max| send.access_count >= max) {
        err_code!(SEND_INACCESSIBLE_MSG, 404)
    }
    // Files are incremented during the download
    if send.atype == SendType::Text as i32 {
        if !send.register_access(&conn).await? {
            err_code!(SEND_INACCESSIBLE_MSG, 404)
        }
        nt.send_send_update(UpdateType::SyncSendUpdate, &send, &send.user_uuids(), &ANON_PUSH_DEVICE, &conn).await;
    }
    Ok(Json(send.to_json_access(&conn).await))
}

#[worker::send]
async fn post_access_file(
    _ip: RateLimitedClientIp,
    file_id: SendFileId,
    headers: SendHeaders,
    host: Host,
    conn: DbConn,
    nt: Notify,
) -> JsonResult {
    let Some(mut send) = Send::find_by_uuid(&headers.send_id, &conn).await else {
        err_code!(SEND_INACCESSIBLE_MSG, 404)
    };
    if !send.is_accessible() || send.max_access_count.is_some_and(|max| send.access_count >= max) {
        err_code!(SEND_INACCESSIBLE_MSG, 404)
    }
    check_send_file_id(&send, &file_id)?;
    storage::require_configured()?;
    if !send.register_access(&conn).await? {
        err_code!(SEND_INACCESSIBLE_MSG, 404)
    }
    process_access_file(send, file_id, host, conn, nt).await
}

fn check_send_file_id(send: &Send, file_id: &SendFileId) -> EmptyResult {
    if send.atype != SendType::File as i32 {
        err!("Send is not a file type send.");
    }
    match serde_json::from_str::<SendFileData>(&send.data) {
        Ok(data) if &data.id == file_id => Ok(()),
        _ => err_code!(SEND_INACCESSIBLE_MSG, 404),
    }
}

async fn process_access_file(send: Send, file_id: SendFileId, host: Host, conn: DbConn, nt: Notify) -> JsonResult {
    nt.send_send_update(UpdateType::SyncSendUpdate, &send, &send.user_uuids(), &ANON_PUSH_DEVICE, &conn).await;

    Ok(Json(json!({
        "object": "send-fileDownload",
        "id": file_id,
        "url": download_url(&host, &send.uuid, &file_id).await,
    })))
}

async fn download_url(host: &Host, send_id: &SendId, file_id: &SendFileId) -> String {
    let token_claims = crate::auth::generate_send_claims(send_id, file_id);
    let token = crate::auth::encode_jwt(&token_claims).await;

    format!("{}/api/sends/{send_id}/{file_id}?t={token}", host.host)
}

#[derive(Deserialize)]
struct DownloadSendQuery {
    t: String,
}

#[worker::send]
async fn download_send(
    _ip: RateLimitedClientIp,
    method: Method,
    send_id: SendId,
    file_id: SendFileId,
    query: Result<Query<DownloadSendQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    if let Ok(Query(query)) = query
        && let Ok(claims) = crate::auth::decode_send(&query.t)
        && claims.sub == format!("{send_id}/{file_id}")
        && let Some(resp) =
            storage::get_download_response(&storage::send_key(&send_id, &file_id), method == Method::HEAD).await
    {
        return resp;
    }
    StatusCode::NOT_FOUND.into_response()
}

#[worker::send]
async fn put_send(send_id: SendId, data: Json<SendData>, headers: Headers, conn: DbConn, nt: Notify) -> JsonResult {
    enforce_disable_send_policy()?;

    let data: SendData = data.into_inner();

    let Some(mut send) = Send::find_by_uuid_and_user(&send_id, &headers.user.uuid, &conn).await else {
        err!("Send not found", "Send send_id is invalid or does not belong to user")
    };

    if data.emails.is_some() {
        err!("Sends with email verification is not supported");
    }

    update_send_from_data(&mut send, data, &headers, &conn, &nt, UpdateType::SyncSendUpdate).await?;

    Ok(Json(send.to_json()))
}

async fn update_send_from_data(
    send: &mut Send,
    data: SendData,
    headers: &Headers,
    conn: &DbConn,
    nt: &Notify,
    ut: UpdateType,
) -> EmptyResult {
    if send.user_uuid.as_ref() != Some(&headers.user.uuid) {
        err!("Send is not owned by user")
    }

    if send.atype != data.r#type {
        err!("Sends can't change type")
    }

    if data.deletion_date > Utc::now() + TimeDelta::try_days(31).unwrap() {
        err!(
            "You cannot have a Send with a deletion date that far into the future. Adjust the Deletion Date to a value less than 31 days from now and try again."
        );
    }

    // When updating a file Send, we receive nulls in the File field, as it's immutable,
    // so we only need to update the data field in the Text case
    if data.r#type == SendType::Text as i32 {
        let data_str = if let Some(mut d) = data.text {
            d.as_object_mut().and_then(|d| d.remove("response"));
            serde_json::to_string(&d)?
        } else {
            err!("Send data not provided");
        };
        send.data = data_str;
    }

    send.name = data.name;
    send.akey = data.key;
    send.deletion_date = data.deletion_date.naive_utc();
    send.notes = data.notes;
    send.max_access_count = match data.max_access_count {
        Some(m) => Some(m.into_i32()?),
        None => None,
    };
    send.expiration_date = data.expiration_date.map(|d| d.naive_utc());
    send.hide_email = data.hide_email;
    send.disabled = data.disabled;

    // Only change the value if it's present
    if let Some(password) = data.password {
        send.set_password(Some(&password)).await?;
    }

    if !send.update(&headers.user.uuid, conn).await? {
        err!("Send not found", "Send was deleted")
    }
    if ut != UpdateType::None {
        nt.send_send_update(ut, send, &send.user_uuids(), &headers.device, conn).await;
    }
    Ok(())
}

#[worker::send]
async fn delete_send(send_id: SendId, headers: Headers, conn: DbConn, nt: Notify) -> EmptyResult {
    let Some(send) = Send::find_by_uuid_and_user(&send_id, &headers.user.uuid, &conn).await else {
        err!("Send not found", "Invalid send uuid, or does not belong to user")
    };

    send.delete(&conn).await?;
    nt.send_send_update(UpdateType::SyncSendDelete, &send, &send.user_uuids(), &headers.device, &conn).await;

    Ok(())
}

#[worker::send]
async fn put_remove_password(send_id: SendId, headers: Headers, conn: DbConn, nt: Notify) -> JsonResult {
    enforce_disable_send_policy()?;

    let Some(mut send) = Send::find_by_uuid_and_user(&send_id, &headers.user.uuid, &conn).await else {
        err!("Send not found", "Invalid send uuid, or does not belong to user")
    };

    send.set_password(None).await?;
    if !send.update(&headers.user.uuid, &conn).await? {
        err!("Send not found", "Send was deleted")
    }
    nt.send_send_update(UpdateType::SyncSendUpdate, &send, &send.user_uuids(), &headers.device, &conn).await;

    Ok(Json(send.to_json()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_send_file_id_validates_type_and_id() {
        let now = DateTime::from_timestamp(1_700_000_000, 0).unwrap().naive_utc();
        let text_send = Send::new(
            SendType::Text as i32,
            "2.name".to_owned(),
            r#"{"text":"2.body"}"#.to_owned(),
            "2.key".to_owned(),
            now + TimeDelta::days(1),
        );
        assert!(check_send_file_id(&text_send, &SendFileId::from("file-1")).is_err());

        let file_send = Send::new(
            SendType::File as i32,
            "2.file".to_owned(),
            r#"{"id":"file-1","size":42,"fileName":"2.a/b+c=="}"#.to_owned(),
            "2.key".to_owned(),
            now + TimeDelta::days(1),
        );
        assert!(check_send_file_id(&file_send, &SendFileId::from("file-1")).is_ok());
        assert!(check_send_file_id(&file_send, &SendFileId::from("file-2")).is_err());
    }
}
