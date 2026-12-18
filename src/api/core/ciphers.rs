use std::collections::{HashMap, HashSet};

use axum::{
    Router,
    extract::Query,
    http::StatusCode,
    routing::{delete, get, post, put},
};
use chrono::{NaiveDateTime, Utc};
use serde_json::Value;
use worker::send::SendFuture;

use crate::{
    CONFIG,
    api::{
        self, ApiResult, EmptyResult, Json, JsonResult, LargeJson, Multipart, Notify, PasswordOrOtpData,
        RateLimitedImportHeaders, UpdateType,
        core::{SIZE_525_MB, folders::FolderData, log_event},
    },
    auth::{ClientVersion, Headers},
    crypto,
    db::{
        DbConn,
        models::{
            Archive, ArchiveRow, ArchiveUpdate, Attachment, AttachmentId, Cipher, CipherId, CollectionId, EventType,
            Favorite, FavoriteCipherRow, Folder, FolderCipher, FolderId, KeyId, RepromptType, Send as DbSend,
            TwoFactor, User, UserId,
        },
        rows,
    },
    error::MapResult,
    storage::{self, StagedUpload},
    util::{NumberOrString, deser_opt_nonempty_str},
};

// Organizations and collections are not ported yet.
pub fn routes() -> Router {
    Router::new()
        .route("/sync", get(sync))
        .route("/ciphers", get(get_ciphers).post(post_ciphers).delete(delete_cipher_selected))
        .route("/ciphers/create", post(post_ciphers_create))
        .route("/ciphers/import", post(post_ciphers_import))
        .route("/ciphers/purge", post(purge_personal_vault))
        .route("/ciphers/delete", post(delete_cipher_selected_post).put(delete_cipher_selected_put))
        .route("/ciphers/restore", put(restore_cipher_selected))
        .route("/ciphers/move", post(move_cipher_selected).put(move_cipher_selected_put))
        .route("/ciphers/archive", put(archive_cipher_selected))
        .route("/ciphers/unarchive", put(unarchive_cipher_selected))
        .route("/ciphers/{cipher_id}", get(get_cipher).post(post_cipher).put(put_cipher).delete(delete_cipher))
        .route("/ciphers/{cipher_id}/details", get(get_cipher_details))
        .route("/ciphers/{cipher_id}/partial", post(post_cipher_partial).put(put_cipher_partial))
        .route("/ciphers/{cipher_id}/delete", post(delete_cipher_post).put(delete_cipher_put))
        .route("/ciphers/{cipher_id}/restore", put(restore_cipher_put))
        .route("/ciphers/{cipher_id}/archive", put(archive_cipher_put))
        .route("/ciphers/{cipher_id}/unarchive", put(unarchive_cipher_put))
        .route("/ciphers/{cipher_id}/attachment/v2", post(post_attachment_v2))
        .route(
            "/ciphers/{cipher_id}/attachment/{attachment_id}",
            get(get_attachment).post(post_attachment_v2_data).delete(delete_attachment),
        )
        .route("/ciphers/{cipher_id}/attachment", post(post_attachment))
        .route("/ciphers/{cipher_id}/attachment-admin", post(post_attachment_admin))
        .route("/ciphers/{cipher_id}/attachment/{attachment_id}/share", post(post_attachment_share))
        .route("/ciphers/{cipher_id}/attachment/{attachment_id}/delete", post(delete_attachment_post))
        .route("/ciphers/{cipher_id}/attachment/{attachment_id}/delete-admin", post(delete_attachment_post_admin))
        .route("/ciphers/{cipher_id}/attachment/{attachment_id}/admin", delete(delete_attachment_admin))
}

#[derive(Deserialize, Default)]
struct SyncData {
    #[serde(rename = "excludeDomains", default)]
    exclude_domains: bool, // Default: 'false'
}

#[worker::send]
async fn sync(
    Query(data): Query<SyncData>,
    headers: Headers,
    client_version: Option<ClientVersion>,
    conn: DbConn,
) -> JsonResult {
    // Load everything sync needs in one D1 round trip
    let results = conn
        .batch_results(vec![
            TwoFactor::find_by_user_query(&headers.user.uuid, &conn),
            Cipher::find_by_user_visible_query(&headers.user.uuid, &conn),
            Folder::find_by_user_query(&headers.user.uuid, &conn),
            FolderCipher::find_by_user_query(&headers.user.uuid, &conn),
            Favorite::get_all_cipher_uuid_by_user_query(&headers.user.uuid, &conn),
            Archive::find_by_user_query(&headers.user.uuid, &conn),
            Attachment::find_all_by_user_query(&headers.user.uuid, &conn),
            DbSend::find_by_user_query(&headers.user.uuid, &conn),
        ])
        .await
        .map_res("Error syncing vault")?;

    let twofactor_enabled = !rows::<TwoFactor>(&results[0])?.is_empty();
    let user_json = headers.user.to_json_with_twofactor(twofactor_enabled);

    // Get all ciphers which are visible by the user
    let mut ciphers = rows::<Cipher>(&results[1])?;

    // Filter out SSH keys if the client version is less than 2024.12.0
    let show_ssh_keys = if let Some(client_version) = client_version {
        let ver_match = semver::VersionReq::parse(">=2024.12.0").unwrap();
        ver_match.matches(&client_version.0)
    } else {
        false
    };
    if !show_ssh_keys {
        ciphers.retain(|c| c.atype != 5);
    }

    let cipher_sync_data = CipherSyncData::from_rows(
        rows::<FolderCipher>(&results[3])?,
        rows::<FavoriteCipherRow>(&results[4])?,
        rows::<ArchiveRow>(&results[5])?,
        rows::<Attachment>(&results[6])?,
    );

    // Lets generate the ciphers_json using all the gathered info
    let mut ciphers_json = Vec::with_capacity(ciphers.len());
    for c in ciphers {
        ciphers_json.push(
            c.to_json(&headers.host, &headers.user.uuid, Some(&cipher_sync_data), CipherSyncType::User, &conn).await?,
        );
    }

    // Collections and organization policies are not ported yet
    let collections_json: Vec<Value> = Vec::new();

    let folders_json: Vec<Value> = rows::<Folder>(&results[2])?.iter().map(Folder::to_json).collect();

    let sends_json: Vec<Value> = rows::<DbSend>(&results[7])?.iter().map(DbSend::to_json).collect();

    let policies_json: Vec<Value> = Vec::new();

    let policies_new_json: Vec<Value> = Vec::new();

    let domains_json = if data.exclude_domains {
        Value::Null
    } else {
        api::core::get_eq_domains(&headers, true).into_inner()
    };

    // This is very similar to the userDecryptionOptions sent in connect/token,
    // but as of 2025-12-19 they're both using different casing conventions.
    let has_master_password = !headers.user.password_hash.is_empty();
    let master_password_unlock = if has_master_password {
        json!({
            "kdf": {
                "kdfType": headers.user.client_kdf_type,
                "iterations": headers.user.client_kdf_iter,
                "memory": headers.user.client_kdf_memory,
                "parallelism": headers.user.client_kdf_parallelism
            },
            // This field is named inconsistently and will be removed and replaced by the "wrapped" variant in the apps.
            // https://github.com/bitwarden/android/blob/release/2025.12-rc41/network/src/main/kotlin/com/bitwarden/network/model/MasterPasswordUnlockDataJson.kt#L22-L26
            "masterKeyEncryptedUserKey": headers.user.akey,
            "masterKeyWrappedUserKey": headers.user.akey,
            "salt": headers.user.email
        })
    } else {
        Value::Null
    };

    Ok(Json(json!({
        "profile": user_json,
        "folders": folders_json,
        "collections": collections_json,
        "policies": policies_json,
        "policiesNew": policies_new_json,
        "ciphers": ciphers_json,
        "domains": domains_json,
        "sends": sends_json,
        "userDecryption": {
            "masterPasswordUnlock": master_password_unlock,
            "userKeyId": headers.user.key_id,
        },
        "object": "sync"
    })))
}

#[worker::send]
async fn get_ciphers(headers: Headers, conn: DbConn) -> JsonResult {
    let results = conn
        .batch_results(vec![
            Cipher::find_by_user_visible_query(&headers.user.uuid, &conn),
            FolderCipher::find_by_user_query(&headers.user.uuid, &conn),
            Favorite::get_all_cipher_uuid_by_user_query(&headers.user.uuid, &conn),
            Archive::find_by_user_query(&headers.user.uuid, &conn),
            Attachment::find_all_by_user_query(&headers.user.uuid, &conn),
        ])
        .await
        .map_res("Error loading ciphers")?;

    let ciphers = rows::<Cipher>(&results[0])?;
    let cipher_sync_data = CipherSyncData::from_rows(
        rows::<FolderCipher>(&results[1])?,
        rows::<FavoriteCipherRow>(&results[2])?,
        rows::<ArchiveRow>(&results[3])?,
        rows::<Attachment>(&results[4])?,
    );

    let mut ciphers_json = Vec::with_capacity(ciphers.len());
    for c in ciphers {
        ciphers_json.push(
            c.to_json(&headers.host, &headers.user.uuid, Some(&cipher_sync_data), CipherSyncType::User, &conn).await?,
        );
    }

    Ok(Json(json!({
      "data": ciphers_json,
      "object": "list",
      "continuationToken": null
    })))
}

#[worker::send]
async fn get_cipher(cipher_id: CipherId, headers: Headers, conn: DbConn) -> JsonResult {
    let Some(cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_accessible_to_user(&headers.user.uuid) {
        err!("Cipher is not owned by user")
    }

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, &conn).await?))
}

#[worker::send]
async fn get_cipher_details(cipher_id: CipherId, headers: Headers, conn: DbConn) -> JsonResult {
    get_cipher(cipher_id, headers, conn).await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherData {
    // Id is optional as it is included only in bulk share and key rotation
    #[serde(default, deserialize_with = "deser_opt_nonempty_str")]
    pub id: Option<CipherId>,
    // Folder id is not included in import
    #[serde(default, deserialize_with = "deser_opt_nonempty_str")]
    pub folder_id: Option<FolderId>,
    // TODO: Some of these might appear all the time, no need for Option
    #[serde(alias = "organizationID")]
    pub organization_id: Option<String>,

    key: Option<String>,

    pub encrypted_for: UserId, // Added in web-v2025.6.0
    // Added in web-v2025.8.1, Optional for compat
    pub encrypted_by_key_id: Option<KeyId>,

    /*
    Login = 1,
    SecureNote = 2,
    Card = 3,
    Identity = 4,
    SshKey = 5
    BankAccount = 6
    DriversLicense = 7
    Passport = 8
    */
    pub r#type: i32,
    pub name: String,
    pub notes: Option<String>,
    fields: Option<Value>,

    // Only one of these should exist, depending on type
    login: Option<Value>,
    secure_note: Option<Value>,
    card: Option<Value>,
    identity: Option<Value>,
    ssh_key: Option<Value>,
    bank_account: Option<Value>,
    drivers_license: Option<Value>,
    passport: Option<Value>,

    favorite: Option<bool>,
    reprompt: Option<i32>,

    pub password_history: Option<Value>,

    // These are used during key rotation
    // 'Attachments' is unused, contains map of {id: filename}
    #[allow(dead_code, reason = "Part of upstream CipherData schema")]
    attachments: Option<Value>,
    pub attachments2: Option<HashMap<AttachmentId, Attachments2Data>>,

    // The revision datetime (in ISO 8601 format) of the client's local copy
    // of the cipher. This is used to prevent a client from updating a cipher
    // when it doesn't have the latest version, as that can result in data
    // loss. It's not an error when no value is provided; this can happen
    // when using older client versions, or if the operation doesn't involve
    // updating an existing cipher.
    last_known_revision_date: Option<String>,
    archived_date: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartialCipherData {
    #[serde(default, deserialize_with = "deser_opt_nonempty_str")]
    folder_id: Option<FolderId>,
    favorite: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Attachments2Data {
    pub file_name: String,
    pub key: String,
}

/// Called when creating a new org-owned cipher, or cloning a cipher (whether
/// user- or org-owned). When cloning a cipher to a user-owned cipher,
/// `organizationId` is null.
#[worker::send]
async fn post_ciphers_create(data: Json<ShareCipherData>, headers: Headers, conn: DbConn, nt: Notify) -> JsonResult {
    let mut data: ShareCipherData = data.into_inner();

    if data.cipher.encrypted_for != headers.user.uuid {
        err_code!("Invalid user cipher", StatusCode::UNPROCESSABLE_ENTITY.as_u16());
    }

    let mut cipher = Cipher::new(data.cipher.r#type, data.cipher.name.clone());
    cipher.user_uuid = Some(headers.user.uuid.clone());
    cipher.insert(&conn).await?;

    // When cloning a cipher, the Bitwarden clients seem to set this field
    // based on the cipher being cloned (when creating a new cipher, it's set
    // to null as expected). However, `cipher.created_at` is initialized to
    // the current time, so the stale data check will end up failing down the
    // line. Since this function only creates new ciphers (whether by cloning
    // or otherwise), we can just ignore this field entirely.
    data.cipher.last_known_revision_date = None;

    let res = share_cipher_by_uuid(&cipher.uuid, data, &headers, &conn, &nt, None).await;
    if res.is_err() {
        cipher.delete(&conn).await?;
    }
    res
}

/// Called when creating a new user-owned cipher.
#[worker::send]
async fn post_ciphers(data: Json<CipherData>, headers: Headers, conn: DbConn, nt: Notify) -> JsonResult {
    let mut data: CipherData = data.into_inner();

    if data.encrypted_for != headers.user.uuid {
        err_code!("Invalid user cipher", StatusCode::UNPROCESSABLE_ENTITY.as_u16());
    }

    if let Some(cipher_key_id) = &data.encrypted_by_key_id
        && let Some(user_key_id) = &headers.user.key_id
        && cipher_key_id != user_key_id
    {
        err_code!("Invalid key cipher", StatusCode::UNPROCESSABLE_ENTITY.as_u16());
    }

    // The web/browser clients set this field to null as expected, but the
    // mobile clients seem to set the invalid value `0001-01-01T00:00:00`,
    // which results in a warning message being logged. This field isn't
    // needed when creating a new cipher, so just ignore it unconditionally.
    data.last_known_revision_date = None;

    let mut cipher = Cipher::new(data.r#type, data.name.clone());
    update_cipher_from_data(&mut cipher, data, true, &headers, None, &conn, &nt, UpdateType::SyncCipherCreate).await?;

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, &conn).await?))
}

pub(crate) struct CipherUserState {
    pub folder_id: Option<FolderId>,
    pub favorite: Option<bool>,
    pub archive: ArchiveUpdate,
    pub transfer_cipher: bool,
    pub attachments2: Option<HashMap<AttachmentId, Attachments2Data>>,
}

/// Validates and applies `CipherData` fields to `cipher` in memory without executing DB writes.
/// Callers with an in-memory set of valid folder IDs can pass it to avoid per-cipher folder queries.
pub(crate) fn apply_cipher_data(
    cipher: &mut Cipher,
    data: CipherData,
    user_uuid: &UserId,
    check_revision: bool,
    valid_folders: Option<&HashSet<FolderId>>,
) -> ApiResult<CipherUserState> {
    // Cleanup cipher data, like removing the 'Response' key.
    // This key is somewhere generated during Javascript so no way for us this fix this.
    // Also, upstream only retrieves keys they actually want to store, and thus skip the 'Response' key.
    // We do not mind which data is in it, the keep our model more flexible when there are upstream changes.
    // But, we at least know we do not need to store and return this specific key.
    fn clean_cipher_data(mut json_data: Value) -> Value {
        if let Some(items) = json_data.as_array_mut() {
            for item in items.iter_mut().filter_map(Value::as_object_mut) {
                item.remove("response");
            }
        }
        json_data
    }

    // Check that the client isn't updating an existing cipher with stale data.
    // And only perform this check when not importing ciphers, else the date/time check will fail.
    if check_revision && let Some(dt) = data.last_known_revision_date {
        match NaiveDateTime::parse_from_str(&dt, "%+") {
            // ISO 8601 format
            Err(err) => warn!("Error parsing LastKnownRevisionDate '{}': {err}", dt.escape_debug()),
            Ok(dt) if cipher.updated_at.signed_duration_since(dt).num_seconds() > 1 => {
                err!("The client copy of this cipher is out of date. Resync the client and try again.")
            }
            Ok(_) => (),
        }
    }

    if cipher.organization_uuid.is_some() && cipher.organization_uuid != data.organization_id {
        err!("Organization mismatch. Please resync the client before updating the cipher")
    }

    if let Some(note) = &data.notes {
        let max_note_size = CONFIG._max_note_size();
        if note.len() > max_note_size {
            err!(format!("The field Notes exceeds the maximum encrypted value length of {max_note_size} characters."))
        }
    }

    // Check if this cipher is being transferred from a personal to an organization vault
    let transfer_cipher = cipher.organization_uuid.is_none() && data.organization_id.is_some();

    if data.organization_id.is_some() {
        // Organizations are not ported yet, so the user can't be a member of one
        err!("You don't have permission to add item to organization")
    }
    cipher.user_uuid = Some(user_uuid.clone());

    if let (Some(valid), Some(folder_id)) = (valid_folders, &data.folder_id)
        && !valid.contains(folder_id)
    {
        err!("Invalid folder", "Folder does not exist or belongs to another user");
    }

    let type_data_opt = match data.r#type {
        1 => data.login,
        2 => data.secure_note,
        3 => data.card,
        4 => data.identity,
        5 => data.ssh_key,
        6 => data.bank_account,
        7 => data.drivers_license,
        8 => data.passport,
        _ => err!("Invalid type"),
    };

    let type_data = if let Some(mut data) = type_data_opt {
        // Remove the 'Response' key from the base object.
        if let Some(data_obj) = data.as_object_mut() {
            data_obj.remove("response");
        }
        // Remove the 'Response' key from every Uri.
        if data["uris"].is_array() {
            data["uris"] = clean_cipher_data(data["uris"].clone());
        }
        data
    } else {
        err!("Data missing")
    };

    cipher.key = data.key;
    cipher.name = data.name;
    cipher.notes = data.notes;
    cipher.fields = data.fields.map(|f| clean_cipher_data(f).to_string());
    cipher.data = type_data.to_string();
    cipher.password_history = data.password_history.map(|f| f.to_string());
    cipher.reprompt = data.reprompt.filter(|r| *r == RepromptType::None as i32 || *r == RepromptType::Password as i32);

    let archive = match data.archived_date {
        Some(dt_str) => match NaiveDateTime::parse_from_str(&dt_str, "%+") {
            Ok(dt) => ArchiveUpdate::Set(dt),
            Err(err) => {
                warn!("Error parsing ArchivedDate '{}': {err}", dt_str.escape_debug());
                ArchiveUpdate::Keep
            }
        },
        None => ArchiveUpdate::Clear,
    };

    Ok(CipherUserState {
        folder_id: data.folder_id,
        favorite: data.favorite,
        archive,
        transfer_cipher,
        attachments2: data.attachments2,
    })
}

#[expect(clippy::too_many_arguments, reason = "Extends upstream signature with explicit insert/update flag")]
pub async fn update_cipher_from_data(
    cipher: &mut Cipher,
    data: CipherData,
    is_new: bool,
    headers: &Headers,
    shared_to_collections: Option<Vec<CollectionId>>,
    conn: &DbConn,
    nt: &Notify,
    ut: UpdateType,
) -> EmptyResult {
    if let Some(ref folder_id) = data.folder_id
        && Folder::find_by_uuid_and_user(folder_id, &headers.user.uuid, conn).await.is_none()
    {
        err!("Invalid folder", "Folder does not exist or belongs to another user");
    }

    let state = apply_cipher_data(cipher, data, &headers.user.uuid, ut != UpdateType::None, None)?;

    // Modify attachments name and keys when rotating, batched atomically with the cipher update.
    let mut updated_attachments = Vec::new();
    if let Some(attachments) = state.attachments2
        && !attachments.is_empty()
    {
        let mut cipher_atts: HashMap<String, Attachment> = Attachment::find_by_cipher(&cipher.uuid, conn)
            .await?
            .into_iter()
            .map(|a| (a.id.to_lowercase(), a))
            .collect();
        for (id, attachment) in attachments {
            let Some(mut saved_att) = cipher_atts.remove(&id.to_lowercase()) else {
                // Warn and continue here: missing attachments mean removed on another client, or
                // stale attachment metadata carried over when cloning a cipher.
                warn!("Attachment {} doesn't exist on cipher", id.escape_debug());
                continue;
            };
            saved_att.akey = Some(attachment.key);
            saved_att.file_name = attachment.file_name;
            updated_attachments.push(saved_att);
        }
    }

    if updated_attachments.is_empty() {
        cipher
            .save_with_user_state(
                is_new,
                &headers.user.uuid,
                state.folder_id.as_ref(),
                state.favorite,
                state.archive,
                conn,
            )
            .await?;
    } else {
        let mut queries = Vec::with_capacity(6 + updated_attachments.len());
        queries.push(User::update_revision_query(&headers.user.uuid, conn));
        queries.extend(Attachment::update_keys_and_names_queries(&updated_attachments, &headers.user.uuid, conn));
        let cipher_idx = queries.len();
        queries.extend(cipher.save_with_user_state_queries(
            is_new,
            &headers.user.uuid,
            state.folder_id.as_ref(),
            state.favorite,
            state.archive,
            conn,
        ));
        let results = conn.batch_results(queries).await.map_res("Error saving cipher")?;
        if !is_new && !Cipher::was_updated(&results[cipher_idx])? {
            err!("Cipher doesn't exist")
        }
    }

    if ut != UpdateType::None {
        // Only log events for organizational ciphers
        if let Some(org_id) = &cipher.organization_uuid {
            let event_type = match (&ut, state.transfer_cipher) {
                (UpdateType::SyncCipherCreate, true) => EventType::CipherCreated,
                (UpdateType::SyncCipherUpdate, true) => EventType::CipherShared,
                (_, _) => EventType::CipherUpdated,
            };

            log_event(event_type, &cipher.uuid, org_id, &headers.user.uuid, headers.device.atype, &headers.ip.ip, conn)
                .await;
        }
        nt.send_cipher_update(ut, cipher, &cipher.user_uuids(), &headers.device, shared_to_collections, conn).await;
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImportData {
    ciphers: Vec<CipherData>,
    folders: Vec<FolderData>,
    folder_relationships: Vec<RelationsData>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelationsData {
    // Cipher index
    key: usize,
    // Folder index
    value: usize,
}

const MAX_IMPORT_CIPHERS: usize = 5_000;
const MAX_IMPORT_FOLDERS: usize = 1_000;
const MAX_IMPORT_FOLDER_RELATIONSHIPS: usize = 5_000;
/// Maximum cipher IDs accepted in a single bulk move/delete/restore/archive request (~195 KiB of
/// JSON UUIDs, well below the 1 MiB `Json<T>` cap) so bulk operations stay within D1/CPU budgets.
const MAX_BULK_CIPHER_IDS: usize = 5_000;

fn validate_bulk_cipher_ids(count: usize) -> EmptyResult {
    if count > MAX_BULK_CIPHER_IDS {
        err!("Too many ciphers selected in a single request", format!("count={count}, max={MAX_BULK_CIPHER_IDS}"));
    }
    Ok(())
}

fn validate_import_bounds(ciphers: usize, folders: usize, relationships: usize) -> EmptyResult {
    if ciphers > MAX_IMPORT_CIPHERS || folders > MAX_IMPORT_FOLDERS || relationships > MAX_IMPORT_FOLDER_RELATIONSHIPS {
        err!(
            "Import exceeds maximum allowed size",
            format!("ciphers={ciphers}, folders={folders}, relationships={relationships}")
        );
    }
    Ok(())
}

#[worker::send]
async fn post_ciphers_import(
    RateLimitedImportHeaders(mut headers): RateLimitedImportHeaders,
    data: LargeJson<ImportData>,
    conn: DbConn,
    nt: Notify,
) -> EmptyResult {
    // Personal ownership org policy is not ported yet.
    let data: ImportData = data.into_inner();
    validate_import_bounds(data.ciphers.len(), data.folders.len(), data.folder_relationships.len())?;

    // Validate the import before continuing
    // Bitwarden does not process the import if there is one item invalid.
    Cipher::validate_cipher_data(&data.ciphers)?;

    let existing_folders: HashSet<FolderId> =
        Folder::find_by_user(&headers.user.uuid, &conn).await?.into_iter().map(|f| f.uuid).collect();

    let mut folders: Vec<FolderId> = Vec::with_capacity(data.folders.len());
    let mut new_folders: Vec<Folder> = Vec::new();
    let mut all_folder_ids = existing_folders.clone();
    for folder in data.folders {
        let folder_id = match folder.id {
            Some(id) if existing_folders.contains(&id) => id,
            _ => {
                let new_folder = Folder::new(headers.user.uuid.clone(), folder.name);
                let id = new_folder.uuid.clone();
                all_folder_ids.insert(id.clone());
                new_folders.push(new_folder);
                id
            }
        };
        folders.push(folder_id);
    }

    // Read the relations between folders and ciphers
    // Ciphers can only be in one folder at the same time
    let mut relations_map = HashMap::with_capacity(data.folder_relationships.len());
    for relation in data.folder_relationships {
        relations_map.insert(relation.key, relation.value);
    }

    let mut prepared: Vec<(Cipher, Option<FolderId>, bool, ArchiveUpdate)> = Vec::with_capacity(data.ciphers.len());
    for (index, mut cipher_data) in data.ciphers.into_iter().enumerate() {
        if cipher_data.encrypted_for != headers.user.uuid {
            err_code!("Invalid user cipher", StatusCode::UNPROCESSABLE_ENTITY.as_u16());
        }
        let folder_id = relations_map.get(&index).and_then(|i| folders.get(*i).cloned());
        cipher_data.folder_id = folder_id;
        // A personal import always creates personal ciphers, the organization ID is ignored instead of rejected
        cipher_data.organization_id = None;

        let mut cipher = Cipher::new(cipher_data.r#type, cipher_data.name.clone());
        let state = apply_cipher_data(&mut cipher, cipher_data, &headers.user.uuid, false, Some(&all_folder_ids))?;
        prepared.push((cipher, state.folder_id, state.favorite.unwrap_or(false), state.archive));
    }

    let mut queries = Vec::new();
    queries.extend(Folder::insert_many_queries(&new_folders, &conn));
    queries.extend(Cipher::insert_many_queries(&prepared, &headers.user.uuid, &conn));
    queries.push(User::update_revision_query(&headers.user.uuid, &conn));
    conn.batch(queries).await.map_res("Error importing vault")?;

    headers.user.updated_at = Utc::now().naive_utc();
    nt.send_user_update(UpdateType::SyncVault, &headers.user, headers.device.push_uuid.as_ref(), &conn).await;
    Ok(())
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct PurgeQuery {
    #[serde(default, deserialize_with = "deser_opt_nonempty_str")]
    organization_id: Option<String>,
}

#[worker::send]
async fn purge_personal_vault(
    Query(query): Query<PurgeQuery>,
    data: Json<PasswordOrOtpData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify,
) -> EmptyResult {
    if query.organization_id.is_some() {
        // Organizations are not ported yet; never fall through to purging the personal vault.
        err!("You don't have permission to purge the organization vault")
    }

    let data: PasswordOrOtpData = data.into_inner();
    let mut user = headers.user;

    data.validate(&user, true, &conn).await?;

    Cipher::purge_personal_vault(&user.uuid, &conn).await?;
    user.updated_at = Utc::now().naive_utc();
    nt.send_user_update(UpdateType::SyncVault, &user, headers.device.push_uuid.as_ref(), &conn).await;

    Ok(())
}

#[worker::send]
async fn post_cipher(
    cipher_id: CipherId,
    data: Json<CipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify,
) -> JsonResult {
    put_cipher(cipher_id, data, headers, conn, nt).await
}

#[worker::send]
async fn put_cipher(
    cipher_id: CipherId,
    data: Json<CipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify,
) -> JsonResult {
    let data: CipherData = data.into_inner();

    let Some(mut cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err!("Cipher doesn't exist")
    };

    // TODO: Check if only the folder ID or favorite status is being changed.
    // These are per-user properties that technically aren't part of the
    // cipher itself, so the user shouldn't need write access to change these.
    // Interestingly, upstream Bitwarden doesn't properly handle this either.

    if !cipher.is_write_accessible_to_user(&headers.user.uuid) {
        err!("Cipher is not write accessible")
    }

    // Moving a cipher into an organization is only possible through the share endpoints
    if cipher.organization_uuid != data.organization_id {
        err!("Organization mismatch. Please resync the client before updating the cipher")
    }

    update_cipher_from_data(&mut cipher, data, false, &headers, None, &conn, &nt, UpdateType::SyncCipherUpdate).await?;

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, &conn).await?))
}

#[worker::send]
async fn post_cipher_partial(
    cipher_id: CipherId,
    data: Json<PartialCipherData>,
    headers: Headers,
    conn: DbConn,
) -> JsonResult {
    put_cipher_partial(cipher_id, data, headers, conn).await
}

// Only update the folder and favorite for the user, since this cipher is read-only
#[worker::send]
async fn put_cipher_partial(
    cipher_id: CipherId,
    data: Json<PartialCipherData>,
    headers: Headers,
    conn: DbConn,
) -> JsonResult {
    let data: PartialCipherData = data.into_inner();

    let Some(cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err!("Cipher does not exist")
    };

    if !cipher.is_accessible_to_user(&headers.user.uuid) {
        err!("Cipher does not exist", "Cipher is not accessible for the current user")
    }

    if let Some(ref folder_id) = data.folder_id
        && Folder::find_by_uuid_and_user(folder_id, &headers.user.uuid, &conn).await.is_none()
    {
        err!("Invalid folder", "Folder does not exist or belongs to another user");
    }

    // Move cipher and update favorite in one D1 batch
    cipher.update_folder_and_favorite(data.folder_id.as_ref(), data.favorite, &headers.user.uuid, &conn).await?;

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, &conn).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShareCipherData {
    #[serde(alias = "Cipher")]
    cipher: CipherData,
    #[serde(alias = "CollectionIds")]
    collection_ids: Vec<CollectionId>,
}

async fn share_cipher_by_uuid(
    cipher_id: &CipherId,
    data: ShareCipherData,
    headers: &Headers,
    conn: &DbConn,
    nt: &Notify,
    override_ut: Option<UpdateType>,
) -> JsonResult {
    let mut cipher = if let Some(cipher) = Cipher::find_by_uuid(cipher_id, conn).await {
        if cipher.is_write_accessible_to_user(&headers.user.uuid) {
            cipher
        } else {
            err!("Cipher is not write accessible")
        }
    } else {
        err!("Cipher doesn't exist")
    };

    // `update_cipher_from_data()` rejects this too, but only after the collections below were
    // already linked. There are no transactions, so that would leave the cipher linked to a
    // collection of another organization.
    if cipher.organization_uuid.is_some() && cipher.organization_uuid != data.cipher.organization_id {
        err!("Organization mismatch. Please resync the client before updating the cipher")
    }

    // Collections are not ported yet
    let shared_to_collections = vec![];
    if data.cipher.organization_id.is_some() && !data.collection_ids.is_empty() {
        err!("Invalid collection ID provided")
    }

    // When LastKnownRevisionDate is None, it is a new cipher, so send CipherCreate.
    // If there is an override, like when handling multiple items, we want to prevent a push notification for every single item
    let ut = if let Some(ut) = override_ut {
        ut
    } else if data.cipher.last_known_revision_date.is_some() {
        UpdateType::SyncCipherUpdate
    } else {
        UpdateType::SyncCipherCreate
    };

    update_cipher_from_data(&mut cipher, data.cipher, false, headers, Some(shared_to_collections), conn, nt, ut)
        .await?;

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, conn).await?))
}

/// v2 API for downloading an attachment. This just redirects the client to
/// the actual location of an attachment.
#[worker::send]
async fn get_attachment(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    headers: Headers,
    conn: DbConn,
) -> JsonResult {
    let Some(cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_accessible_to_user(&headers.user.uuid) {
        err!("Cipher is not accessible")
    }

    match Attachment::find_by_id(&attachment_id, &conn).await {
        Some(attachment) if cipher_id == attachment.cipher_uuid => Ok(Json(attachment.to_json(&headers.host).await?)),
        Some(_) => err!("Attachment doesn't belong to cipher"),
        None => err!("Attachment doesn't exist"),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AttachmentRequestData {
    key: String,
    file_name: String,
    file_size: NumberOrString,
    admin_request: Option<bool>, // true when attaching from an org vault view
}

enum FileUploadType {
    Direct = 0,
}

/// Returns the configured user attachment limit in bytes (or `None` when unlimited).
fn attachment_max_bytes(cipher: &Cipher) -> ApiResult<Option<i64>> {
    if cipher.organization_uuid.is_some() {
        return Ok(None);
    }
    if cipher.user_uuid.is_some() {
        let Some(limit_kb) = CONFIG.user_attachment_limit() else {
            return Ok(None);
        };
        if limit_kb == 0 {
            err!("Attachments are disabled")
        }
        let Some(limit_bytes) = limit_kb.checked_mul(1024) else {
            err!("Attachment size overflow");
        };
        Ok(Some(limit_bytes))
    } else {
        err!("Cipher is neither owned by a user nor an organization");
    }
}

/// Remaining attachment storage in bytes for the cipher's owner, `None` when unlimited.
/// `size_adjust` credits a v2 or replaced attachment whose record currently counts as used.
async fn attachment_size_limit(cipher: &Cipher, size_adjust: i64, conn: &DbConn) -> ApiResult<Option<i64>> {
    let Some(limit_bytes) = attachment_max_bytes(cipher)? else {
        return Ok(None);
    };
    let Some(ref user_id) = cipher.user_uuid else {
        return Ok(None);
    };
    let already_used = Attachment::size_by_user(user_id, conn).await?;

    let Some(left) = limit_bytes.checked_sub(already_used).and_then(|l| l.checked_add(size_adjust)) else {
        err!("Attachment size overflow");
    };

    if left <= 0 {
        err!("Attachment storage limit reached! Delete some attachments to free up space")
    }

    Ok(Some(left))
}

/// v2 API for creating an attachment associated with a cipher.
#[worker::send]
async fn post_attachment_v2(
    cipher_id: CipherId,
    data: Json<AttachmentRequestData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify,
) -> JsonResult {
    // Fail before creating a DB record when the optional R2 bucket isn't bound
    storage::require_configured()?;

    let Some(cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_write_accessible_to_user(&headers.user.uuid) {
        err!("Cipher is not write accessible")
    }

    let data: AttachmentRequestData = data.into_inner();
    let file_size = data.file_size.into_i64()?;

    if file_size < 0 {
        err!("Attachment size can't be negative")
    }
    if file_size > SIZE_525_MB {
        err!("Max file size is 525 MB.")
    }

    let max_bytes = attachment_max_bytes(&cipher)?;
    if let Some(limit) = max_bytes
        && file_size > limit
    {
        err!("Attachment storage limit exceeded with this file");
    }

    let attachment_id = crypto::generate_attachment_id();
    let attachment =
        Attachment::new(attachment_id.clone(), cipher.uuid.clone(), data.file_name, file_size, Some(data.key));
    if !attachment.insert_for_user(&headers.user.uuid, max_bytes, None, &conn).await? {
        if max_bytes.is_some() {
            // Re-check remaining space to distinguish a completely full quota from a file too large.
            attachment_size_limit(&cipher, 0, &conn).await?;
            err!("Attachment storage limit exceeded with this file");
        }
        err!("Cipher doesn't exist");
    }
    notify_attachment_created(&cipher, &headers, &conn, &nt).await;

    let url = format!("/ciphers/{}/attachment/{attachment_id}", cipher.uuid);
    let response_key = match data.admin_request {
        Some(true) => "cipherMiniResponse",
        _ => "cipherResponse",
    };

    Ok(Json(json!({ // AttachmentUploadDataResponseModel
        "object": "attachment-fileUpload",
        "attachmentId": attachment_id,
        "url": url,
        "fileUploadType": FileUploadType::Direct as i32,
        response_key: cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, &conn).await?,
    })))
}

/// Saves the data content of an attachment to R2. Shared between the v2, legacy, and share APIs.
/// For v2 uploads, any failure cleans up an un-uploaded DB row, bumps the user revision, and
/// notifies clients — without deleting an already-committed R2 object from a concurrent request.
async fn save_attachment(
    mut attachment: Option<Attachment>,
    replace_attachment: Option<Attachment>,
    cipher: Cipher,
    multipart: Multipart,
    headers: &Headers,
    conn: DbConn,
    nt: Notify,
) -> Result<(Cipher, DbConn), crate::error::Error> {
    if let Err(e) =
        save_attachment_data(attachment.as_mut(), replace_attachment.as_ref(), &cipher, multipart, headers, &conn, &nt)
            .await
    {
        if let Some(ref att) = attachment {
            // Only remove the v2 row if no committed R2 blob exists (protects a concurrent upload
            // that succeeded while this duplicate request failed).
            let blob_exists = match storage::bucket() {
                Ok(bucket) => storage::exists(&bucket, &att.storage_key()).await.unwrap_or(true),
                Err(_) => false,
            };
            if !blob_exists {
                let mut queries = Vec::with_capacity(2);
                queries.push(att.delete_query(&conn));
                if let Some(ref user_uuid) = cipher.user_uuid {
                    queries.push(User::update_revision_query(user_uuid, &conn));
                }
                conn.batch(queries).await.ok();
                nt.send_cipher_update(
                    UpdateType::SyncCipherUpdate,
                    &cipher,
                    &cipher.user_uuids(),
                    &headers.device,
                    None,
                    &conn,
                )
                .await;
            }
        }
        return Err(e);
    }

    Ok((cipher, conn))
}

async fn save_attachment_data(
    mut attachment: Option<&mut Attachment>,
    replace_attachment: Option<&Attachment>,
    cipher: &Cipher,
    multipart: Multipart,
    headers: &Headers,
    conn: &DbConn,
    nt: &Notify,
) -> EmptyResult {
    let bucket = storage::bucket()?;

    // In the v2 API, the attachment record has already been created; in share/replace, the old
    // attachment will be removed atomically once the replacement succeeds.
    let size_adjust =
        attachment.as_ref().map_or_else(|| replace_attachment.map_or(0, |a| a.file_size), |a| a.file_size);

    let max_bytes = attachment_max_bytes(cipher)?;
    let size_limit = attachment_size_limit(cipher, size_adjust, conn).await?;

    let file_id = attachment.as_ref().map_or_else(crypto::generate_attachment_id, |a| a.id.clone());

    // Upstream allows +/- 1 MiB deviation from the size declared in v2.
    let v2_bounds = if let Some(ref att) = attachment {
        const LEEWAY: i64 = 1024 * 1024;
        let Some(max_size) = att.file_size.checked_add(LEEWAY) else {
            err!("Invalid attachment size max")
        };
        let Some(min_size) = att.file_size.checked_sub(LEEWAY) else {
            err!("Invalid attachment size min")
        };
        Some((min_size, max_size))
    } else {
        None
    };

    let effective_max_i64 = match (v2_bounds, size_limit) {
        (Some((_, max_leeway)), Some(limit)) => max_leeway.min(limit).min(SIZE_525_MB),
        (Some((_, max_leeway)), None) => max_leeway.min(SIZE_525_MB),
        (None, Some(limit)) => limit.min(SIZE_525_MB),
        (None, None) => SIZE_525_MB,
    };
    let effective_max = u64::try_from(effective_max_i64.max(0)).unwrap_or(0);

    let mut multipart = multipart.into_stream(&["key", "data"], effective_max);
    let key = storage::attachment_key(&cipher.uuid, &file_id);
    let mut legacy_key: Option<String> = None;
    let mut encrypted_filename: Option<String> = None;
    let mut staged: Option<StagedUpload> = None;

    while let Some(mut field) = match multipart.next_field().await {
        Ok(f) => f,
        Err(e) => {
            if let Some(prev) = staged {
                prev.abort().await;
            }
            return Err(e);
        }
    } {
        match field.name() {
            Some("key") => match SendFuture::new(field.text()).await {
                Ok(text) => legacy_key = Some(text),
                Err(e) => {
                    if let Some(prev) = staged {
                        prev.abort().await;
                    }
                    err!("Error reading attachment key", e.to_string());
                }
            },
            Some("data") => {
                if let Some(prev) = staged {
                    prev.abort().await;
                    err!("Multiple file fields provided");
                }
                encrypted_filename = field.file_name().map(str::to_owned);
                if attachment.is_none() && encrypted_filename.is_none() {
                    err!("No filename provided");
                }
                let upload = if attachment.is_some() {
                    StagedUpload::new_create_only(bucket.clone(), key.clone(), effective_max)
                } else {
                    StagedUpload::new(bucket.clone(), key.clone(), effective_max)
                };
                if let Some(done) = storage::stream_multipart_field(&mut field, upload).await? {
                    staged = Some(done);
                } else {
                    if let Some(limit) = size_limit
                        && effective_max_i64 == limit
                    {
                        err!("Attachment storage limit exceeded with this file");
                    }
                    if let Some((min_size, max_size)) = v2_bounds
                        && effective_max_i64 == max_size
                    {
                        err!(format!(
                            "Attachment size mismatch (expected within [{min_size}, {max_size}], exceeded limit)"
                        ));
                    }
                    err!("Max file size is 525 MB.");
                }
            }
            _ => {}
        }
    }

    let Some(staged) = staged else {
        err!("No attachment data provided")
    };

    let Ok(size) = i64::try_from(staged.total_bytes()) else {
        staged.abort().await;
        err!("Attachment data size overflow");
    };

    if let Some((min_size, max_size)) = v2_bounds
        && !(min_size <= size && size <= max_size)
    {
        staged.abort().await;
        err!(format!("Attachment size mismatch (expected within [{min_size}, {max_size}], got {size})"));
    }

    if attachment.is_none() && legacy_key.is_none() {
        staged.abort().await;
        err!("No attachment key provided")
    }

    staged.finish().await?;

    if let Some(att) = &mut attachment {
        let size_changed = size != att.file_size;
        match att.confirm_v2_upload(cipher.user_uuid.as_ref(), size, max_bytes, conn).await {
            Ok(true) => {
                if size_changed {
                    nt.send_cipher_update(
                        UpdateType::SyncCipherUpdate,
                        cipher,
                        &cipher.user_uuids(),
                        &headers.device,
                        None,
                        conn,
                    )
                    .await;
                }
            }
            Ok(false) => {
                // Only remove the R2 object when the attachment row is confirmed absent or never
                // confirmed to this size; never delete on a transient D1 error.
                match Attachment::find_by_id_checked(&att.id, conn).await {
                    Ok(None) => {
                        storage::delete_key(&key).await.ok();
                    }
                    Ok(Some(current)) if size_changed && max_bytes.is_some() && current.file_size != size => {
                        storage::delete_key(&key).await.ok();
                    }
                    Ok(Some(_)) | Err(_) => {}
                }
                if size_changed && max_bytes.is_some() {
                    err!("Attachment storage limit exceeded with this file");
                }
                err!("Attachment doesn't exist");
            }
            Err(e) => {
                if matches!(Attachment::find_by_id_checked(&att.id, conn).await, Ok(None)) {
                    storage::delete_key(&key).await.ok();
                }
                return Err(e);
            }
        }
    } else {
        let new_att =
            Attachment::new(file_id.clone(), cipher.uuid.clone(), encrypted_filename.unwrap(), size, legacy_key);
        let replace_id = replace_attachment.map(|a| &a.id);
        match new_att.insert_for_user(&headers.user.uuid, max_bytes, replace_id, conn).await {
            Ok(true) => {}
            Ok(false) => {
                storage::delete_key(&key).await.ok();
                if max_bytes.is_some() {
                    err!("Attachment storage limit exceeded with this file");
                }
                err!("Cipher doesn't exist");
            }
            Err(e) => {
                storage::delete_key(&key).await.ok();
                return Err(e);
            }
        }
        if let Some(old_att) = replace_attachment
            && let Err(e) = storage::delete_key(&old_att.storage_key()).await
        {
            warn!("Error deleting replaced R2 attachment '{}': {e:?}", old_att.storage_key());
        }
        notify_attachment_created(cipher, headers, conn, nt).await;
    }

    Ok(())
}

/// Sends the cipher update to the clients and logs the attachment event.
async fn notify_attachment_created(cipher: &Cipher, headers: &Headers, conn: &DbConn, nt: &Notify) {
    nt.send_cipher_update(UpdateType::SyncCipherUpdate, cipher, &cipher.user_uuids(), &headers.device, None, conn)
        .await;

    if let Some(org_id) = &cipher.organization_uuid {
        log_event(
            EventType::CipherAttachmentCreated,
            &cipher.uuid,
            org_id,
            &headers.user.uuid,
            headers.device.atype,
            &headers.ip.ip,
            conn,
        )
        .await;
    }
}

/// v2 API for uploading the actual data content of an attachment.
#[worker::send]
async fn post_attachment_v2_data(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    headers: Headers,
    multipart: Multipart,
    conn: DbConn,
    nt: Notify,
) -> EmptyResult {
    crate::ratelimit::check_limit_user_upload(&headers.user.uuid).await?;
    let bucket = storage::bucket()?;

    let Some(cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err!("Cipher doesn't exist")
    };
    if !cipher.is_write_accessible_to_user(&headers.user.uuid) {
        err!("Cipher is not write accessible")
    }

    let attachment = match Attachment::find_by_id(&attachment_id, &conn).await {
        Some(attachment) if cipher_id == attachment.cipher_uuid => attachment,
        Some(_) => err!("Attachment doesn't belong to cipher"),
        None => err!("Attachment doesn't exist"),
    };

    // Guard against duplicate uploads/retries so an already-uploaded attachment is never deleted on error.
    if storage::exists(&bucket, &attachment.storage_key()).await? {
        err!("Attachment data already exists");
    }

    save_attachment(Some(attachment), None, cipher, multipart, &headers, conn, nt).await?;

    Ok(())
}

/// Legacy API for creating an attachment associated with a cipher.
#[worker::send]
async fn post_attachment(
    cipher_id: CipherId,
    headers: Headers,
    multipart: Multipart,
    conn: DbConn,
    nt: Notify,
) -> JsonResult {
    crate::ratelimit::check_limit_user_upload(&headers.user.uuid).await?;
    let Some(cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err!("Cipher doesn't exist")
    };
    if !cipher.is_write_accessible_to_user(&headers.user.uuid) {
        err!("Cipher is not write accessible")
    }

    let (cipher, conn) = save_attachment(None, None, cipher, multipart, &headers, conn, nt).await?;
    let cipher_json = cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, &conn).await?;
    Ok(Json(cipher_json))
}

#[worker::send]
async fn post_attachment_admin(
    cipher_id: CipherId,
    headers: Headers,
    multipart: Multipart,
    conn: DbConn,
    nt: Notify,
) -> JsonResult {
    post_attachment(cipher_id, headers, multipart, conn, nt).await
}

#[worker::send]
async fn post_attachment_share(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    headers: Headers,
    multipart: Multipart,
    conn: DbConn,
    nt: Notify,
) -> JsonResult {
    storage::require_configured()?;
    crate::ratelimit::check_limit_user_upload(&headers.user.uuid).await?;

    let Some(cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err!("Cipher doesn't exist")
    };
    if !cipher.is_write_accessible_to_user(&headers.user.uuid) {
        err!("Cipher cannot be deleted by user")
    }

    let Some(old_attachment) = Attachment::find_by_id(&attachment_id, &conn).await else {
        err!("Attachment doesn't exist")
    };
    if old_attachment.cipher_uuid != cipher_id {
        err!("Attachment from other cipher")
    }

    // Upload and validate the replacement before removing the existing attachment so a failed
    // replacement request leaves the original attachment intact.
    let (cipher, conn) = save_attachment(None, Some(old_attachment), cipher, multipart, &headers, conn, nt).await?;
    let cipher_json = cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, &conn).await?;
    Ok(Json(cipher_json))
}

#[worker::send]
async fn delete_attachment_post_admin(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    headers: Headers,
    conn: DbConn,
    nt: Notify,
) -> JsonResult {
    delete_attachment(cipher_id, attachment_id, headers, conn, nt).await
}

#[worker::send]
async fn delete_attachment_post(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    headers: Headers,
    conn: DbConn,
    nt: Notify,
) -> JsonResult {
    delete_attachment(cipher_id, attachment_id, headers, conn, nt).await
}

#[worker::send]
async fn delete_attachment(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    headers: Headers,
    conn: DbConn,
    nt: Notify,
) -> JsonResult {
    delete_cipher_attachment_by_id(&cipher_id, &attachment_id, &headers, &conn, &nt).await
}

#[worker::send]
async fn delete_attachment_admin(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    headers: Headers,
    conn: DbConn,
    nt: Notify,
) -> JsonResult {
    delete_cipher_attachment_by_id(&cipher_id, &attachment_id, &headers, &conn, &nt).await
}

async fn delete_cipher_attachment_by_id(
    cipher_id: &CipherId,
    attachment_id: &AttachmentId,
    headers: &Headers,
    conn: &DbConn,
    nt: &Notify,
) -> JsonResult {
    let Some(cipher) = Cipher::find_by_uuid(cipher_id, conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_write_accessible_to_user(&headers.user.uuid) {
        err!("Cipher cannot be deleted by user")
    }

    let Some(attachment) = Attachment::find_by_id(attachment_id, conn).await else {
        err!("Attachment doesn't exist")
    };

    if &attachment.cipher_uuid != cipher_id {
        err!("Attachment from other cipher")
    }

    let mut queries = Vec::with_capacity(2);
    queries.push(attachment.delete_query(conn));
    if let Some(ref user_uuid) = cipher.user_uuid {
        queries.push(User::update_revision_query(user_uuid, conn));
    }
    conn.batch(queries).await.map_res("Error deleting attachment")?;
    if let Err(e) = storage::delete_key(&attachment.storage_key()).await {
        warn!("Error deleting R2 attachment '{}': {e:?}", attachment.storage_key());
    }

    nt.send_cipher_update(UpdateType::SyncCipherUpdate, &cipher, &cipher.user_uuids(), &headers.device, None, conn)
        .await;

    if let Some(ref org_id) = cipher.organization_uuid {
        log_event(
            EventType::CipherAttachmentDeleted,
            &cipher.uuid,
            org_id,
            &headers.user.uuid,
            headers.device.atype,
            &headers.ip.ip,
            conn,
        )
        .await;
    }

    let cipher_json = cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, conn).await?;
    Ok(Json(json!({ "cipher": cipher_json })))
}

#[worker::send]
async fn delete_cipher_post(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify) -> EmptyResult {
    delete_cipher_by_uuid(&cipher_id, &headers, &conn, &CipherDeleteOptions::HardSingle, &nt).await
    // permanent delete
}

#[worker::send]
async fn delete_cipher_put(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify) -> EmptyResult {
    delete_cipher_by_uuid(&cipher_id, &headers, &conn, &CipherDeleteOptions::SoftSingle, &nt).await
    // soft delete
}

#[worker::send]
async fn delete_cipher(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify) -> EmptyResult {
    delete_cipher_by_uuid(&cipher_id, &headers, &conn, &CipherDeleteOptions::HardSingle, &nt).await
    // permanent delete
}

#[worker::send]
async fn delete_cipher_selected(data: Json<CipherIdsData>, headers: Headers, conn: DbConn, nt: Notify) -> EmptyResult {
    delete_multiple_ciphers(data, headers, conn, CipherDeleteOptions::HardMulti, nt).await
    // permanent delete
}

#[worker::send]
async fn delete_cipher_selected_post(
    data: Json<CipherIdsData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify,
) -> EmptyResult {
    delete_multiple_ciphers(data, headers, conn, CipherDeleteOptions::HardMulti, nt).await
    // permanent delete
}

#[worker::send]
async fn delete_cipher_selected_put(
    data: Json<CipherIdsData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify,
) -> EmptyResult {
    delete_multiple_ciphers(data, headers, conn, CipherDeleteOptions::SoftMulti, nt).await
    // soft delete
}

#[worker::send]
async fn restore_cipher_put(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify) -> JsonResult {
    restore_cipher_by_uuid(&cipher_id, &headers, false, &conn, &nt).await
}

#[worker::send]
async fn restore_cipher_selected(
    data: Json<CipherIdsData>,
    mut headers: Headers,
    conn: DbConn,
    nt: Notify,
) -> JsonResult {
    restore_multiple_ciphers(data, &mut headers, &conn, &nt).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MoveCipherData {
    #[serde(default, deserialize_with = "deser_opt_nonempty_str")]
    folder_id: Option<FolderId>,
    ids: Vec<CipherId>,
}

#[worker::send]
async fn move_cipher_selected(
    data: Json<MoveCipherData>,
    mut headers: Headers,
    conn: DbConn,
    nt: Notify,
) -> EmptyResult {
    let data = data.into_inner();
    validate_bulk_cipher_ids(data.ids.len())?;

    if let Some(ref folder_id) = data.folder_id
        && Folder::find_by_uuid_and_user(folder_id, &headers.user.uuid, &conn).await.is_none()
    {
        err!("Invalid folder", "Folder does not exist or belongs to another user");
    }

    let cipher_count = data.ids.len();

    // Find all ciphers a user has access to, all others will be ignored
    let accessible_ciphers = Cipher::find_by_user_and_ciphers(&headers.user.uuid, &data.ids, &conn).await?;
    let accessible_ciphers_count = accessible_ciphers.len();
    let accessible_ids: Vec<CipherId> = accessible_ciphers.iter().map(|c| c.uuid.clone()).collect();
    Cipher::move_many_to_folder(&accessible_ids, data.folder_id.as_ref(), &headers.user.uuid, &conn).await?;

    let now = Utc::now().naive_utc();
    let single_cipher = (cipher_count == 1).then(|| accessible_ciphers.into_iter().next()).flatten();

    if let Some(mut cipher) = single_cipher {
        cipher.updated_at = now;
        nt.send_cipher_update(
            UpdateType::SyncCipherUpdate,
            &cipher,
            std::slice::from_ref(&headers.user.uuid),
            &headers.device,
            None,
            &conn,
        )
        .await;
    } else {
        // Multi move actions do not send out a push for each cipher, we need to send a general sync here
        headers.user.updated_at = now;
        nt.send_user_update(UpdateType::SyncCiphers, &headers.user, headers.device.push_uuid.as_ref(), &conn).await;
    }

    if cipher_count != accessible_ciphers_count {
        err!(format!(
            "Not all ciphers are moved! {accessible_ciphers_count} of the selected {cipher_count} were moved."
        ))
    }

    Ok(())
}

#[worker::send]
async fn move_cipher_selected_put(
    data: Json<MoveCipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify,
) -> EmptyResult {
    move_cipher_selected(data, headers, conn, nt).await
}

#[worker::send]
async fn archive_cipher_put(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify) -> JsonResult {
    archive_cipher(&cipher_id, &headers, false, &conn, &nt).await
}

#[worker::send]
async fn archive_cipher_selected(
    data: Json<CipherIdsData>,
    mut headers: Headers,
    conn: DbConn,
    nt: Notify,
) -> JsonResult {
    archive_multiple_ciphers(data, &mut headers, &conn, &nt).await
}

#[worker::send]
async fn unarchive_cipher_put(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify) -> JsonResult {
    unarchive_cipher(&cipher_id, &headers, false, &conn, &nt).await
}

#[worker::send]
async fn unarchive_cipher_selected(
    data: Json<CipherIdsData>,
    mut headers: Headers,
    conn: DbConn,
    nt: Notify,
) -> JsonResult {
    unarchive_multiple_ciphers(data, &mut headers, &conn, &nt).await
}

#[derive(PartialEq)]
pub enum CipherDeleteOptions {
    SoftSingle,
    SoftMulti,
    HardSingle,
    HardMulti,
}

async fn delete_cipher_by_uuid(
    cipher_id: &CipherId,
    headers: &Headers,
    conn: &DbConn,
    delete_options: &CipherDeleteOptions,
    nt: &Notify,
) -> EmptyResult {
    let Some(mut cipher) = Cipher::find_by_uuid(cipher_id, conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_write_accessible_to_user(&headers.user.uuid) {
        err!("Cipher can't be deleted by user")
    }

    if *delete_options == CipherDeleteOptions::SoftSingle || *delete_options == CipherDeleteOptions::SoftMulti {
        cipher.deleted_at = Some(Utc::now().naive_utc());
        if !cipher.update(conn).await? {
            err!("Cipher doesn't exist")
        }
        if *delete_options == CipherDeleteOptions::SoftSingle {
            nt.send_cipher_update(
                UpdateType::SyncCipherUpdate,
                &cipher,
                &cipher.user_uuids(),
                &headers.device,
                None,
                conn,
            )
            .await;
        }
    } else {
        cipher.delete(conn).await?;
        if *delete_options == CipherDeleteOptions::HardSingle {
            nt.send_cipher_update(
                UpdateType::SyncLoginDelete,
                &cipher,
                &cipher.user_uuids(),
                &headers.device,
                None,
                conn,
            )
            .await;
        }
    }

    if let Some(org_id) = cipher.organization_uuid {
        let event_type = if *delete_options == CipherDeleteOptions::SoftSingle
            || *delete_options == CipherDeleteOptions::SoftMulti
        {
            EventType::CipherSoftDeleted
        } else {
            EventType::CipherDeleted
        };

        log_event(event_type, &cipher.uuid, &org_id, &headers.user.uuid, headers.device.atype, &headers.ip.ip, conn)
            .await;
    }

    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CipherIdsData {
    ids: HashSet<CipherId>,
}

async fn delete_multiple_ciphers(
    data: Json<CipherIdsData>,
    mut headers: Headers,
    conn: DbConn,
    delete_options: CipherDeleteOptions,
    nt: Notify,
) -> EmptyResult {
    let ids: Vec<CipherId> = data.into_inner().ids.into_iter().collect();
    validate_bulk_cipher_ids(ids.len())?;
    if !ids.is_empty() {
        let ciphers = Cipher::find_by_uuids(&ids, &conn).await?;
        if ciphers.len() != ids.len() {
            err!("Cipher doesn't exist")
        }
        for cipher in &ciphers {
            if !cipher.is_write_accessible_to_user(&headers.user.uuid) {
                err!("Cipher can't be deleted by user")
            }
        }

        let is_soft =
            delete_options == CipherDeleteOptions::SoftSingle || delete_options == CipherDeleteOptions::SoftMulti;
        if is_soft {
            Cipher::soft_delete_many(&ids, Utc::now().naive_utc(), &headers.user.uuid, &conn).await?;
        } else {
            Cipher::hard_delete_many(&ids, &headers.user.uuid, &conn).await?;
        }

        for cipher in &ciphers {
            if let Some(org_id) = &cipher.organization_uuid {
                let event_type = if is_soft {
                    EventType::CipherSoftDeleted
                } else {
                    EventType::CipherDeleted
                };
                log_event(
                    event_type,
                    &cipher.uuid,
                    org_id,
                    &headers.user.uuid,
                    headers.device.atype,
                    &headers.ip.ip,
                    &conn,
                )
                .await;
            }
        }
    }

    // Multi delete actions do not send out a push for each cipher, we need to send a general sync here
    headers.user.updated_at = Utc::now().naive_utc();
    nt.send_user_update(UpdateType::SyncCiphers, &headers.user, headers.device.push_uuid.as_ref(), &conn).await;

    Ok(())
}

async fn restore_cipher_by_uuid(
    cipher_id: &CipherId,
    headers: &Headers,
    multi_restore: bool,
    conn: &DbConn,
    nt: &Notify,
) -> JsonResult {
    let Some(mut cipher) = Cipher::find_by_uuid(cipher_id, conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_write_accessible_to_user(&headers.user.uuid) {
        err!("Cipher can't be restored by user")
    }

    cipher.deleted_at = None;
    if !cipher.update(conn).await? {
        err!("Cipher doesn't exist")
    }

    if !multi_restore {
        nt.send_cipher_update(UpdateType::SyncCipherUpdate, &cipher, &cipher.user_uuids(), &headers.device, None, conn)
            .await;
    }

    if let Some(org_id) = &cipher.organization_uuid {
        log_event(
            EventType::CipherRestored,
            &cipher.uuid.clone(),
            org_id,
            &headers.user.uuid,
            headers.device.atype,
            &headers.ip.ip,
            conn,
        )
        .await;
    }

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, conn).await?))
}

async fn restore_multiple_ciphers(
    data: Json<CipherIdsData>,
    headers: &mut Headers,
    conn: &DbConn,
    nt: &Notify,
) -> JsonResult {
    let ids: Vec<CipherId> = data.into_inner().ids.into_iter().collect();
    validate_bulk_cipher_ids(ids.len())?;
    let mut ciphers_json: Vec<Value> = Vec::with_capacity(ids.len());

    if !ids.is_empty() {
        let mut ciphers = Cipher::find_by_uuids(&ids, conn).await?;
        if ciphers.len() != ids.len() {
            err!("Cipher doesn't exist")
        }
        for cipher in &ciphers {
            if !cipher.is_write_accessible_to_user(&headers.user.uuid) {
                err!("Cipher can't be restored by user")
            }
        }

        let now = Utc::now().naive_utc();
        Cipher::restore_many(&ids, now, &headers.user.uuid, conn).await?;
        let cipher_sync_data = CipherSyncData::new(&headers.user.uuid, CipherSyncType::User, conn).await?;

        for cipher in &mut ciphers {
            cipher.deleted_at = None;
            cipher.updated_at = now;
            if let Some(org_id) = &cipher.organization_uuid {
                log_event(
                    EventType::CipherRestored,
                    &cipher.uuid,
                    org_id,
                    &headers.user.uuid,
                    headers.device.atype,
                    &headers.ip.ip,
                    conn,
                )
                .await;
            }
            ciphers_json.push(
                cipher
                    .to_json(&headers.host, &headers.user.uuid, Some(&cipher_sync_data), CipherSyncType::User, conn)
                    .await?,
            );
        }
    }

    // Multi move actions do not send out a push for each cipher, we need to send a general sync here
    headers.user.updated_at = Utc::now().naive_utc();
    nt.send_user_update(UpdateType::SyncCiphers, &headers.user, headers.device.push_uuid.as_ref(), conn).await;

    Ok(Json(json!({
      "data": ciphers_json,
      "object": "list",
      "continuationToken": null
    })))
}

async fn archive_cipher(
    cipher_id: &CipherId,
    headers: &Headers,
    multi_archive: bool,
    conn: &DbConn,
    nt: &Notify,
) -> JsonResult {
    let Some(mut cipher) = Cipher::find_by_uuid(cipher_id, conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_accessible_to_user(&headers.user.uuid) {
        err!("Cipher is not accessible for the current user")
    }

    let now = Utc::now().naive_utc();
    cipher.set_archived_at(now, &headers.user.uuid, conn).await?;
    cipher.updated_at = now;

    if !multi_archive {
        nt.send_cipher_update(UpdateType::SyncCipherUpdate, &cipher, &cipher.user_uuids(), &headers.device, None, conn)
            .await;
    }

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, conn).await?))
}

async fn unarchive_cipher(
    cipher_id: &CipherId,
    headers: &Headers,
    multi_unarchive: bool,
    conn: &DbConn,
    nt: &Notify,
) -> JsonResult {
    let Some(mut cipher) = Cipher::find_by_uuid(cipher_id, conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_accessible_to_user(&headers.user.uuid) {
        err!("Cipher is not accessible for the current user")
    }

    cipher.unarchive(&headers.user.uuid, conn).await?;
    cipher.updated_at = Utc::now().naive_utc();

    if !multi_unarchive {
        nt.send_cipher_update(UpdateType::SyncCipherUpdate, &cipher, &cipher.user_uuids(), &headers.device, None, conn)
            .await;
    }

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, conn).await?))
}

async fn archive_multiple_ciphers(
    data: Json<CipherIdsData>,
    headers: &mut Headers,
    conn: &DbConn,
    nt: &Notify,
) -> JsonResult {
    let ids: Vec<CipherId> = data.into_inner().ids.into_iter().collect();
    validate_bulk_cipher_ids(ids.len())?;
    let mut ciphers_json: Vec<Value> = Vec::with_capacity(ids.len());

    if !ids.is_empty() {
        let ciphers = Cipher::find_by_uuids(&ids, conn).await?;
        if ciphers.len() != ids.len() {
            err!("Cipher doesn't exist")
        }
        for cipher in &ciphers {
            if !cipher.is_accessible_to_user(&headers.user.uuid) {
                err!("Cipher is not accessible for the current user")
            }
        }

        Cipher::archive_many(&ids, Utc::now().naive_utc(), &headers.user.uuid, conn).await?;
        let cipher_sync_data = CipherSyncData::new(&headers.user.uuid, CipherSyncType::User, conn).await?;
        for cipher in &ciphers {
            ciphers_json.push(
                cipher
                    .to_json(&headers.host, &headers.user.uuid, Some(&cipher_sync_data), CipherSyncType::User, conn)
                    .await?,
            );
        }
    }

    // Multi archive does not send out a push for each cipher, we need to send a general sync here
    headers.user.updated_at = Utc::now().naive_utc();
    nt.send_user_update(UpdateType::SyncCiphers, &headers.user, headers.device.push_uuid.as_ref(), conn).await;

    Ok(Json(json!({
      "data": ciphers_json,
      "object": "list",
      "continuationToken": null
    })))
}

async fn unarchive_multiple_ciphers(
    data: Json<CipherIdsData>,
    headers: &mut Headers,
    conn: &DbConn,
    nt: &Notify,
) -> JsonResult {
    let ids: Vec<CipherId> = data.into_inner().ids.into_iter().collect();
    validate_bulk_cipher_ids(ids.len())?;
    let mut ciphers_json: Vec<Value> = Vec::with_capacity(ids.len());

    if !ids.is_empty() {
        let ciphers = Cipher::find_by_uuids(&ids, conn).await?;
        if ciphers.len() != ids.len() {
            err!("Cipher doesn't exist")
        }
        for cipher in &ciphers {
            if !cipher.is_accessible_to_user(&headers.user.uuid) {
                err!("Cipher is not accessible for the current user")
            }
        }

        Cipher::unarchive_many(&ids, &headers.user.uuid, conn).await?;
        let cipher_sync_data = CipherSyncData::new(&headers.user.uuid, CipherSyncType::User, conn).await?;
        for cipher in &ciphers {
            ciphers_json.push(
                cipher
                    .to_json(&headers.host, &headers.user.uuid, Some(&cipher_sync_data), CipherSyncType::User, conn)
                    .await?,
            );
        }
    }

    // Multi unarchive does not send out a push for each cipher, we need to send a general sync here
    headers.user.updated_at = Utc::now().naive_utc();
    nt.send_user_update(UpdateType::SyncCiphers, &headers.user, headers.device.push_uuid.as_ref(), conn).await;

    Ok(Json(json!({
      "data": ciphers_json,
      "object": "list",
      "continuationToken": null
    })))
}

/// This will hold all the necessary data to improve a full sync of all the ciphers
/// It can be used during the `Cipher::to_json()` call.
/// It will prevent the so called N+1 SQL issue by running just a few queries which will hold all the data needed.
/// This will not improve the speed of a single cipher.to_json() call that much, so better not to use it for those calls.
pub struct CipherSyncData {
    pub cipher_folders: HashMap<CipherId, FolderId>,
    pub cipher_favorites: HashSet<CipherId>,
    pub cipher_collections: HashMap<CipherId, Vec<CollectionId>>,
    pub cipher_archives: HashMap<CipherId, NaiveDateTime>,
    pub cipher_attachments: HashMap<CipherId, Vec<Attachment>>,
}

#[derive(Eq, PartialEq)]
pub enum CipherSyncType {
    User,
}

impl CipherSyncData {
    pub fn from_rows(
        folders: Vec<FolderCipher>,
        favorites: Vec<FavoriteCipherRow>,
        archives: Vec<ArchiveRow>,
        attachments: Vec<Attachment>,
    ) -> Self {
        let mut cipher_attachments: HashMap<CipherId, Vec<Attachment>> = HashMap::new();
        for att in attachments {
            cipher_attachments.entry(att.cipher_uuid.clone()).or_default().push(att);
        }
        Self {
            cipher_folders: folders.into_iter().map(|fc| (fc.cipher_uuid, fc.folder_uuid)).collect(),
            cipher_favorites: favorites.into_iter().map(|f| f.cipher_uuid).collect(),
            // Organizations and collections are not ported yet
            cipher_collections: HashMap::new(),
            cipher_archives: archives.into_iter().map(|a| (a.cipher_uuid, a.archived_at)).collect(),
            cipher_attachments,
        }
    }

    pub async fn new(user_id: &UserId, sync_type: CipherSyncType, conn: &DbConn) -> ApiResult<Self> {
        match sync_type {
            // User Sync supports Folders, Favorites, Archives, and Attachments, loaded in one D1 round trip
            CipherSyncType::User => {
                let results = conn
                    .batch_results(vec![
                        FolderCipher::find_by_user_query(user_id, conn),
                        Favorite::get_all_cipher_uuid_by_user_query(user_id, conn),
                        Archive::find_by_user_query(user_id, conn),
                        Attachment::find_all_by_user_query(user_id, conn),
                    ])
                    .await
                    .map_res("Error loading cipher sync data")?;
                Ok(Self::from_rows(
                    rows::<FolderCipher>(&results[0])?,
                    rows::<FavoriteCipherRow>(&results[1])?,
                    rows::<ArchiveRow>(&results[2])?,
                    rows::<Attachment>(&results[3])?,
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_import_bounds_enforces_item_caps() {
        assert!(validate_import_bounds(0, 0, 0).is_ok());
        assert!(
            validate_import_bounds(MAX_IMPORT_CIPHERS, MAX_IMPORT_FOLDERS, MAX_IMPORT_FOLDER_RELATIONSHIPS).is_ok()
        );
        assert!(validate_import_bounds(MAX_IMPORT_CIPHERS + 1, 0, 0).is_err());
        assert!(validate_import_bounds(0, MAX_IMPORT_FOLDERS + 1, 0).is_err());
        assert!(validate_import_bounds(0, 0, MAX_IMPORT_FOLDER_RELATIONSHIPS + 1).is_err());
        assert!(validate_bulk_cipher_ids(MAX_BULK_CIPHER_IDS).is_ok());
        assert!(validate_bulk_cipher_ids(MAX_BULK_CIPHER_IDS + 1).is_err());
    }
}
