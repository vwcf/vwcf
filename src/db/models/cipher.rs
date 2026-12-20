use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    fmt::Write,
};

use chrono::{NaiveDateTime, TimeDelta, Utc};
use derive_more::{AsRef, Deref, Display, From};
use serde_json::Value;

use crate::{
    CONFIG,
    api::{
        ApiResult, EmptyResult,
        core::{CipherData, CipherSyncData, CipherSyncType},
    },
    db::{DbConn, MAX_IN_PARAMS, Query, first_row, id_to_sql, placeholders, rows, sqlite},
    error::MapResult,
    storage,
    util::LowerCase,
};

use super::{Archive, Attachment, CollectionId, Favorite, FolderId, User, UserId};

// Organizations and collections are not ported yet. Every cipher here is owned
// by a user, and the related upstream lookups return nothing.

#[derive(Deserialize)]
pub struct Cipher {
    pub uuid: CipherId,
    #[serde(deserialize_with = "sqlite::datetime")]
    pub created_at: NaiveDateTime,
    #[serde(deserialize_with = "sqlite::datetime")]
    pub updated_at: NaiveDateTime,

    pub user_uuid: Option<UserId>,
    pub organization_uuid: Option<String>,

    pub key: Option<String>,

    // See (v2026.7.0): https://github.com/bitwarden/server/blob/5d4461aa42cadbacfef8fe2166c5453a5c52773a/src/Core/Vault/Enums/CipherType.cs
    // Login = 1,
    // SecureNote = 2,
    // Card = 3,
    // Identity = 4,
    // SSHKey = 5
    // BankAccount = 6,
    // DriversLicense = 7,
    // Passport = 8,
    pub atype: i32,
    pub name: String,
    pub notes: Option<String>,
    pub fields: Option<String>,

    pub data: String,

    pub password_history: Option<String>,
    #[serde(deserialize_with = "sqlite::opt_datetime")]
    pub deleted_at: Option<NaiveDateTime>,
    pub reprompt: Option<i32>,
}

pub enum RepromptType {
    None = 0,
    Password = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveUpdate {
    Keep,
    Set(NaiveDateTime),
    Clear,
}

/// Local methods
impl Cipher {
    pub fn new(atype: i32, name: String) -> Self {
        let now = Utc::now().naive_utc();

        Self {
            uuid: CipherId(crate::util::get_uuid()),
            created_at: now,
            updated_at: now,

            user_uuid: None,
            organization_uuid: None,

            key: None,

            atype,
            name,

            notes: None,
            fields: None,

            data: String::new(),
            password_history: None,
            deleted_at: None,
            reprompt: None,
        }
    }
}

/// Database methods
impl Cipher {
    pub async fn to_json(
        &self,
        host: &str,
        user_uuid: &UserId,
        cipher_sync_data: Option<&CipherSyncData>,
        sync_type: CipherSyncType,
        conn: &DbConn,
    ) -> Result<Value, crate::Error> {
        let collection_ids = if let Some(cipher_sync_data) = cipher_sync_data {
            if let Some(cipher_collections) = cipher_sync_data.cipher_collections.get(&self.uuid) {
                Cow::from(cipher_collections)
            } else {
                Cow::from(Vec::new())
            }
        } else {
            Cow::from(self.get_admin_collections())
        };

        let (user_state, attachments) = if sync_type == CipherSyncType::User {
            if let Some(cipher_sync_data) = cipher_sync_data {
                let state = (
                    cipher_sync_data.cipher_folders.get(&self.uuid).cloned(),
                    cipher_sync_data.cipher_favorites.contains(&self.uuid),
                    cipher_sync_data.cipher_archives.get(&self.uuid).copied(),
                );
                let atts = cipher_sync_data
                    .cipher_attachments
                    .get(&self.uuid)
                    .map_or(Cow::Borrowed(&[][..]), |a| Cow::Borrowed(a.as_slice()));
                (Some(state), atts)
            } else {
                let (folder_id, is_favorite, archived_at, atts) = self.load_user_state(user_uuid, conn).await?;
                (Some((folder_id, is_favorite, archived_at)), Cow::Owned(atts))
            }
        } else {
            let atts = if let Some(cipher_sync_data) = cipher_sync_data {
                cipher_sync_data
                    .cipher_attachments
                    .get(&self.uuid)
                    .map_or(Cow::Borrowed(&[][..]), |a| Cow::Borrowed(a.as_slice()))
            } else {
                Cow::Owned(
                    Attachment::find_by_cipher_query(&self.uuid, conn)
                        .all()
                        .await
                        .map_res("Error loading attachments")?,
                )
            };
            (None, atts)
        };

        let attachments_json = if attachments.is_empty() {
            Value::Null
        } else {
            let mut attachments_json_vec = Vec::with_capacity(attachments.len());
            for attachment in attachments.iter() {
                attachments_json_vec.push(attachment.to_json(host).await?);
            }
            Value::Array(attachments_json_vec)
        };

        self.to_json_with_state(user_uuid, &sync_type, user_state, &collection_ids, &attachments_json)
    }

    fn to_json_with_state(
        &self,
        user_uuid: &UserId,
        sync_type: &CipherSyncType,
        user_state: Option<(Option<FolderId>, bool, Option<NaiveDateTime>)>,
        collection_ids: &[CollectionId],
        attachments_json: &Value,
    ) -> Result<Value, crate::Error> {
        use crate::util::{format_date, validate_and_format_date};

        // We don't need these values at all for Organizational syncs
        // Skip any other database calls if this is the case and just return false.
        let (read_only, hide_passwords, _) = if *sync_type == CipherSyncType::User {
            if let Some((ro, hp, mn)) = self.get_access_restrictions(user_uuid) {
                (ro, hp, mn)
            } else {
                error!("Cipher ownership assertion failure");
                (true, true, false)
            }
        } else {
            (false, false, false)
        };

        let fields_json: Vec<_> = self
            .fields
            .as_ref()
            .and_then(|s| {
                serde_json::from_str::<Vec<LowerCase<Value>>>(s)
                    .inspect_err(|e| warn!("Error parsing fields {e:?} for {}", self.uuid))
                    .ok()
            })
            .map(|d| {
                d.into_iter()
                    .map(|mut f| {
                        // Check if the `type` key is a number, strings break some clients
                        // The fallback type is the hidden type `1`. this should prevent accidental data disclosure
                        // If not try to convert the string value to a number and fallback to `1`
                        // If it is both not a number and not a string, fallback to `1`
                        match f.data.get("type") {
                            Some(t) if t.is_number() => {}
                            Some(t) if t.is_string() => {
                                let type_num = &t.as_str().unwrap_or("1").parse::<u8>().unwrap_or(1);
                                f.data["type"] = json!(type_num);
                            }
                            _ => {
                                f.data["type"] = json!(1);
                            }
                        }
                        f.data
                    })
                    .collect()
            })
            .unwrap_or_default();

        let password_history_json: Vec<_> = self
            .password_history
            .as_ref()
            .and_then(|s| {
                serde_json::from_str::<Vec<LowerCase<Value>>>(s)
                    .inspect_err(|e| warn!("Error parsing password history {e:?} for {}", self.uuid))
                    .ok()
            })
            .map(|d| {
                // Check every password history item if they are valid and return it.
                // If a password field has the type `null` skip it, it breaks newer Bitwarden clients
                // A second check is done to verify the lastUsedDate exists and is a valid DateTime string, if not the epoch start time will be used
                d.into_iter()
                    .filter_map(|d| match d.data.get("password") {
                        Some(p) if p.is_string() => Some(d.data),
                        _ => None,
                    })
                    .map(|mut d| {
                        let lud = if let Some(l) = d.get("lastUsedDate").and_then(|l| l.as_str()) {
                            validate_and_format_date(l)
                        } else {
                            "1970-01-01T00:00:00.000000Z".to_owned()
                        };
                        d["lastUsedDate"] = json!(lud);
                        d
                    })
                    .collect()
            })
            .unwrap_or_default();

        // Get the type_data or a default to an empty json object '{}'.
        // If not passing an empty object, mobile clients will crash.
        let mut type_data_json = serde_json::from_str::<LowerCase<Value>>(&self.data)
            .inspect_err(|_| warn!("Error parsing data field for {}", self.uuid))
            .map_or_else(|_| Value::Object(serde_json::Map::new()), |d| d.data);

        // NOTE: This was marked as *Backwards Compatibility Code*, but as of January 2021 this is still being used by upstream
        // Set the first element of the Uris array as Uri, this is needed several (mobile) clients.
        if self.atype == 1 {
            // Upstream always has an `uri` key/value
            type_data_json["uri"] = Value::Null;
            if let Some(uris) = type_data_json["uris"].as_array_mut()
                && !uris.is_empty()
            {
                // Fix uri match values first, they are only allowed to be a number or null
                // If it is a string, convert it to an int or null if that fails
                for uri in &mut *uris {
                    if uri["match"].is_string() {
                        let match_value = match uri["match"].as_str().unwrap_or_default().parse::<u8>() {
                            Ok(n) => json!(n),
                            _ => Value::Null,
                        };
                        uri["match"] = match_value;
                    }
                }
                type_data_json["uri"] = uris[0]["uri"].clone();
            }

            // Check if `passwordRevisionDate` is a valid date, else convert it
            if let Some(pw_revision) = type_data_json["passwordRevisionDate"].as_str() {
                type_data_json["passwordRevisionDate"] = json!(validate_and_format_date(pw_revision));
            }
        }

        // Fix secure note issues when data is invalid
        // This breaks at least the native mobile clients
        if self.atype == 2 {
            match type_data_json {
                Value::Object(ref t) if t.get("type").is_some_and(Value::is_number) => {}
                _ => {
                    type_data_json = json!({"type": 0});
                }
            }
        }

        // Fix invalid SSH Entries
        // This breaks at least the native mobile client if invalid
        // The only way to fix this is by setting type_data_json to `null`
        // Opening this ssh-key in the mobile client will probably crash the client, but you can edit, save and afterwards delete it
        if self.atype == 5
            && (type_data_json["keyFingerprint"].as_str().is_none_or(str::is_empty)
                || type_data_json["privateKey"].as_str().is_none_or(str::is_empty)
                || type_data_json["publicKey"].as_str().is_none_or(str::is_empty))
        {
            warn!("Error parsing ssh-key, mandatory fields are invalid for {}", self.uuid);
            type_data_json = Value::Null;
        }

        // There are three types of cipher response models in upstream
        // Bitwarden: "cipherMini", "cipher", and "cipherDetails" (in order
        // of increasing level of detail). vaultwarden currently only
        // supports the "cipherDetails" type, though it seems like the
        // Bitwarden clients will ignore extra fields.
        //
        // Ref: https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Api/Vault/Models/Response/CipherResponseModel.cs#L14
        let mut json_object = json!({
            "object": "cipherDetails",
            "id": self.uuid,
            "type": self.atype,
            "creationDate": format_date(&self.created_at),
            "revisionDate": format_date(&self.updated_at),
            "deletedDate": self.deleted_at.map_or(Value::Null, |d| Value::String(format_date(&d))),
            "reprompt": self.reprompt.filter(|r| *r == RepromptType::None as i32 || *r == RepromptType::Password as i32).unwrap_or(RepromptType::None as i32),
            "organizationId": self.organization_uuid,
            "key": self.key,
            "attachments": attachments_json,
            // We have UseTotp set to true by default within the Organization model.
            // This variable together with UsersGetPremium is used to show or hide the TOTP counter.
            "organizationUseTotp": true,

            // This field is specific to the cipherDetails type.
            "collectionIds": collection_ids,

            "name": self.name,
            "notes": self.notes,
            "fields": fields_json,

            "passwordHistory": password_history_json,

            // All Cipher types are included by default as null, but only the matching one will be populated
            "login": null,
            "secureNote": null,
            "card": null,
            "identity": null,
            "sshKey": null,
            "bankAccount": null,
            "driversLicense": null,
            "passport": null,
        });

        // These values are only needed for user/default syncs
        // Not during an organizational sync like `get_org_details`
        // Skip adding these fields in that case
        if let Some((folder_id, favorite, archived_at)) = user_state {
            json_object["folderId"] = json!(folder_id);
            json_object["favorite"] = json!(favorite);
            json_object["archivedDate"] = json!(archived_at.map_or(Value::Null, |d| Value::String(format_date(&d))));
            // These values are true by default, but can be false if the
            // cipher belongs to a collection or group where the org owner has enabled
            // the "Read Only" or "Hide Passwords" restrictions for the user.
            json_object["edit"] = json!(!read_only);
            json_object["viewPassword"] = json!(!hide_passwords);
            // The new key used by clients since v2025.6.0
            json_object["permissions"] = json!({
                "delete": !read_only,
                "restore": !read_only,
            });
        }

        let key = match self.atype {
            1 => "login",
            2 => "secureNote",
            3 => "card",
            4 => "identity",
            5 => "sshKey",
            6 => "bankAccount",
            7 => "driversLicense",
            8 => "passport",
            _ => err!(format!("Cipher {} has an invalid type {}", self.uuid, self.atype)),
        };

        json_object[key] = type_data_json;
        Ok(json_object)
    }

    pub fn user_uuids(&self) -> Vec<UserId> {
        self.user_uuid.iter().cloned().collect()
    }

    pub fn insert_query<'a>(&mut self, conn: &'a DbConn) -> Query<'a> {
        self.updated_at = Utc::now().naive_utc();

        conn.query(
            "INSERT INTO ciphers (uuid, created_at, updated_at, user_uuid, organization_uuid, key, atype, name,
                notes, fields, data, password_history, deleted_at, reprompt)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        )
        .bind(&self.uuid)
        .bind(self.created_at)
        .bind(self.updated_at)
        .bind(&self.user_uuid)
        .bind(&self.organization_uuid)
        .bind(&self.key)
        .bind(self.atype)
        .bind(&self.name)
        .bind(&self.notes)
        .bind(&self.fields)
        .bind(&self.data)
        .bind(&self.password_history)
        .bind(self.deleted_at)
        .bind(self.reprompt)
    }

    pub fn update_query<'a>(&mut self, conn: &'a DbConn) -> Query<'a> {
        self.updated_at = Utc::now().naive_utc();

        conn.query(
            "UPDATE ciphers
             SET updated_at = ?2, organization_uuid = ?3, key = ?4, atype = ?5, name = ?6,
                 notes = ?7, fields = ?8, data = ?9, password_history = ?10, deleted_at = ?11, reprompt = ?12
             WHERE uuid = ?1 AND user_uuid = ?13
             RETURNING uuid",
        )
        .bind(&self.uuid)
        .bind(self.updated_at)
        .bind(&self.organization_uuid)
        .bind(&self.key)
        .bind(self.atype)
        .bind(&self.name)
        .bind(&self.notes)
        .bind(&self.fields)
        .bind(&self.data)
        .bind(&self.password_history)
        .bind(self.deleted_at)
        .bind(self.reprompt)
        .bind(&self.user_uuid)
    }

    pub async fn insert(&mut self, conn: &DbConn) -> EmptyResult {
        let mut queries = Vec::with_capacity(2);
        if let Some(ref user_uuid) = self.user_uuid {
            queries.push(User::update_revision_query(user_uuid, conn));
        }
        queries.push(self.insert_query(conn));
        conn.batch(queries).await.map_res("Error saving cipher")
    }

    pub fn was_updated(result: &worker::D1Result) -> ApiResult<bool> {
        #[derive(Deserialize)]
        struct IdRow {
            #[allow(dead_code, reason = "Only row presence is checked")]
            uuid: CipherId,
        }
        Ok(first_row::<IdRow>(result).map_res("Error saving cipher")?.is_some())
    }

    pub async fn update(&mut self, conn: &DbConn) -> ApiResult<bool> {
        let mut queries = Vec::with_capacity(2);
        if let Some(ref user_uuid) = self.user_uuid {
            queries.push(User::update_revision_query(user_uuid, conn));
        }
        let update_idx = queries.len();
        queries.push(self.update_query(conn));
        let results = conn.batch_results(queries).await.map_res("Error saving cipher")?;
        Self::was_updated(&results[update_idx])
    }

    pub fn validate_cipher_data(cipher_data: &[CipherData]) -> EmptyResult {
        Self::validate_cipher_data_with_max_note_size(cipher_data, CONFIG._max_note_size())
    }

    fn validate_cipher_data_with_max_note_size(cipher_data: &[CipherData], max_note_size: usize) -> EmptyResult {
        let mut validation_errors = serde_json::Map::new();
        let max_note_size_msg =
            format!("The field Notes exceeds the maximum encrypted value length of {max_note_size} characters.");
        for (index, cipher) in cipher_data.iter().enumerate() {
            // Validate the note size and if it is exceeded return a warning
            if let Some(note) = &cipher.notes
                && note.len() > max_note_size
            {
                validation_errors
                    .insert(format!("Ciphers[{index}].Notes"), serde_json::to_value([&max_note_size_msg]).unwrap());
            }

            // Validate the password history if it contains `null` values and if so, return a warning
            if let Some(Value::Array(password_history)) = &cipher.password_history {
                for pwh in password_history {
                    if let Value::Object(pwo) = pwh
                        && pwo.get("password").is_some_and(|p| !p.is_string())
                    {
                        validation_errors.insert(
                            format!("Ciphers[{index}].PasswordHistory"),
                            serde_json::to_value([
                                "The password history contains a `null` value. Only strings are allowed.",
                            ])
                            .unwrap(),
                        );
                        break;
                    }
                }
            }
        }

        if !validation_errors.is_empty() {
            let err_json = json!({
                "message": "The model state is invalid.",
                "validationErrors": validation_errors,
                "object": "error"
            });
            err_json!(err_json, "Import validation errors")
        }

        Ok(())
    }

    pub fn save_with_user_state_queries<'a>(
        &mut self,
        is_new: bool,
        user_uuid: &UserId,
        folder_uuid: Option<&FolderId>,
        favorite: Option<bool>,
        archive: ArchiveUpdate,
        conn: &'a DbConn,
    ) -> Vec<Query<'a>> {
        let mut queries = Vec::with_capacity(5);
        queries.push(if is_new {
            self.insert_query(conn)
        } else {
            self.update_query(conn)
        });
        queries.extend(self.move_to_folder_queries(folder_uuid, user_uuid, conn));
        if let Some(status) = favorite {
            queries.push(Favorite::set_favorite_query(status, &self.uuid, user_uuid, conn));
        }
        match archive {
            ArchiveUpdate::Keep => {}
            ArchiveUpdate::Set(dt) => queries.push(Archive::save_query(user_uuid, &self.uuid, dt, conn)),
            ArchiveUpdate::Clear => queries.push(Archive::delete_by_cipher_query(user_uuid, &self.uuid, conn)),
        }
        queries
    }

    /// Saves the cipher along with its per-user folder, favorite, archive state, and a single
    /// user revision bump in one atomic D1 batch.
    pub async fn save_with_user_state(
        &mut self,
        is_new: bool,
        user_uuid: &UserId,
        folder_uuid: Option<&FolderId>,
        favorite: Option<bool>,
        archive: ArchiveUpdate,
        conn: &DbConn,
    ) -> EmptyResult {
        let mut queries = Vec::with_capacity(6);
        queries.push(User::update_revision_query(user_uuid, conn));
        let cipher_idx = queries.len();
        queries.extend(self.save_with_user_state_queries(is_new, user_uuid, folder_uuid, favorite, archive, conn));
        let results = conn.batch_results(queries).await.map_res("Error saving cipher")?;
        if !is_new && !Self::was_updated(&results[cipher_idx])? {
            err!("Cipher doesn't exist")
        }
        Ok(())
    }

    /// Builds chunked multi-row INSERT queries for bulk cipher imports (staying under D1's 100-param limit).
    pub fn insert_many_queries<'a>(
        entries: &[(Self, Option<FolderId>, bool, ArchiveUpdate)],
        user_uuid: &UserId,
        conn: &'a DbConn,
    ) -> Vec<Query<'a>> {
        let mut queries = Vec::new();
        // 14 params per cipher row -> 7 rows = 98 params <= 100
        for chunk in entries.chunks(7) {
            let values = vec!["(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"; chunk.len()].join(", ");
            let mut q = conn.query(format!(
                "INSERT INTO ciphers (uuid, created_at, updated_at, user_uuid, organization_uuid, key, atype, name,
                    notes, fields, data, password_history, deleted_at, reprompt)
                VALUES {values}"
            ));
            for (c, _, _, _) in chunk {
                q = q
                    .bind(&c.uuid)
                    .bind(c.created_at)
                    .bind(c.updated_at)
                    .bind(&c.user_uuid)
                    .bind(&c.organization_uuid)
                    .bind(&c.key)
                    .bind(c.atype)
                    .bind(&c.name)
                    .bind(&c.notes)
                    .bind(&c.fields)
                    .bind(&c.data)
                    .bind(&c.password_history)
                    .bind(c.deleted_at)
                    .bind(c.reprompt);
            }
            queries.push(q);
        }

        // Folder mappings: 2 params/row -> 45 rows = 90 params
        let folder_links: Vec<(&CipherId, &FolderId)> =
            entries.iter().filter_map(|(c, f, _, _)| f.as_ref().map(|fid| (&c.uuid, fid))).collect();
        for chunk in folder_links.chunks(45) {
            let values = vec!["(?, ?)"; chunk.len()].join(", ");
            let mut q = conn.query(format!(
                "INSERT INTO folders_ciphers (cipher_uuid, folder_uuid) VALUES {values} ON CONFLICT DO NOTHING"
            ));
            for (cid, fid) in chunk {
                q = q.bind(*cid).bind(*fid);
            }
            queries.push(q);
        }

        // Favorites: 2 params/row -> 45 rows = 90 params
        let fav_ids: Vec<&CipherId> = entries.iter().filter_map(|(c, _, fav, _)| fav.then_some(&c.uuid)).collect();
        for chunk in fav_ids.chunks(45) {
            let values = vec!["(?, ?)"; chunk.len()].join(", ");
            let mut q = conn.query(format!(
                "INSERT INTO favorites (user_uuid, cipher_uuid) VALUES {values} ON CONFLICT DO NOTHING"
            ));
            for cid in chunk {
                q = q.bind(user_uuid).bind(*cid);
            }
            queries.push(q);
        }

        // Archives: 3 params/row -> 30 rows = 90 params
        let archived: Vec<(&CipherId, NaiveDateTime)> = entries
            .iter()
            .filter_map(|(c, _, _, arch)| match arch {
                ArchiveUpdate::Set(dt) => Some((&c.uuid, *dt)),
                ArchiveUpdate::Keep | ArchiveUpdate::Clear => None,
            })
            .collect();
        for chunk in archived.chunks(30) {
            let values = vec!["(?, ?, ?)"; chunk.len()].join(", ");
            let mut q = conn.query(format!(
                "INSERT INTO archives (user_uuid, cipher_uuid, archived_at) VALUES {values}
                ON CONFLICT (user_uuid, cipher_uuid) DO UPDATE SET archived_at = excluded.archived_at"
            ));
            for (cid, dt) in chunk {
                q = q.bind(user_uuid).bind(*cid).bind(*dt);
            }
            queries.push(q);
        }

        queries
    }

    /// Builds chunked multi-row UPDATE queries for bulk cipher updates (e.g. account key rotation)
    /// without resurrecting concurrently deleted ciphers, staying within D1's 100-param limit.
    pub fn update_many_with_user_state_queries<'a>(
        entries: &mut [(Self, Option<FolderId>, Option<bool>, ArchiveUpdate)],
        user_uuid: &UserId,
        conn: &'a DbConn,
    ) -> Vec<Query<'a>> {
        if entries.is_empty() {
            return Vec::new();
        }
        let now = Utc::now().naive_utc();
        let mut queries = Vec::new();

        // 11 params per row + 2 fixed params (updated_at, user_uuid) -> 8 rows = 90 params <= 100
        for chunk in entries.chunks_mut(8) {
            let values = vec!["(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"; chunk.len()].join(", ");
            let mut q = conn.query(format!(
                "WITH v(uuid, organization_uuid, key, atype, name, notes, fields, data, password_history, deleted_at, reprompt)
                AS (VALUES {values})
                UPDATE ciphers
                SET updated_at = ?, organization_uuid = v.organization_uuid, key = v.key, atype = v.atype,
                    name = v.name, notes = v.notes, fields = v.fields, data = v.data,
                    password_history = v.password_history, deleted_at = v.deleted_at, reprompt = v.reprompt
                FROM v
                WHERE ciphers.uuid = v.uuid AND ciphers.user_uuid = ?"
            ));
            for (c, _, _, _) in chunk {
                c.updated_at = now;
                q = q
                    .bind(&c.uuid)
                    .bind(&c.organization_uuid)
                    .bind(&c.key)
                    .bind(c.atype)
                    .bind(&c.name)
                    .bind(&c.notes)
                    .bind(&c.fields)
                    .bind(&c.data)
                    .bind(&c.password_history)
                    .bind(c.deleted_at)
                    .bind(c.reprompt);
            }
            q = q.bind(now).bind(user_uuid);
            queries.push(q);
        }

        // Replace folder links for all rotated ciphers in chunked DELETE + multi-row INSERT
        for chunk in entries.chunks(MAX_IN_PARAMS) {
            let mut del = conn
                .query(format!(
                    "DELETE FROM folders_ciphers WHERE folder_uuid IN (SELECT uuid FROM folders WHERE user_uuid = ?) AND cipher_uuid IN ({})",
                    placeholders(chunk.len())
                ))
                .bind(user_uuid);
            for (c, _, _, _) in chunk {
                del = del.bind(&c.uuid);
            }
            queries.push(del);
        }
        let folder_links: Vec<(&CipherId, &FolderId)> =
            entries.iter().filter_map(|(c, f, _, _)| f.as_ref().map(|fid| (&c.uuid, fid))).collect();
        for chunk in folder_links.chunks(45) {
            let values = vec!["(?, ?)"; chunk.len()].join(", ");
            let mut q = conn.query(format!(
                "INSERT INTO folders_ciphers (cipher_uuid, folder_uuid) VALUES {values} ON CONFLICT DO NOTHING"
            ));
            for (cid, fid) in chunk {
                q = q.bind(*cid).bind(*fid);
            }
            queries.push(q);
        }

        // Favorites: chunked INSERT for true, chunked DELETE for false
        let fav_add: Vec<&CipherId> =
            entries.iter().filter_map(|(c, _, fav, _)| (*fav == Some(true)).then_some(&c.uuid)).collect();
        for chunk in fav_add.chunks(45) {
            let values = vec!["(?, ?)"; chunk.len()].join(", ");
            let mut q = conn.query(format!(
                "INSERT INTO favorites (user_uuid, cipher_uuid) VALUES {values} ON CONFLICT DO NOTHING"
            ));
            for cid in chunk {
                q = q.bind(user_uuid).bind(*cid);
            }
            queries.push(q);
        }
        let fav_del: Vec<&CipherId> =
            entries.iter().filter_map(|(c, _, fav, _)| (*fav == Some(false)).then_some(&c.uuid)).collect();
        for chunk in fav_del.chunks(MAX_IN_PARAMS) {
            let mut q = conn
                .query(format!(
                    "DELETE FROM favorites WHERE user_uuid = ? AND cipher_uuid IN ({})",
                    placeholders(chunk.len())
                ))
                .bind(user_uuid);
            for cid in chunk {
                q = q.bind(*cid);
            }
            queries.push(q);
        }

        // Archives: chunked upsert for Set, chunked DELETE for Clear, untouched for Keep
        let arch_set: Vec<(&CipherId, NaiveDateTime)> = entries
            .iter()
            .filter_map(|(c, _, _, arch)| match arch {
                ArchiveUpdate::Set(dt) => Some((&c.uuid, *dt)),
                ArchiveUpdate::Keep | ArchiveUpdate::Clear => None,
            })
            .collect();
        for chunk in arch_set.chunks(30) {
            let values = vec!["(?, ?, ?)"; chunk.len()].join(", ");
            let mut q = conn.query(format!(
                "INSERT INTO archives (user_uuid, cipher_uuid, archived_at) VALUES {values}
                ON CONFLICT (user_uuid, cipher_uuid) DO UPDATE SET archived_at = excluded.archived_at"
            ));
            for (cid, dt) in chunk {
                q = q.bind(user_uuid).bind(*cid).bind(*dt);
            }
            queries.push(q);
        }
        let arch_del: Vec<&CipherId> = entries
            .iter()
            .filter_map(|(c, _, _, arch)| matches!(arch, ArchiveUpdate::Clear).then_some(&c.uuid))
            .collect();
        for chunk in arch_del.chunks(MAX_IN_PARAMS) {
            let mut q = conn
                .query(format!(
                    "DELETE FROM archives WHERE user_uuid = ? AND cipher_uuid IN ({})",
                    placeholders(chunk.len())
                ))
                .bind(user_uuid);
            for cid in chunk {
                q = q.bind(*cid);
            }
            queries.push(q);
        }

        queries
    }

    /// Deletes all personal ciphers (`organization_uuid IS NULL`) and folders for a user in a single atomic D1 batch,
    /// then removes any stored R2 attachment blobs.
    pub async fn purge_personal_vault(user_uuid: &UserId, conn: &DbConn) -> EmptyResult {
        let capture_r2 = storage::is_configured();
        let mut queries = Vec::with_capacity(9);
        if capture_r2 {
            queries.push(Attachment::find_keys_by_personal_user_query(user_uuid, conn));
        }
        queries.extend([
            conn.query(
                "DELETE FROM folders_ciphers WHERE folder_uuid IN (SELECT uuid FROM folders WHERE user_uuid = ?) OR cipher_uuid IN (SELECT uuid FROM ciphers WHERE user_uuid = ? AND organization_uuid IS NULL)",
            )
            .bind(user_uuid)
            .bind(user_uuid),
            conn.query(
                "DELETE FROM ciphers_collections WHERE cipher_uuid IN (SELECT uuid FROM ciphers WHERE user_uuid = ? AND organization_uuid IS NULL)",
            )
            .bind(user_uuid),
            conn.query(
                "DELETE FROM attachments WHERE cipher_uuid IN (SELECT uuid FROM ciphers WHERE user_uuid = ? AND organization_uuid IS NULL)",
            )
            .bind(user_uuid),
            conn.query(
                "DELETE FROM favorites WHERE cipher_uuid IN (SELECT uuid FROM ciphers WHERE user_uuid = ? AND organization_uuid IS NULL)",
            )
            .bind(user_uuid),
            conn.query(
                "DELETE FROM archives WHERE cipher_uuid IN (SELECT uuid FROM ciphers WHERE user_uuid = ? AND organization_uuid IS NULL)",
            )
            .bind(user_uuid),
            conn.query("DELETE FROM ciphers WHERE user_uuid = ? AND organization_uuid IS NULL").bind(user_uuid),
            conn.query("DELETE FROM folders WHERE user_uuid = ?").bind(user_uuid),
            User::update_revision_query(user_uuid, conn),
        ]);
        let results = conn.batch_results(queries).await.map_res("Error purging personal vault")?;
        if capture_r2 {
            let keys = Attachment::keys_from_result(&results[0])?;
            if let Err(e) = storage::delete_keys(&keys).await {
                warn!("Error deleting R2 attachments after vault purge: {e:?}");
            }
        }
        Ok(())
    }

    pub async fn delete(&self, conn: &DbConn) -> EmptyResult {
        // Upstream deletes the cipher's folder, collection, attachment and favorite rows first.
        let capture_r2 = storage::is_configured();
        let mut queries = Vec::with_capacity(8);
        if capture_r2 {
            if let Some(ref user_uuid) = self.user_uuid {
                queries.push(Attachment::find_keys_by_cipher_for_user_query(&self.uuid, user_uuid, conn));
            } else {
                queries.push(Attachment::find_keys_by_cipher_query(&self.uuid, conn));
            }
        }
        if let Some(ref user_uuid) = self.user_uuid {
            queries.push(User::update_revision_query(user_uuid, conn));
            queries.extend([
                conn.query(
                    "DELETE FROM folders_ciphers WHERE cipher_uuid = ?1 AND EXISTS (SELECT 1 FROM ciphers WHERE uuid = ?1 AND user_uuid = ?2)",
                )
                .bind(&self.uuid)
                .bind(user_uuid),
                conn.query(
                    "DELETE FROM ciphers_collections WHERE cipher_uuid = ?1 AND EXISTS (SELECT 1 FROM ciphers WHERE uuid = ?1 AND user_uuid = ?2)",
                )
                .bind(&self.uuid)
                .bind(user_uuid),
                conn.query(
                    "DELETE FROM attachments WHERE cipher_uuid = ?1 AND EXISTS (SELECT 1 FROM ciphers WHERE uuid = ?1 AND user_uuid = ?2)",
                )
                .bind(&self.uuid)
                .bind(user_uuid),
                conn.query(
                    "DELETE FROM favorites WHERE user_uuid = ?2 AND cipher_uuid = ?1 AND EXISTS (SELECT 1 FROM ciphers WHERE uuid = ?1 AND user_uuid = ?2)",
                )
                .bind(&self.uuid)
                .bind(user_uuid),
                conn.query(
                    "DELETE FROM archives WHERE user_uuid = ?2 AND cipher_uuid = ?1 AND EXISTS (SELECT 1 FROM ciphers WHERE uuid = ?1 AND user_uuid = ?2)",
                )
                .bind(&self.uuid)
                .bind(user_uuid),
                conn.query("DELETE FROM ciphers WHERE uuid = ?1 AND user_uuid = ?2").bind(&self.uuid).bind(user_uuid),
            ]);
        } else {
            queries.extend([
                conn.query("DELETE FROM folders_ciphers WHERE cipher_uuid = ?").bind(&self.uuid),
                conn.query("DELETE FROM ciphers_collections WHERE cipher_uuid = ?").bind(&self.uuid),
                conn.query("DELETE FROM attachments WHERE cipher_uuid = ?").bind(&self.uuid),
                conn.query("DELETE FROM favorites WHERE cipher_uuid = ?").bind(&self.uuid),
                conn.query("DELETE FROM archives WHERE cipher_uuid = ?").bind(&self.uuid),
                conn.query("DELETE FROM ciphers WHERE uuid = ?").bind(&self.uuid),
            ]);
        }
        let results = conn.batch_results(queries).await.map_res("Error deleting cipher")?;
        if capture_r2 {
            let keys = Attachment::keys_from_result(&results[0])?;
            if let Err(e) = storage::delete_keys(&keys).await {
                warn!("Error deleting R2 attachments for cipher {}: {e:?}", self.uuid);
            }
        }
        Ok(())
    }

    /// Purge all ciphers that are old enough to be auto-deleted, in bounded batches so a large
    /// backlog drains across hourly cron ticks instead of exhausting D1/R2/CPU quotas.
    pub async fn purge_trash(conn: &DbConn) {
        const PURGE_BATCH_SIZE: usize = MAX_IN_PARAMS;
        const MAX_PURGE_BATCHES: usize = 5;

        #[derive(Deserialize)]
        struct CandidateRow {
            uuid: CipherId,
        }
        #[derive(Deserialize)]
        struct PurgedCipherRow {
            #[allow(dead_code, reason = "Only user_uuid is needed to bump revisions")]
            uuid: CipherId,
            user_uuid: Option<UserId>,
        }

        let Some(auto_delete_days) = crate::config::trash_auto_delete_days_for_scheduled() else {
            debug!("trash_auto_delete_days is not configured or set to 0, skipping");
            return;
        };

        let now = Utc::now().naive_utc();
        let Some(dt) = trash_purge_cutoff(now, auto_delete_days) else {
            error!("Unable to calculate trash purge date!");
            return;
        };

        let capture_r2 = storage::is_configured();
        let mut user_ids: HashSet<UserId> = HashSet::new();
        let mut r2_keys: Vec<String> = Vec::new();

        for _ in 0..MAX_PURGE_BATCHES {
            let candidates: Vec<CandidateRow> = match conn
                .query("SELECT uuid FROM ciphers WHERE deleted_at IS NOT NULL AND deleted_at < ?1 LIMIT ?2")
                .bind(dt)
                .bind(i32::try_from(PURGE_BATCH_SIZE).unwrap_or(90))
                .all()
                .await
            {
                Ok(rows) => rows,
                Err(e) => {
                    error!("Error finding trashed ciphers to purge: {e:?}");
                    break;
                }
            };
            if candidates.is_empty() {
                break;
            }

            let candidate_ids: Vec<CipherId> = candidates.into_iter().map(|r| r.uuid).collect();
            let ph = placeholders(candidate_ids.len());
            let mut queries = Vec::with_capacity(usize::from(capture_r2) + 6);

            let bind_dt_and_ids = |sql: String| {
                let mut q = conn.query(sql).bind(dt);
                for id in &candidate_ids {
                    q = q.bind(id);
                }
                q
            };

            if capture_r2 {
                queries.push(bind_dt_and_ids(format!(
                    "SELECT attachments.cipher_uuid, attachments.id FROM attachments
                     INNER JOIN ciphers ON ciphers.uuid = attachments.cipher_uuid
                     WHERE ciphers.deleted_at IS NOT NULL AND ciphers.deleted_at < ?
                       AND attachments.cipher_uuid IN ({ph})"
                )));
            }
            for table in ["folders_ciphers", "ciphers_collections", "attachments", "favorites", "archives"] {
                queries.push(bind_dt_and_ids(format!(
                    "DELETE FROM {table} WHERE cipher_uuid IN (
                        SELECT uuid FROM ciphers WHERE deleted_at IS NOT NULL AND deleted_at < ? AND uuid IN ({ph})
                    )"
                )));
            }
            queries.push(bind_dt_and_ids(format!(
                "DELETE FROM ciphers WHERE deleted_at IS NOT NULL AND deleted_at < ? AND uuid IN ({ph})
                 RETURNING uuid, user_uuid"
            )));

            let results = match conn.batch_results(queries).await {
                Ok(results) => results,
                Err(e) => {
                    error!("Error purging trashed ciphers: {e:?}");
                    break;
                }
            };

            let purged: Vec<PurgedCipherRow> = match results.last().map(rows).transpose() {
                Ok(Some(rows)) => rows,
                Ok(None) => Vec::new(),
                Err(e) => {
                    error!("Error reading purged cipher rows: {e:?}");
                    Vec::new()
                }
            };
            user_ids.extend(purged.into_iter().filter_map(|r| r.user_uuid));

            if capture_r2 {
                match Attachment::keys_from_result(&results[0]) {
                    Ok(keys) => r2_keys.extend(keys),
                    Err(e) => warn!("Error reading R2 attachment keys after trash purge: {e:?}"),
                }
            }

            if candidate_ids.len() < PURGE_BATCH_SIZE {
                break;
            }
        }

        if !user_ids.is_empty() {
            let rev_now = Utc::now().naive_utc();
            let user_list: Vec<UserId> = user_ids.into_iter().collect();
            let mut rev_queries = Vec::new();
            for chunk in user_list.chunks(MAX_IN_PARAMS) {
                let mut q = conn
                    .query(format!(
                        "UPDATE users
                         SET updated_at = CASE WHEN updated_at < ? THEN ? ELSE updated_at END
                         WHERE uuid IN ({})",
                        placeholders(chunk.len())
                    ))
                    .bind(rev_now)
                    .bind(rev_now);
                for uid in chunk {
                    q = q.bind(uid);
                }
                rev_queries.push(q);
            }
            if let Err(e) = conn.batch(rev_queries).await {
                warn!("Error updating user revisions after trash purge: {e:?}");
            }
        }

        if capture_r2
            && !r2_keys.is_empty()
            && let Err(e) = storage::delete_keys(&r2_keys).await
        {
            warn!("Error deleting R2 attachments after trash purge: {e:?}");
        }
    }

    pub fn move_to_folder_queries<'a>(
        &self,
        folder_uuid: Option<&FolderId>,
        user_uuid: &UserId,
        conn: &'a DbConn,
    ) -> Vec<Query<'a>> {
        match folder_uuid {
            None => vec![
                conn.query(
                    "DELETE FROM folders_ciphers WHERE cipher_uuid = ? AND folder_uuid IN (SELECT uuid FROM folders WHERE user_uuid = ?)",
                )
                .bind(&self.uuid)
                .bind(user_uuid),
            ],
            Some(new_folder) => vec![
                conn.query(
                    "DELETE FROM folders_ciphers WHERE cipher_uuid = ? AND folder_uuid != ? AND folder_uuid IN (SELECT uuid FROM folders WHERE user_uuid = ?)",
                )
                .bind(&self.uuid)
                .bind(new_folder)
                .bind(user_uuid),
                conn.query(
                    "INSERT INTO folders_ciphers (cipher_uuid, folder_uuid)
                     SELECT ?1, ?2
                     WHERE EXISTS (SELECT 1 FROM ciphers WHERE uuid = ?1 AND user_uuid = ?3)
                       AND EXISTS (SELECT 1 FROM folders WHERE uuid = ?2 AND user_uuid = ?3)
                     ON CONFLICT DO NOTHING",
                )
                .bind(&self.uuid)
                .bind(new_folder)
                .bind(user_uuid),
            ],
        }
    }

    pub async fn update_folder_and_favorite(
        &self,
        folder_uuid: Option<&FolderId>,
        favorite: bool,
        user_uuid: &UserId,
        conn: &DbConn,
    ) -> EmptyResult {
        let mut queries = Vec::with_capacity(4);
        queries.push(User::update_revision_query(user_uuid, conn));
        queries.extend(self.move_to_folder_queries(folder_uuid, user_uuid, conn));
        queries.push(Favorite::set_favorite_query(favorite, &self.uuid, user_uuid, conn));
        conn.batch(queries).await.map_res("Error updating cipher")
    }

    pub async fn move_many_to_folder(
        cipher_uuids: &[CipherId],
        folder_uuid: Option<&FolderId>,
        user_uuid: &UserId,
        conn: &DbConn,
    ) -> EmptyResult {
        if cipher_uuids.is_empty() {
            return Ok(());
        }
        let mut queries = Vec::new();
        queries.push(User::update_revision_query(user_uuid, conn));
        for chunk in cipher_uuids.chunks(MAX_IN_PARAMS) {
            let mut del = conn
                .query(format!(
                    "DELETE FROM folders_ciphers WHERE folder_uuid IN (SELECT uuid FROM folders WHERE user_uuid = ?) AND cipher_uuid IN ({})",
                    placeholders(chunk.len())
                ))
                .bind(user_uuid);
            for uuid in chunk {
                del = del.bind(uuid);
            }
            queries.push(del);

            if let Some(new_folder) = folder_uuid {
                // Uses 2 + chunk.len() parameters (<= 92 <= 100 D1 limit) and enforces ownership
                // of both the ciphers and the destination folder in SQL.
                let mut ins = conn
                    .query(format!(
                        "INSERT INTO folders_ciphers (cipher_uuid, folder_uuid)
                         SELECT uuid, ?1 FROM ciphers
                         WHERE user_uuid = ?2 AND uuid IN ({})
                           AND EXISTS (SELECT 1 FROM folders WHERE uuid = ?1 AND user_uuid = ?2)
                         ON CONFLICT DO NOTHING",
                        placeholders(chunk.len())
                    ))
                    .bind(new_folder)
                    .bind(user_uuid);
                for uuid in chunk {
                    ins = ins.bind(uuid);
                }
                queries.push(ins);
            }
        }
        conn.batch(queries).await.map_res("Error moving ciphers")
    }

    pub async fn soft_delete_many(
        cipher_uuids: &[CipherId],
        deleted_at: NaiveDateTime,
        user_uuid: &UserId,
        conn: &DbConn,
    ) -> EmptyResult {
        if cipher_uuids.is_empty() {
            return Ok(());
        }
        let mut queries = vec![User::update_revision_query(user_uuid, conn)];
        for chunk in cipher_uuids.chunks(MAX_IN_PARAMS) {
            let mut q = conn
                .query(format!(
                    "UPDATE ciphers SET deleted_at = ?, updated_at = ? WHERE user_uuid = ? AND uuid IN ({})",
                    placeholders(chunk.len())
                ))
                .bind(deleted_at)
                .bind(deleted_at)
                .bind(user_uuid);
            for uuid in chunk {
                q = q.bind(uuid);
            }
            queries.push(q);
        }
        conn.batch(queries).await.map_res("Error soft-deleting ciphers")
    }

    pub async fn hard_delete_many(cipher_uuids: &[CipherId], user_uuid: &UserId, conn: &DbConn) -> EmptyResult {
        if cipher_uuids.is_empty() {
            return Ok(());
        }
        let capture_r2 = storage::is_configured();
        let mut queries = Vec::new();
        let key_query_count = if capture_r2 {
            let key_queries = Attachment::find_keys_by_ciphers_for_user_queries(cipher_uuids, user_uuid, conn);
            let count = key_queries.len();
            queries.extend(key_queries);
            count
        } else {
            0
        };
        queries.push(User::update_revision_query(user_uuid, conn));
        for chunk in cipher_uuids.chunks(MAX_IN_PARAMS) {
            let ph = placeholders(chunk.len());
            for sql in [
                format!(
                    "DELETE FROM folders_ciphers WHERE cipher_uuid IN (SELECT uuid FROM ciphers WHERE user_uuid = ? AND uuid IN ({ph}))"
                ),
                format!(
                    "DELETE FROM ciphers_collections WHERE cipher_uuid IN (SELECT uuid FROM ciphers WHERE user_uuid = ? AND uuid IN ({ph}))"
                ),
                format!(
                    "DELETE FROM attachments WHERE cipher_uuid IN (SELECT uuid FROM ciphers WHERE user_uuid = ? AND uuid IN ({ph}))"
                ),
            ] {
                let mut q = conn.query(sql).bind(user_uuid);
                for uuid in chunk {
                    q = q.bind(uuid);
                }
                queries.push(q);
            }
            for sql in [
                format!(
                    "DELETE FROM favorites WHERE user_uuid = ? AND cipher_uuid IN (SELECT uuid FROM ciphers WHERE user_uuid = ? AND uuid IN ({ph}))"
                ),
                format!(
                    "DELETE FROM archives WHERE user_uuid = ? AND cipher_uuid IN (SELECT uuid FROM ciphers WHERE user_uuid = ? AND uuid IN ({ph}))"
                ),
            ] {
                let mut q = conn.query(sql).bind(user_uuid).bind(user_uuid);
                for uuid in chunk {
                    q = q.bind(uuid);
                }
                queries.push(q);
            }
            let mut del_ciphers =
                conn.query(format!("DELETE FROM ciphers WHERE user_uuid = ? AND uuid IN ({ph})")).bind(user_uuid);
            for uuid in chunk {
                del_ciphers = del_ciphers.bind(uuid);
            }
            queries.push(del_ciphers);
        }
        let results = conn.batch_results(queries).await.map_res("Error deleting ciphers")?;
        if capture_r2 {
            let mut keys = Vec::new();
            for res in &results[..key_query_count] {
                keys.extend(Attachment::keys_from_result(res)?);
            }
            if let Err(e) = storage::delete_keys(&keys).await {
                warn!("Error deleting R2 attachments after bulk cipher delete: {e:?}");
            }
        }
        Ok(())
    }

    pub async fn restore_many(
        cipher_uuids: &[CipherId],
        updated_at: NaiveDateTime,
        user_uuid: &UserId,
        conn: &DbConn,
    ) -> EmptyResult {
        if cipher_uuids.is_empty() {
            return Ok(());
        }
        let mut queries = vec![User::update_revision_query(user_uuid, conn)];
        for chunk in cipher_uuids.chunks(MAX_IN_PARAMS) {
            let mut q = conn
                .query(format!(
                    "UPDATE ciphers SET deleted_at = NULL, updated_at = ? WHERE user_uuid = ? AND uuid IN ({})",
                    placeholders(chunk.len())
                ))
                .bind(updated_at)
                .bind(user_uuid);
            for uuid in chunk {
                q = q.bind(uuid);
            }
            queries.push(q);
        }
        conn.batch(queries).await.map_res("Error restoring ciphers")
    }

    pub async fn archive_many(
        cipher_uuids: &[CipherId],
        archived_at: NaiveDateTime,
        user_uuid: &UserId,
        conn: &DbConn,
    ) -> EmptyResult {
        if cipher_uuids.is_empty() {
            return Ok(());
        }
        let mut queries = vec![User::update_revision_query(user_uuid, conn)];
        for chunk in cipher_uuids.chunks(MAX_IN_PARAMS) {
            let mut q = conn
                .query(format!(
                    "INSERT INTO archives (user_uuid, cipher_uuid, archived_at)
                     SELECT ?1, uuid, ?2 FROM ciphers
                     WHERE user_uuid = ?1 AND uuid IN ({})
                     ON CONFLICT (user_uuid, cipher_uuid) DO UPDATE SET archived_at = excluded.archived_at",
                    placeholders(chunk.len())
                ))
                .bind(user_uuid)
                .bind(archived_at);
            for uuid in chunk {
                q = q.bind(uuid);
            }
            queries.push(q);
        }
        conn.batch(queries).await.map_res("Error archiving ciphers")
    }

    pub async fn unarchive_many(cipher_uuids: &[CipherId], user_uuid: &UserId, conn: &DbConn) -> EmptyResult {
        if cipher_uuids.is_empty() {
            return Ok(());
        }
        let mut queries = vec![User::update_revision_query(user_uuid, conn)];
        for chunk in cipher_uuids.chunks(MAX_IN_PARAMS) {
            let mut q = conn
                .query(format!(
                    "DELETE FROM archives WHERE user_uuid = ? AND cipher_uuid IN ({})",
                    placeholders(chunk.len())
                ))
                .bind(user_uuid);
            for uuid in chunk {
                q = q.bind(uuid);
            }
            queries.push(q);
        }
        conn.batch(queries).await.map_res("Error unarchiving ciphers")
    }

    /// Returns whether this cipher is directly owned by the user.
    pub fn is_owned_by_user(&self, user_uuid: &UserId) -> bool {
        self.user_uuid.is_some() && self.user_uuid.as_ref().unwrap() == user_uuid
    }

    /// Returns the user's access restrictions to this cipher. A return value
    /// of None means that this cipher does not belong to the user, and is
    /// not in any collection the user has access to. Otherwise, the user has
    /// access to this cipher, and Some(read_only, hide_passwords, manage) represents
    /// the access restrictions.
    pub fn get_access_restrictions(&self, user_uuid: &UserId) -> Option<(bool, bool, bool)> {
        // Check whether this cipher is directly owned by the user. If so, there are no
        // access restrictions. Access through organizations is not ported yet.
        self.is_owned_by_user(user_uuid).then_some((false, false, true))
    }

    pub fn is_write_accessible_to_user(&self, user_uuid: &UserId) -> bool {
        match self.get_access_restrictions(user_uuid) {
            Some((read_only, _hide_passwords, manage)) => !read_only || manage,
            None => false,
        }
    }

    pub fn is_accessible_to_user(&self, user_uuid: &UserId) -> bool {
        self.get_access_restrictions(user_uuid).is_some()
    }

    pub async fn set_archived_at(&self, archived_at: NaiveDateTime, user_uuid: &UserId, conn: &DbConn) -> EmptyResult {
        Archive::save(user_uuid, &self.uuid, archived_at, conn).await
    }

    pub async fn unarchive(&self, user_uuid: &UserId, conn: &DbConn) -> EmptyResult {
        Archive::delete_by_cipher(user_uuid, &self.uuid, conn).await
    }

    /// Loads per-user folder, favorite, archive, and attachment state for a single cipher in one D1 round trip.
    async fn load_user_state(
        &self,
        user_uuid: &UserId,
        conn: &DbConn,
    ) -> ApiResult<(Option<FolderId>, bool, Option<NaiveDateTime>, Vec<Attachment>)> {
        #[derive(Deserialize)]
        struct FolderRow {
            folder_uuid: FolderId,
        }
        #[derive(Deserialize)]
        struct FavRow {}
        #[derive(Deserialize)]
        struct ArchRow {
            #[serde(deserialize_with = "sqlite::datetime")]
            archived_at: NaiveDateTime,
        }

        let results = conn
            .batch_results(vec![
                conn.query(
                    "SELECT folders_ciphers.folder_uuid FROM folders_ciphers
                    INNER JOIN folders ON folders.uuid = folders_ciphers.folder_uuid
                    WHERE folders.user_uuid = ? AND folders_ciphers.cipher_uuid = ?",
                )
                .bind(user_uuid)
                .bind(&self.uuid),
                conn.query("SELECT cipher_uuid FROM favorites WHERE cipher_uuid = ? AND user_uuid = ?")
                    .bind(&self.uuid)
                    .bind(user_uuid),
                conn.query("SELECT archived_at FROM archives WHERE cipher_uuid = ? AND user_uuid = ?")
                    .bind(&self.uuid)
                    .bind(user_uuid),
                Attachment::find_by_cipher_query(&self.uuid, conn),
            ])
            .await
            .map_res("Error loading cipher state")?;

        let folder_id = first_row::<FolderRow>(&results[0])?.map(|r| r.folder_uuid);
        let is_favorite = first_row::<FavRow>(&results[1])?.is_some();
        let archived_at = first_row::<ArchRow>(&results[2])?.map(|r| r.archived_at);
        let attachments = rows::<Attachment>(&results[3])?;
        Ok((folder_id, is_favorite, archived_at, attachments))
    }

    pub async fn find_by_uuid(uuid: &CipherId, conn: &DbConn) -> Option<Self> {
        conn.query("SELECT * FROM ciphers WHERE uuid = ?").bind(uuid).first().await.ok().flatten()
    }

    pub async fn find_by_uuids(uuids: &[CipherId], conn: &DbConn) -> ApiResult<Vec<Self>> {
        if uuids.is_empty() {
            return Ok(Vec::new());
        }
        let queries = uuids
            .chunks(MAX_IN_PARAMS)
            .map(|chunk| {
                let mut q = conn.query(format!("SELECT * FROM ciphers WHERE uuid IN ({})", placeholders(chunk.len())));
                for uuid in chunk {
                    q = q.bind(uuid);
                }
                q
            })
            .collect();
        let results = conn.batch_results(queries).await.map_res("Error loading ciphers")?;
        let mut ciphers = Vec::with_capacity(uuids.len());
        for res in &results {
            ciphers.extend(rows::<Self>(res)?);
        }
        Ok(ciphers)
    }

    pub fn find_owned_by_user_query<'a>(user_uuid: &UserId, conn: &'a DbConn) -> Query<'a> {
        conn.query("SELECT * FROM ciphers WHERE user_uuid = ? AND organization_uuid IS NULL").bind(user_uuid)
    }

    pub fn counts_owned_by_user_query(conn: &DbConn) -> Query<'_> {
        conn.query(
            "SELECT user_uuid, COUNT(*) AS count FROM ciphers WHERE user_uuid IS NOT NULL AND organization_uuid IS NULL GROUP BY user_uuid",
        )
    }

    pub fn counts_map_from_result(result: &worker::D1Result) -> ApiResult<HashMap<UserId, i64>> {
        #[derive(Deserialize)]
        struct CountRow {
            user_uuid: UserId,
            count: i64,
        }
        Ok(rows::<CountRow>(result)?.into_iter().map(|r| (r.user_uuid, r.count)).collect())
    }

    pub fn find_by_user_visible_query<'a>(user_uuid: &UserId, conn: &'a DbConn) -> Query<'a> {
        conn.query("SELECT * FROM ciphers WHERE user_uuid = ?").bind(user_uuid)
    }

    // Find all ciphers accessible or visible to the specified user.
    //
    // "Accessible" means the user has read access to the cipher, either via
    // direct ownership, collection or via group access. Only direct ownership
    // is ported yet.
    pub async fn find_by_user(user_uuid: &UserId, cipher_uuids: &[CipherId], conn: &DbConn) -> ApiResult<Vec<Self>> {
        if cipher_uuids.is_empty() {
            return Self::find_by_user_visible_query(user_uuid, conn).all().await.map_res("Error loading ciphers");
        }

        let queries = cipher_uuids
            .chunks(MAX_IN_PARAMS)
            .map(|chunk| {
                let mut query = String::from("SELECT * FROM ciphers WHERE user_uuid = ?");
                write!(query, " AND uuid IN ({})", placeholders(chunk.len())).unwrap();
                let mut q = conn.query(query).bind(user_uuid);
                for uuid in chunk {
                    q = q.bind(uuid);
                }
                q
            })
            .collect();
        let results = conn.batch_results(queries).await.map_res("Error loading ciphers")?;
        let mut ciphers = Vec::with_capacity(cipher_uuids.len());
        for res in &results {
            ciphers.extend(rows::<Self>(res)?);
        }
        Ok(ciphers)
    }

    pub async fn find_by_user_and_ciphers(
        user_uuid: &UserId,
        cipher_uuids: &[CipherId],
        conn: &DbConn,
    ) -> ApiResult<Vec<Self>> {
        if cipher_uuids.is_empty() {
            return Ok(Vec::new());
        }
        Self::find_by_user(user_uuid, cipher_uuids, conn).await
    }

    #[expect(clippy::unused_self, reason = "Collections are not ported yet")]
    pub fn get_admin_collections(&self) -> Vec<CollectionId> {
        Vec::new()
    }
}

#[derive(Clone, Debug, AsRef, Deref, Display, From, Hash, PartialEq, Eq, Serialize, Deserialize)]
pub struct CipherId(String);

id_to_sql!(CipherId);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_cipher_data_rejects_null_password_history() {
        let data: Vec<CipherData> = serde_json::from_value(json!([{
            "type": 1,
            "name": "2.login",
            "encryptedFor": "user-1",
            "login": {},
            "passwordHistory": [{ "password": null, "lastUsedDate": "2026-01-01T00:00:00Z" }]
        }]))
        .unwrap();
        let err = Cipher::validate_cipher_data_with_max_note_size(&data, 10_000).unwrap_err();
        let body: Value = serde_json::from_str(&err.to_string()).unwrap();
        assert_eq!(body["object"], "error");
        assert!(body["validationErrors"]["Ciphers[0].PasswordHistory"].is_array());
    }

    #[test]
    fn cipher_to_json_login_shape() {
        let dt = chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap().naive_utc();
        let user_id = UserId::from("user-1");
        let cipher = Cipher {
            uuid: CipherId("cipher-1".to_owned()),
            created_at: dt,
            updated_at: dt,
            user_uuid: Some(user_id.clone()),
            organization_uuid: None,
            key: None,
            atype: 1,
            name: "2.name".to_owned(),
            notes: Some("2.notes".to_owned()),
            fields: Some(r#"[{"Name":"2.f","Value":"2.v","Type":"0"}]"#.to_owned()),
            data: r#"{"Username":"2.u","Password":"2.p","Uris":[{"Uri":"2.url","Match":"1"}]}"#.to_owned(),
            password_history: Some(r#"[{"Password":"2.old","LastUsedDate":"2023-11-14T22:13:20Z"}]"#.to_owned()),
            deleted_at: None,
            reprompt: Some(0),
        };

        let json = cipher
            .to_json_with_state(
                &user_id,
                &CipherSyncType::User,
                Some((Some(FolderId::from("folder-1".to_owned())), true, Some(dt))),
                &[],
                &Value::Null,
            )
            .unwrap();

        assert_eq!(json["object"], "cipherDetails");
        assert_eq!(json["id"], "cipher-1");
        assert_eq!(json["folderId"], "folder-1");
        assert_eq!(json["favorite"], true);
        assert_eq!(json["archivedDate"], "2023-11-14T22:13:20.000000Z");
        assert_eq!(json["edit"], true);
        assert_eq!(json["permissions"]["delete"], true);
        assert_eq!(json["login"]["uri"], "2.url");
        assert_eq!(json["login"]["uris"][0]["match"], 1);
        assert_eq!(json["fields"][0]["type"], 0);
        assert_eq!(json["passwordHistory"][0]["lastUsedDate"], "2023-11-14T22:13:20.000000Z");
        assert!(json["secureNote"].is_null());
    }

    #[test]
    fn trash_purge_cutoff_computes_expected_threshold() {
        let now = chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap().naive_utc();
        assert_eq!(trash_purge_cutoff(now, 0), None);
        assert_eq!(trash_purge_cutoff(now, 1), Some(now - TimeDelta::days(1)));
        assert_eq!(trash_purge_cutoff(now, 30), Some(now - TimeDelta::days(30)));
        assert_eq!(trash_purge_cutoff(now, u16::MAX), Some(now - TimeDelta::days(i64::from(u16::MAX))));
    }
}

fn trash_purge_cutoff(now: NaiveDateTime, auto_delete_days: u16) -> Option<NaiveDateTime> {
    if auto_delete_days == 0 {
        return None;
    }
    TimeDelta::try_days(i64::from(auto_delete_days)).and_then(|days| now.checked_sub_signed(days))
}
