use std::{borrow::Cow, fmt::Write};

use chrono::{NaiveDateTime, Utc};
use derive_more::{AsRef, Deref, Display, From};
use serde_json::Value;

use crate::{
    api::{
        EmptyResult,
        core::{CipherSyncData, CipherSyncType},
    },
    db::{DbConn, id_to_sql, placeholders, sqlite},
    error::MapResult,
    util::LowerCase,
};

use super::{Archive, CollectionId, Favorite, FolderCipher, FolderId, User, UserId};

// Organizations, collections and attachments are not ported yet. Every cipher here is owned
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
        _host: &str,
        user_uuid: &UserId,
        cipher_sync_data: Option<&CipherSyncData>,
        sync_type: CipherSyncType,
        conn: &DbConn,
    ) -> Result<Value, crate::Error> {
        use crate::util::{format_date, validate_and_format_date};

        // Attachments are not ported yet
        let attachments_json: Value = Value::Null;

        // We don't need these values at all for Organizational syncs
        // Skip any other database calls if this is the case and just return false.
        let (read_only, hide_passwords, _) = if sync_type == CipherSyncType::User {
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

        let collection_ids = if let Some(cipher_sync_data) = cipher_sync_data {
            if let Some(cipher_collections) = cipher_sync_data.cipher_collections.get(&self.uuid) {
                Cow::from(cipher_collections)
            } else {
                Cow::from(Vec::new())
            }
        } else {
            Cow::from(self.get_admin_collections())
        };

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
        if sync_type == CipherSyncType::User {
            json_object["folderId"] = json!(if let Some(cipher_sync_data) = cipher_sync_data {
                cipher_sync_data.cipher_folders.get(&self.uuid).cloned()
            } else {
                self.get_folder_uuid(user_uuid, conn).await
            });
            json_object["favorite"] = json!(if let Some(cipher_sync_data) = cipher_sync_data {
                cipher_sync_data.cipher_favorites.contains(&self.uuid)
            } else {
                self.is_favorite(user_uuid, conn).await
            });
            json_object["archivedDate"] = json!(if let Some(cipher_sync_data) = cipher_sync_data {
                cipher_sync_data.cipher_archives.get(&self.uuid).map_or(Value::Null, |d| Value::String(format_date(d)))
            } else {
                self.get_archived_at(user_uuid, conn).await.map_or(Value::Null, |d| Value::String(format_date(&d)))
            });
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

    pub async fn update_users_revision(&self, conn: &DbConn) -> Vec<UserId> {
        let mut user_uuids = Vec::new();
        if let Some(ref user_uuid) = self.user_uuid {
            User::update_uuid_revision(user_uuid, conn).await;
            user_uuids.push(user_uuid.clone());
        }
        user_uuids
    }

    pub async fn save(&mut self, conn: &DbConn) -> EmptyResult {
        self.update_users_revision(conn).await;
        self.updated_at = Utc::now().naive_utc();

        conn.query(
            "INSERT INTO ciphers (uuid, created_at, updated_at, user_uuid, organization_uuid, key, atype, name,
                notes, fields, data, password_history, deleted_at, reprompt)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
            ON CONFLICT (uuid) DO UPDATE SET created_at = ?2, updated_at = ?3, user_uuid = ?4,
                organization_uuid = ?5, key = ?6, atype = ?7, name = ?8, notes = ?9, fields = ?10, data = ?11,
                password_history = ?12, deleted_at = ?13, reprompt = ?14",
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
        .execute()
        .await
        .map_res("Error saving cipher")
    }

    pub async fn delete(&self, conn: &DbConn) -> EmptyResult {
        self.update_users_revision(conn).await;

        // Upstream deletes the cipher's folder, collection, attachment and favorite rows first
        conn.batch(vec![
            conn.query("DELETE FROM folders_ciphers WHERE cipher_uuid = ?").bind(&self.uuid),
            conn.query("DELETE FROM ciphers_collections WHERE cipher_uuid = ?").bind(&self.uuid),
            conn.query("DELETE FROM attachments WHERE cipher_uuid = ?").bind(&self.uuid),
            conn.query("DELETE FROM favorites WHERE cipher_uuid = ?").bind(&self.uuid),
            conn.query("DELETE FROM ciphers WHERE uuid = ?").bind(&self.uuid),
        ])
        .await
        .map_res("Error deleting cipher")
    }

    pub async fn move_to_folder(
        &self,
        folder_uuid: Option<FolderId>,
        user_uuid: &UserId,
        conn: &DbConn,
    ) -> EmptyResult {
        User::update_uuid_revision(user_uuid, conn).await;
        self.move_to_folder_without_revision_update(folder_uuid, user_uuid, conn).await
    }

    /// Same as `move_to_folder`, but the caller is responsible for updating the user's revision.
    pub async fn move_to_folder_without_revision_update(
        &self,
        folder_uuid: Option<FolderId>,
        user_uuid: &UserId,
        conn: &DbConn,
    ) -> EmptyResult {
        match (self.get_folder_uuid(user_uuid, conn).await, folder_uuid) {
            // No changes
            (None, None) => Ok(()),
            (Some(ref old_folder), Some(ref new_folder)) if old_folder == new_folder => Ok(()),

            // Add to folder
            (None, Some(new_folder)) => FolderCipher::new(new_folder, self.uuid.clone()).save(conn).await,

            // Remove from folder
            (Some(old_folder), None) => {
                if let Some(old_folder) = FolderCipher::find_by_folder_and_cipher(&old_folder, &self.uuid, conn).await {
                    old_folder.delete(conn).await
                } else {
                    err!("Couldn't move from previous folder")
                }
            }

            // Move to another folder
            (Some(old_folder), Some(new_folder)) => {
                if let Some(old_folder) = FolderCipher::find_by_folder_and_cipher(&old_folder, &self.uuid, conn).await {
                    old_folder.delete(conn).await?;
                }
                FolderCipher::new(new_folder, self.uuid.clone()).save(conn).await
            }
        }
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

    // Returns whether this cipher is a favorite of the specified user.
    pub async fn is_favorite(&self, user_uuid: &UserId, conn: &DbConn) -> bool {
        Favorite::is_favorite(&self.uuid, user_uuid, conn).await
    }

    // Sets whether this cipher is a favorite of the specified user.
    pub async fn set_favorite(&self, favorite: Option<bool>, user_uuid: &UserId, conn: &DbConn) -> EmptyResult {
        match favorite {
            None => Ok(()), // No change requested.
            Some(status) => Favorite::set_favorite(status, &self.uuid, user_uuid, conn).await,
        }
    }

    pub async fn get_archived_at(&self, user_uuid: &UserId, conn: &DbConn) -> Option<NaiveDateTime> {
        Archive::get_archived_at(&self.uuid, user_uuid, conn).await
    }

    pub async fn set_archived_at(&self, archived_at: NaiveDateTime, user_uuid: &UserId, conn: &DbConn) -> EmptyResult {
        Archive::save(user_uuid, &self.uuid, archived_at, conn).await
    }

    pub async fn unarchive(&self, user_uuid: &UserId, conn: &DbConn) -> EmptyResult {
        Archive::delete_by_cipher(user_uuid, &self.uuid, conn).await
    }

    pub async fn get_folder_uuid(&self, user_uuid: &UserId, conn: &DbConn) -> Option<FolderId> {
        conn.query(
            "SELECT folders_ciphers.folder_uuid FROM folders_ciphers
            INNER JOIN folders ON folders.uuid = folders_ciphers.folder_uuid
            WHERE folders.user_uuid = ? AND folders_ciphers.cipher_uuid = ?",
        )
        .bind(user_uuid)
        .bind(&self.uuid)
        .tuples::<(FolderId,)>()
        .await
        .ok()
        .and_then(|rows| rows.into_iter().next())
        .map(|row| row.0)
    }

    pub async fn find_by_uuid(uuid: &CipherId, conn: &DbConn) -> Option<Self> {
        conn.query("SELECT * FROM ciphers WHERE uuid = ?").bind(uuid).first().await.ok().flatten()
    }

    // Find all ciphers accessible or visible to the specified user.
    //
    // "Accessible" means the user has read access to the cipher, either via
    // direct ownership, collection or via group access. Only direct ownership
    // is ported yet.
    pub async fn find_by_user(user_uuid: &UserId, cipher_uuids: &[CipherId], conn: &DbConn) -> Vec<Self> {
        let mut query = String::from("SELECT * FROM ciphers WHERE user_uuid = ?");

        // Only filter for one specific cipher
        if !cipher_uuids.is_empty() {
            write!(query, " AND uuid IN ({})", placeholders(cipher_uuids.len())).unwrap();
        }

        let mut query = conn.query(query).bind(user_uuid);
        for uuid in cipher_uuids {
            query = query.bind(uuid);
        }
        query.all().await.expect("Error loading ciphers")
    }

    // Find all ciphers visible to the specified user.
    pub async fn find_by_user_visible(user_uuid: &UserId, conn: &DbConn) -> Vec<Self> {
        Self::find_by_user(user_uuid, &[], conn).await
    }

    pub async fn find_by_user_and_ciphers(user_uuid: &UserId, cipher_uuids: &[CipherId], conn: &DbConn) -> Vec<Self> {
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
