use axum::{
    Router,
    routing::{get, post},
};
use serde_json::Value;

use crate::{
    api::{EmptyResult, Json, JsonResult, Notify, UpdateType},
    auth::Headers,
    db::{
        DbConn,
        models::{Folder, FolderId},
    },
    util::deser_opt_nonempty_str,
};

pub fn routes() -> Router {
    Router::new()
        .route("/folders", get(get_folders).post(post_folders))
        .route("/folders/{folder_id}", get(get_folder).post(post_folder).put(put_folder).delete(delete_folder))
        .route("/folders/{folder_id}/delete", post(delete_folder_post))
}

#[worker::send]
async fn get_folders(headers: Headers, conn: DbConn) -> JsonResult {
    let folders = Folder::find_by_user(&headers.user.uuid, &conn).await?;
    let folders_json: Vec<Value> = folders.iter().map(Folder::to_json).collect();

    Ok(Json(json!({
      "data": folders_json,
      "object": "list",
      "continuationToken": null,
    })))
}

#[worker::send]
async fn get_folder(folder_id: FolderId, headers: Headers, conn: DbConn) -> JsonResult {
    if let Some(folder) = Folder::find_by_uuid_and_user(&folder_id, &headers.user.uuid, &conn).await {
        Ok(Json(folder.to_json()))
    } else {
        err!("Invalid folder", "Folder does not exist or belongs to another user")
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderData {
    pub name: String,
    #[serde(default, deserialize_with = "deser_opt_nonempty_str")]
    pub id: Option<FolderId>,
}

#[worker::send]
async fn post_folders(data: Json<FolderData>, headers: Headers, conn: DbConn, nt: Notify) -> JsonResult {
    let data: FolderData = data.into_inner();

    let mut folder = Folder::new(headers.user.uuid, data.name);

    folder.insert(&conn).await?;
    nt.send_folder_update(UpdateType::SyncFolderCreate, &folder, &headers.device, &conn).await;

    Ok(Json(folder.to_json()))
}

#[worker::send]
async fn post_folder(
    folder_id: FolderId,
    data: Json<FolderData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify,
) -> JsonResult {
    put_folder(folder_id, data, headers, conn, nt).await
}

#[worker::send]
async fn put_folder(
    folder_id: FolderId,
    data: Json<FolderData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify,
) -> JsonResult {
    let data: FolderData = data.into_inner();

    let Some(mut folder) = Folder::find_by_uuid_and_user(&folder_id, &headers.user.uuid, &conn).await else {
        err!("Invalid folder", "Folder does not exist or belongs to another user")
    };

    folder.name = data.name;

    if !folder.update(&conn).await? {
        err!("Invalid folder", "Folder does not exist or belongs to another user")
    }
    nt.send_folder_update(UpdateType::SyncFolderUpdate, &folder, &headers.device, &conn).await;

    Ok(Json(folder.to_json()))
}

#[worker::send]
async fn delete_folder_post(folder_id: FolderId, headers: Headers, conn: DbConn, nt: Notify) -> EmptyResult {
    delete_folder(folder_id, headers, conn, nt).await
}

#[worker::send]
async fn delete_folder(folder_id: FolderId, headers: Headers, conn: DbConn, nt: Notify) -> EmptyResult {
    let Some(folder) = Folder::find_by_uuid_and_user(&folder_id, &headers.user.uuid, &conn).await else {
        err!("Invalid folder", "Folder does not exist or belongs to another user")
    };

    // Delete the actual folder entry
    folder.delete(&conn).await?;

    nt.send_folder_update(UpdateType::SyncFolderDelete, &folder, &headers.device, &conn).await;
    Ok(())
}
