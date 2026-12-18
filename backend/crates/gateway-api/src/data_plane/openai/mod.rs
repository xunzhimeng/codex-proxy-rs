//! 绑定 OpenAI Provider 的 Images、独立搜索、视频与 Live 客户端入口

mod endpoints;
mod files;
mod images;
mod live;
mod search;
mod video;

use axum::{
    Router,
    routing::{get, post},
};

pub(crate) const FILES_PATH: &str = "/v1/files";
pub(crate) const FILE_DETAIL_PATH: &str = "/v1/files/{file_id}";
pub(crate) const IMAGE_GENERATIONS_PATH: &str = "/v1/images/generations";
pub(crate) const IMAGE_EDITS_PATH: &str = "/v1/images/edits";
pub(crate) const SEARCH_PATH: &str = "/v1/alpha/search";

pub(crate) fn router() -> Router<crate::ApiState> {
    Router::new()
        .route(FILES_PATH, post(files::files_create))
        .route(
            FILE_DETAIL_PATH,
            get(files::files_retrieve).delete(files::files_delete),
        )
        .route(IMAGE_GENERATIONS_PATH, post(images::image_generations))
        .route(IMAGE_EDITS_PATH, post(images::image_edits))
        .route(SEARCH_PATH, post(search::standalone_search))
        .merge(live::router())
        .merge(video::router())
}
