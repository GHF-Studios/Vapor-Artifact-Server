mod admin;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use semver::Version;
use std::env;
use std::path::{Path as FsPath, PathBuf};
use tokio::fs;
use tokio::io::BufReader;
use tokio_util::io::ReaderStream;

#[derive(Clone)]
struct ArtifactState {
    root: PathBuf,
}

impl ArtifactState {
    async fn new(root: PathBuf) -> Result<Self, Box<dyn std::error::Error>> {
        fs::create_dir_all(&root).await?;
        let root = fs::canonicalize(root).await?;
        Ok(Self { root })
    }
}

const DEFAULT_UPDATES_ROOT: &str = "/var/lib/vapor-server/updates";
const PUBLIC_RELEASE_ORIGIN: &str = "https://vapor.ghf-studios.site";

pub async fn app_router_from_env() -> Result<Router, Box<dyn std::error::Error>> {
    let routers = routers_from_env().await?;
    Ok(routers.api.merge(routers.admin))
}

pub struct ArtifactRouters {
    pub api: Router,
    pub admin: Router,
}

pub async fn routers_from_env() -> Result<ArtifactRouters, Box<dyn std::error::Error>> {
    let root = PathBuf::from(
        env::var("VAPOR_UPDATES_ROOT").unwrap_or_else(|_| DEFAULT_UPDATES_ROOT.to_owned()),
    );
    let state = ArtifactState::new(root).await?;
    Ok(ArtifactRouters {
        api: api_router(state.clone()),
        admin: admin::router(state.root.clone()),
    })
}

fn api_router(state: ArtifactState) -> Router {
    Router::new()
        .route("/api/updates/healthz", get(|| async { "ok\n" }))
        .route(
            "/api/updates/v1/vapor/{channel}/{platform}/latest.json",
            get(latest_manifest),
        )
        .route(
            "/api/updates/v1/vapor/{channel}/{platform}/latest.json.sig",
            get(latest_signature),
        )
        .route(
            "/api/updates/v1/vapor/{channel}/{platform}/versions.json",
            get(version_history),
        )
        .route(
            "/api/updates/v1/vapor/releases/{version}/{platform}/manifest.json",
            get(immutable_manifest),
        )
        .route(
            "/api/updates/v1/vapor/releases/{version}/{platform}/manifest.json.sig",
            get(immutable_signature),
        )
        .route(
            "/api/updates/v1/vapor/releases/{version}/{platform}/vapor.tar.gz",
            get(immutable_artifact),
        )
        .route(
            "/api/updates/v1/vapor/releases/{version}/{platform}/openssh.tar.gz",
            get(immutable_openssh_artifact),
        )
        .route(
            "/api/updates/v1/vapor/releases/{version}/{platform}/openssh-source.tar.gz",
            get(immutable_openssh_source),
        )
        .route(
            "/api/updates/v1/vapor/releases/{version}/{platform}/openssh-notices.tar.gz",
            get(immutable_openssh_notices),
        )
        .route(
            "/api/updates/v1/vapor/releases/{version}/windows-x86_64/vapor-setup.exe",
            get(immutable_windows_setup),
        )
        .route(
            "/api/updates/v1/vapor/releases/{version}/linux-x86_64/vapor-setup",
            get(immutable_linux_setup),
        )
        .with_state(state)
}

async fn latest_manifest(
    State(state): State<ArtifactState>,
    Path((channel, platform)): Path<(String, String)>,
) -> Response {
    let Some(version) = latest_version(&state, &channel, &platform).await else {
        return not_found();
    };
    immutable_file(
        &state,
        &version,
        &platform,
        "manifest.json",
        "application/json",
        false,
    )
    .await
}

async fn latest_signature(
    State(state): State<ArtifactState>,
    Path((channel, platform)): Path<(String, String)>,
) -> Response {
    let Some(version) = latest_version(&state, &channel, &platform).await else {
        return not_found();
    };
    immutable_file(
        &state,
        &version,
        &platform,
        "manifest.json.sig",
        "text/plain; charset=utf-8",
        false,
    )
    .await
}

async fn version_history(
    State(state): State<ArtifactState>,
    Path((channel, platform)): Path<(String, String)>,
) -> Response {
    if channel != "stable" || !matches!(platform.as_str(), "windows-x86_64" | "linux-x86_64") {
        return not_found();
    }

    let releases_root = state.root.join("releases");
    let Ok(mut entries) = fs::read_dir(&releases_root).await else {
        return version_history_response(&channel, &platform, &[]);
    };
    let mut versions = Vec::new();
    while let Ok(Some(entry)) = entries.next_entry().await {
        let Ok(file_type) = entry.file_type().await else {
            continue;
        };
        if !file_type.is_dir() {
            continue;
        }
        let version = entry.file_name().to_string_lossy().into_owned();
        if stable_version_key(&version).is_none() {
            continue;
        }
        if complete_stable_pair(&state, &version).await {
            versions.push(version);
        }
    }
    versions.sort_by(|left, right| {
        stable_version_key(right)
            .cmp(&stable_version_key(left))
            .then_with(|| right.cmp(left))
    });
    version_history_response(&channel, &platform, &versions)
}

fn version_history_response(channel: &str, platform: &str, versions: &[String]) -> Response {
    let body = serde_json::json!({
        "channel": channel,
        "platform": platform,
        "versions": versions,
    });
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .header(CACHE_CONTROL, "public, max-age=60, must-revalidate")
        .body(Body::from(body.to_string()))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn complete_stable_release(state: &ArtifactState, version: &str, platform: &str) -> bool {
    let release_root = state.root.join("releases").join(version).join(platform);
    let manifest_path = release_root.join("manifest.json");
    let signature_path = release_root.join("manifest.json.sig");
    let archive_path = release_root.join("vapor.tar.gz");
    let setup_name = if platform == "windows-x86_64" {
        "vapor-setup.exe"
    } else {
        "vapor-setup"
    };
    let setup_path = release_root.join(setup_name);

    let (Ok(manifest_path), Ok(signature_path), Ok(archive_path), Ok(setup_path)) = (
        existing_file_under_root(&state.root, &manifest_path).await,
        existing_file_under_root(&state.root, &signature_path).await,
        existing_file_under_root(&state.root, &archive_path).await,
        existing_file_under_root(&state.root, &setup_path).await,
    ) else {
        return false;
    };
    let (Ok(manifest_metadata), Ok(signature_metadata), Ok(archive_metadata), Ok(setup_metadata)) = (
        fs::metadata(&manifest_path).await,
        fs::metadata(&signature_path).await,
        fs::metadata(&archive_path).await,
        fs::metadata(&setup_path).await,
    ) else {
        return false;
    };
    if manifest_metadata.len() == 0
        || manifest_metadata.len() > 64 * 1024
        || signature_metadata.len() != 128
        || archive_metadata.len() == 0
        || setup_metadata.len() == 0
        || setup_metadata.len() > 512 * 1024 * 1024
    {
        return false;
    }
    let Ok(manifest_bytes) = fs::read(manifest_path).await else {
        return false;
    };
    let Ok(manifest) = serde_json::from_slice::<serde_json::Value>(&manifest_bytes) else {
        return false;
    };
    let schema = manifest.get("schema").and_then(serde_json::Value::as_u64);
    if !matches!(schema, Some(1 | 2 | 3))
        || manifest.get("version").and_then(serde_json::Value::as_str) != Some(version)
        || manifest.get("channel").and_then(serde_json::Value::as_str) != Some("stable")
        || manifest.get("platform").and_then(serde_json::Value::as_str) != Some(platform)
    {
        return false;
    }
    let artifact = manifest.get("artifact");
    let setup = manifest.get("setup");
    let expected_base =
        format!("{PUBLIC_RELEASE_ORIGIN}/api/updates/v1/vapor/releases/{version}/{platform}");
    let artifact_valid = artifact.is_some_and(|artifact| {
        artifact.get("url").and_then(serde_json::Value::as_str)
            == Some(format!("{expected_base}/vapor.tar.gz").as_str())
            && artifact.get("size").and_then(serde_json::Value::as_u64)
                == Some(archive_metadata.len())
            && artifact
                .get("sha256")
                .and_then(serde_json::Value::as_str)
                .is_some_and(valid_sha256)
    });
    let setup_valid = setup.is_some_and(|setup| {
        setup.get("url").and_then(serde_json::Value::as_str)
            == Some(format!("{expected_base}/{setup_name}").as_str())
            && setup.get("size").and_then(serde_json::Value::as_u64) == Some(setup_metadata.len())
            && setup
                .get("sha256")
                .and_then(serde_json::Value::as_str)
                .is_some_and(valid_sha256)
    });
    if !artifact_valid || !setup_valid {
        return false;
    }
    match schema {
        Some(1 | 2) => true,
        Some(3) => {
            manifest
                .get("managed_openssh")
                .is_some_and(|openssh| openssh_version_valid(openssh, platform))
                && managed_openssh_assets_valid(
                    state,
                    &release_root,
                    version,
                    platform,
                    manifest.get("managed_openssh").unwrap(),
                )
                .await
        }
        _ => false,
    }
}

async fn complete_stable_pair(state: &ArtifactState, version: &str) -> bool {
    for platform in ["linux-x86_64", "windows-x86_64"] {
        if !complete_stable_release(state, version, platform).await {
            return false;
        }
    }
    true
}

fn openssh_version_valid(record: &serde_json::Value, platform: &str) -> bool {
    record.get("platform").and_then(serde_json::Value::as_str) == Some(platform)
        && record
            .get("version")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|value| {
                !value.is_empty()
                    && value.len() <= 100
                    && value.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'+' | b'-')
                    })
            })
}

async fn managed_openssh_assets_valid(
    state: &ArtifactState,
    release_root: &FsPath,
    version: &str,
    platform: &str,
    openssh: &serde_json::Value,
) -> bool {
    if !openssh_version_valid(openssh, platform) {
        return false;
    }
    managed_release_asset_valid(
        state,
        release_root,
        version,
        platform,
        openssh,
        "artifact",
        "openssh.tar.gz",
        512 * 1024 * 1024,
    )
    .await
        && managed_release_asset_valid(
            state,
            release_root,
            version,
            platform,
            openssh,
            "source",
            "openssh-source.tar.gz",
            128 * 1024 * 1024,
        )
        .await
        && managed_release_asset_valid(
            state,
            release_root,
            version,
            platform,
            openssh,
            "notices",
            "openssh-notices.tar.gz",
            8 * 1024 * 1024,
        )
        .await
}

async fn managed_release_asset_valid(
    state: &ArtifactState,
    release_root: &FsPath,
    version: &str,
    platform: &str,
    managed_tool: &serde_json::Value,
    field: &str,
    file_name: &str,
    maximum_size: u64,
) -> bool {
    let expected_url = format!(
        "{PUBLIC_RELEASE_ORIGIN}/api/updates/v1/vapor/releases/{version}/{platform}/{file_name}"
    );
    let Some(record) = managed_tool.get(field) else {
        return false;
    };
    if record.get("url").and_then(serde_json::Value::as_str) != Some(expected_url.as_str())
        || !record
            .get("sha256")
            .and_then(serde_json::Value::as_str)
            .is_some_and(valid_lowercase_sha256)
    {
        return false;
    }
    let path = release_root.join(file_name);
    let Ok(path) = existing_file_under_root(&state.root, &path).await else {
        return false;
    };
    let Ok(metadata) = fs::metadata(path).await else {
        return false;
    };
    metadata.len() > 0
        && metadata.len() <= maximum_size
        && record.get("size").and_then(serde_json::Value::as_u64) == Some(metadata.len())
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_lowercase_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn stable_version_key(version: &str) -> Option<(Version, bool, Option<Version>)> {
    if !valid_segment(version) {
        return None;
    }
    if let Some(inner) = version.strip_prefix("0.5.0-pre-alpha-") {
        let inner = Version::parse(inner).ok()?;
        if !inner.pre.is_empty() || !inner.build.is_empty() {
            return None;
        }
        return Some((Version::parse("0.5.0").ok()?, false, Some(inner)));
    }
    let stable = Version::parse(version).ok()?;
    if !stable.pre.is_empty() {
        return None;
    }
    Some((stable, true, None))
}

async fn immutable_manifest(
    State(state): State<ArtifactState>,
    Path((version, platform)): Path<(String, String)>,
) -> Response {
    immutable_file(
        &state,
        &version,
        &platform,
        "manifest.json",
        "application/json",
        true,
    )
    .await
}

async fn immutable_signature(
    State(state): State<ArtifactState>,
    Path((version, platform)): Path<(String, String)>,
) -> Response {
    immutable_file(
        &state,
        &version,
        &platform,
        "manifest.json.sig",
        "text/plain; charset=utf-8",
        true,
    )
    .await
}

async fn immutable_artifact(
    State(state): State<ArtifactState>,
    Path((version, platform)): Path<(String, String)>,
) -> Response {
    if !valid_segment(&version)
        || !matches!(platform.as_str(), "linux-x86_64" | "windows-x86_64")
        || !complete_stable_pair(&state, &version).await
    {
        return not_found();
    }
    let path = state
        .root
        .join("releases")
        .join(&version)
        .join(&platform)
        .join("vapor.tar.gz");
    let Ok(path) = existing_file_under_root(&state.root, &path).await else {
        return not_found();
    };
    let Ok(file) = fs::File::open(path).await else {
        return not_found();
    };
    let Ok(metadata) = file.metadata().await else {
        return not_found();
    };
    let stream = ReaderStream::new(BufReader::new(file));
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/gzip")
        .header(CONTENT_LENGTH, metadata.len().to_string())
        .header(CONTENT_DISPOSITION, "attachment; filename=\"vapor.tar.gz\"")
        .header(CACHE_CONTROL, "public, max-age=31536000, immutable")
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn immutable_openssh_artifact(
    State(state): State<ArtifactState>,
    Path((version, platform)): Path<(String, String)>,
) -> Response {
    immutable_managed_openssh_file(
        &state,
        &version,
        &platform,
        "openssh.tar.gz",
        512 * 1024 * 1024,
    )
    .await
}

async fn immutable_openssh_source(
    State(state): State<ArtifactState>,
    Path((version, platform)): Path<(String, String)>,
) -> Response {
    immutable_managed_openssh_file(
        &state,
        &version,
        &platform,
        "openssh-source.tar.gz",
        128 * 1024 * 1024,
    )
    .await
}

async fn immutable_openssh_notices(
    State(state): State<ArtifactState>,
    Path((version, platform)): Path<(String, String)>,
) -> Response {
    immutable_managed_openssh_file(
        &state,
        &version,
        &platform,
        "openssh-notices.tar.gz",
        8 * 1024 * 1024,
    )
    .await
}

async fn immutable_managed_openssh_file(
    state: &ArtifactState,
    version: &str,
    platform: &str,
    file_name: &str,
    maximum_size: u64,
) -> Response {
    if !valid_segment(version)
        || !matches!(platform, "windows-x86_64" | "linux-x86_64")
        || !complete_stable_pair(state, version).await
    {
        return not_found();
    }
    let path = state
        .root
        .join("releases")
        .join(version)
        .join(platform)
        .join(file_name);
    let Ok(path) = existing_file_under_root(&state.root, &path).await else {
        return not_found();
    };
    let Ok(file) = fs::File::open(path).await else {
        return not_found();
    };
    let Ok(metadata) = file.metadata().await else {
        return not_found();
    };
    if metadata.len() == 0 || metadata.len() > maximum_size {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid managed OpenSSH asset\n",
        )
            .into_response();
    }
    let stream = ReaderStream::new(BufReader::new(file));
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/gzip")
        .header(CONTENT_LENGTH, metadata.len().to_string())
        .header(
            CONTENT_DISPOSITION,
            format!("attachment; filename=\"{file_name}\""),
        )
        .header(CACHE_CONTROL, "public, max-age=31536000, immutable")
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn immutable_windows_setup(
    State(state): State<ArtifactState>,
    Path(version): Path<String>,
) -> Response {
    immutable_setup(&state, &version, "windows-x86_64", "vapor-setup.exe").await
}

async fn immutable_linux_setup(
    State(state): State<ArtifactState>,
    Path(version): Path<String>,
) -> Response {
    immutable_setup(&state, &version, "linux-x86_64", "vapor-setup").await
}

async fn immutable_setup(
    state: &ArtifactState,
    version: &str,
    platform: &str,
    file_name: &str,
) -> Response {
    if !valid_segment(version)
        || !matches!(platform, "windows-x86_64" | "linux-x86_64")
        || !complete_stable_pair(state, version).await
    {
        return not_found();
    }
    let path = state
        .root
        .join("releases")
        .join(version)
        .join(platform)
        .join(file_name);
    let Ok(path) = existing_file_under_root(&state.root, &path).await else {
        return not_found();
    };
    let Ok(file) = fs::File::open(path).await else {
        return not_found();
    };
    let Ok(metadata) = file.metadata().await else {
        return not_found();
    };
    if metadata.len() == 0 || metadata.len() > 512 * 1024 * 1024 {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid setup artifact\n",
        )
            .into_response();
    }
    let stream = ReaderStream::new(BufReader::new(file));
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/octet-stream")
        .header(CONTENT_LENGTH, metadata.len().to_string())
        .header(
            CONTENT_DISPOSITION,
            format!("attachment; filename=\"{file_name}\""),
        )
        .header(CACHE_CONTROL, "public, max-age=31536000, immutable")
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn immutable_file(
    state: &ArtifactState,
    version: &str,
    platform: &str,
    file_name: &str,
    content_type: &'static str,
    immutable: bool,
) -> Response {
    if !valid_segment(version)
        || !matches!(platform, "windows-x86_64" | "linux-x86_64")
        || (immutable && !complete_stable_pair(state, version).await)
    {
        return not_found();
    }
    let path = state
        .root
        .join("releases")
        .join(version)
        .join(platform)
        .join(file_name);
    let Ok(path) = existing_file_under_root(&state.root, &path).await else {
        return not_found();
    };
    let limit = if file_name.ends_with(".sig") {
        256
    } else {
        64 * 1024
    };
    let Ok(metadata) = fs::metadata(&path).await else {
        return not_found();
    };
    if metadata.len() == 0
        || metadata.len() > limit
        || (file_name.ends_with(".sig") && metadata.len() != 128)
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid release metadata\n",
        )
            .into_response();
    }
    let Ok(bytes) = fs::read(path).await else {
        return not_found();
    };
    let cache = if immutable {
        "public, max-age=31536000, immutable"
    } else {
        "public, max-age=60, must-revalidate"
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, content_type)
        .header(CACHE_CONTROL, cache)
        .body(Body::from(bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn latest_version(state: &ArtifactState, channel: &str, platform: &str) -> Option<String> {
    if !valid_segment(channel) || !valid_segment(platform) {
        return None;
    }
    let version = if channel == "stable" {
        match stable_active_version(state, platform).await {
            Some(version) => version,
            None if stable_active_pointer_exists(state).await => return None,
            None => channel_pointer_version(state, channel, platform).await?,
        }
    } else {
        channel_pointer_version(state, channel, platform).await?
    };

    if channel == "stable" {
        // The shared pointer is only promoted after both native bundles are
        // installed. Keep the public pair coherent if storage is later damaged.
        if !complete_stable_pair(state, &version).await {
            return None;
        }
    }

    let release_root = state.root.join("releases").join(&version).join(platform);
    for file_name in ["manifest.json", "manifest.json.sig", "vapor.tar.gz"] {
        let path = release_root.join(file_name);
        let canonical = existing_file_under_root(&state.root, &path).await.ok()?;
        let metadata = fs::metadata(canonical).await.ok()?;
        if metadata.len() == 0 || (file_name == "manifest.json.sig" && metadata.len() != 128) {
            return None;
        }
        let limit = match file_name {
            "manifest.json" => 64 * 1024,
            "manifest.json.sig" => 256,
            _ => u64::MAX,
        };
        if metadata.len() > limit {
            return None;
        }
    }

    if channel == "stable" && !complete_stable_release(state, &version, platform).await {
        return None;
    }

    Some(version)
}

async fn stable_active_pointer_exists(state: &ArtifactState) -> bool {
    let pointer = state.root.join("channels/stable/active.version");
    match fs::symlink_metadata(pointer).await {
        Ok(_) => true,
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    }
}

async fn stable_active_version(state: &ArtifactState, platform: &str) -> Option<String> {
    if !matches!(platform, "linux-x86_64" | "windows-x86_64") {
        return None;
    }
    let pointer = state.root.join("channels/stable/active.version");
    let path = existing_file_under_root(&state.root, &pointer).await.ok()?;
    if fs::metadata(&path).await.ok()?.len() > 128 {
        return None;
    }
    let version = fs::read_to_string(path).await.ok()?;
    let version = version.trim();
    valid_segment(version).then(|| version.to_owned())
}

async fn channel_pointer_version(
    state: &ArtifactState,
    channel: &str,
    platform: &str,
) -> Option<String> {
    let pointer = state
        .root
        .join("channels")
        .join(channel)
        .join(format!("{platform}.version"));
    let path = existing_file_under_root(&state.root, &pointer).await.ok()?;
    if fs::metadata(&path).await.ok()?.len() > 128 {
        return None;
    }
    let version = fs::read_to_string(path).await.ok()?;
    let version = version.trim();
    if !valid_segment(version) {
        return None;
    }
    Some(version.to_string())
}

async fn existing_file_under_root(root: &FsPath, path: &FsPath) -> std::io::Result<PathBuf> {
    let canonical = fs::canonicalize(path).await?;
    if !canonical.starts_with(root) || !fs::metadata(&canonical).await?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "release file is not a regular file inside the release root",
        ));
    }
    Ok(canonical)
}

fn valid_segment(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && value.len() <= 100
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'+'))
}

#[cfg(test)]
mod tests {
    use super::{
        immutable_artifact, immutable_file, immutable_managed_openssh_file, immutable_setup,
        latest_version, managed_openssh_assets_valid, stable_active_version, stable_version_key,
        version_history, ArtifactState, FsPath, PUBLIC_RELEASE_ORIGIN,
    };
    use axum::{
        body::to_bytes,
        extract::{Path, State},
    };
    use serde_json::json;
    use std::{fs, path::PathBuf};

    const PAIR_TEST_VERSION: &str = "0.5.0-pre-alpha-0.1.6";

    fn test_root(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "vapor-artifact-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn write_complete_release(root: &FsPath, platform: &str) {
        let setup_name = if platform == "windows-x86_64" {
            "vapor-setup.exe"
        } else {
            "vapor-setup"
        };
        let release = root.join("releases").join(PAIR_TEST_VERSION).join(platform);
        fs::create_dir_all(&release).unwrap();
        let archive = format!("archive-{platform}");
        let setup = format!("setup-{platform}");
        fs::write(release.join("vapor.tar.gz"), archive.as_bytes()).unwrap();
        fs::write(release.join(setup_name), setup.as_bytes()).unwrap();
        fs::write(release.join("manifest.json.sig"), "a".repeat(128)).unwrap();
        let base = format!(
            "{PUBLIC_RELEASE_ORIGIN}/api/updates/v1/vapor/releases/{PAIR_TEST_VERSION}/{platform}"
        );
        let manifest = json!({
            "schema": 1,
            "key_id": "test-key",
            "version": PAIR_TEST_VERSION,
            "channel": "stable",
            "platform": platform,
            "artifact": {
                "url": format!("{base}/vapor.tar.gz"),
                "size": archive.len(),
                "sha256": "a".repeat(64),
            },
            "setup": {
                "url": format!("{base}/{setup_name}"),
                "size": setup.len(),
                "sha256": "b".repeat(64),
            },
        });
        fs::write(
            release.join("manifest.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        for name in [
            "openssh.tar.gz",
            "openssh-source.tar.gz",
            "openssh-notices.tar.gz",
        ] {
            fs::write(release.join(name), format!("{name}-{platform}")).unwrap();
        }
    }

    async fn assert_release_routes_status(state: &ArtifactState, platform: &str, expected: u16) {
        let version = PAIR_TEST_VERSION.to_owned();
        let setup_name = if platform == "windows-x86_64" {
            "vapor-setup.exe"
        } else {
            "vapor-setup"
        };
        let status = immutable_file(
            state,
            &version,
            platform,
            "manifest.json",
            "application/json",
            true,
        )
        .await
        .status()
        .as_u16();
        assert_eq!(status, expected, "{platform} manifest");
        let status = immutable_file(
            state,
            &version,
            platform,
            "manifest.json.sig",
            "text/plain; charset=utf-8",
            true,
        )
        .await
        .status()
        .as_u16();
        assert_eq!(status, expected, "{platform} signature");
        let status = immutable_artifact(
            State(state.clone()),
            Path((version.clone(), platform.to_owned())),
        )
        .await
        .status()
        .as_u16();
        assert_eq!(status, expected, "{platform} archive");
        let status = immutable_setup(state, &version, platform, setup_name)
            .await
            .status()
            .as_u16();
        assert_eq!(status, expected, "{platform} setup");
        for (name, maximum) in [
            ("openssh.tar.gz", 512 * 1024 * 1024),
            ("openssh-source.tar.gz", 128 * 1024 * 1024),
            ("openssh-notices.tar.gz", 8 * 1024 * 1024),
        ] {
            let status = immutable_managed_openssh_file(state, &version, platform, name, maximum)
                .await
                .status()
                .as_u16();
            assert_eq!(status, expected, "{platform} {name}");
        }
    }

    #[tokio::test]
    async fn stable_history_and_immutable_routes_hide_half_published_pairs() {
        let root = test_root("half-pair-visibility");
        write_complete_release(&root, "linux-x86_64");
        let state = ArtifactState::new(root.clone()).await.unwrap();

        let response = version_history(
            State(state.clone()),
            Path(("stable".to_owned(), "linux-x86_64".to_owned())),
        )
        .await;
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        let history: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(history["versions"], json!([]));
        assert_release_routes_status(&state, "linux-x86_64", 404).await;

        write_complete_release(&root, "windows-x86_64");
        for platform in ["linux-x86_64", "windows-x86_64"] {
            let response = version_history(
                State(state.clone()),
                Path(("stable".to_owned(), platform.to_owned())),
            )
            .await;
            let body = to_bytes(response.into_body(), 4096).await.unwrap();
            let history: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(history["versions"], json!([PAIR_TEST_VERSION]));
            assert_release_routes_status(&state, platform, 200).await;
        }

        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn managed_openssh_assets_require_canonical_records_and_matching_files() {
        let root = std::env::temp_dir().join(format!(
            "vapor-artifact-openssh-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let release_root = root.join("releases/0.5.0-pre-alpha-0.1.2/linux-x86_64");
        fs::create_dir_all(&release_root).unwrap();
        let files = [
            ("openssh.tar.gz", b"client archive".as_slice()),
            ("openssh-source.tar.gz", b"source archive".as_slice()),
            ("openssh-notices.tar.gz", b"license notices".as_slice()),
        ];
        for (name, bytes) in files {
            fs::write(release_root.join(name), bytes).unwrap();
        }
        let asset = |name: &str, bytes: &[u8]| {
            json!({
                "url": format!("https://vapor.ghf-studios.site/api/updates/v1/vapor/releases/0.5.0-pre-alpha-0.1.2/linux-x86_64/{name}"),
                "size": bytes.len(),
                "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            })
        };
        let record = json!({
            "version": "10.6p2",
            "platform": "linux-x86_64",
            "artifact": asset("openssh.tar.gz", b"client archive"),
            "source": asset("openssh-source.tar.gz", b"source archive"),
            "notices": asset("openssh-notices.tar.gz", b"license notices"),
        });
        let state = ArtifactState::new(root.clone()).await.unwrap();
        assert!(
            managed_openssh_assets_valid(
                &state,
                &release_root,
                "0.5.0-pre-alpha-0.1.2",
                "linux-x86_64",
                &record,
            )
            .await
        );

        let mut bad_url = record.clone();
        bad_url["artifact"]["url"] = json!("https://example.invalid/openssh.tar.gz");
        assert!(
            !managed_openssh_assets_valid(
                &state,
                &release_root,
                "0.5.0-pre-alpha-0.1.2",
                "linux-x86_64",
                &bad_url,
            )
            .await
        );
        fs::remove_file(release_root.join("openssh-source.tar.gz")).unwrap();
        assert!(
            !managed_openssh_assets_valid(
                &state,
                &release_root,
                "0.5.0-pre-alpha-0.1.2",
                "linux-x86_64",
                &record,
            )
            .await
        );
        fs::remove_dir_all(PathBuf::from(root)).unwrap();
    }

    #[test]
    fn stable_history_accepts_the_pinned_pre_alpha_track() {
        assert!(stable_version_key("0.5.0-pre-alpha-0.1.0").is_some());
        assert!(stable_version_key("0.5.0-pre-alpha-1.2.1").is_some());
        assert!(stable_version_key("0.5.0").is_some());
    }

    #[test]
    fn stable_history_orders_inner_semver_numerically() {
        assert!(
            stable_version_key("0.5.0-pre-alpha-0.1.10")
                > stable_version_key("0.5.0-pre-alpha-0.1.9")
        );
        assert!(
            stable_version_key("0.5.0-pre-alpha-0.2.0")
                > stable_version_key("0.5.0-pre-alpha-0.1.99")
        );
        assert!(stable_version_key("0.5.0") > stable_version_key("0.5.0-pre-alpha-99.99.99"));
    }

    #[test]
    fn stable_history_rejects_unpinned_prerelease_tracks() {
        assert!(stable_version_key("0.6.0-0.1.0").is_none());
        assert!(stable_version_key("0.5.0-alpha.1").is_none());
        assert!(stable_version_key("0.5.0-0.1.0").is_none());
    }

    #[tokio::test]
    async fn stable_active_version_is_shared_across_supported_platforms() {
        let root = std::env::temp_dir().join(format!(
            "vapor-artifact-active-version-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let channel = root.join("channels/stable");
        fs::create_dir_all(&channel).unwrap();
        fs::write(channel.join("active.version"), "0.5.0-pre-alpha-0.1.6\n").unwrap();
        let state = ArtifactState::new(root.clone()).await.unwrap();

        for platform in ["linux-x86_64", "windows-x86_64"] {
            assert_eq!(
                stable_active_version(&state, platform).await.as_deref(),
                Some("0.5.0-pre-alpha-0.1.6")
            );
        }
        assert!(stable_active_version(&state, "macos-aarch64")
            .await
            .is_none());

        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn malformed_stable_active_version_is_rejected() {
        let root = std::env::temp_dir().join(format!(
            "vapor-artifact-active-version-invalid-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let channel = root.join("channels/stable");
        fs::create_dir_all(&channel).unwrap();
        fs::write(channel.join("active.version"), "../unexpected\n").unwrap();
        let state = ArtifactState::new(root.clone()).await.unwrap();

        assert!(stable_active_version(&state, "linux-x86_64")
            .await
            .is_none());

        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn stable_feed_fails_closed_instead_of_falling_back_to_split_legacy_pointers() {
        let root = std::env::temp_dir().join(format!(
            "vapor-artifact-active-version-incomplete-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let channel = root.join("channels/stable");
        fs::create_dir_all(&channel).unwrap();
        fs::write(channel.join("active.version"), "0.5.0-pre-alpha-0.1.6\n").unwrap();
        fs::write(
            channel.join("linux-x86_64.version"),
            "0.5.0-pre-alpha-0.1.4\n",
        )
        .unwrap();
        fs::write(
            channel.join("windows-x86_64.version"),
            "0.5.0-pre-alpha-0.1.5\n",
        )
        .unwrap();
        let state = ArtifactState::new(root.clone()).await.unwrap();

        assert!(latest_version(&state, "stable", "linux-x86_64")
            .await
            .is_none());

        fs::remove_dir_all(root).unwrap();
    }
}

fn not_found() -> Response {
    (StatusCode::NOT_FOUND, "release not found\n").into_response()
}
