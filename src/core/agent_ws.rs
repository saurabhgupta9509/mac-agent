use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use futures_util::{SinkExt, StreamExt};
use parking_lot::Mutex;
use once_cell::sync::Lazy;
use serde_json::Value;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use crate::core::file_logger::FileLogger;

static GLOBAL_EXPLORER: Lazy<Arc<Mutex<ExplorerTree>>> =
    Lazy::new(|| Arc::new(Mutex::new(ExplorerTree::new())));

pub fn resolve_node_id_to_path(id: u64) -> Option<String> {
    GLOBAL_EXPLORER
        .lock()
        .get_path(id)
        .map(|p| p.to_string_lossy().to_string())
}

pub struct ExplorerTree {
    next_id: u64,
    id_to_path: HashMap<u64, PathBuf>,
    path_to_id: HashMap<PathBuf, u64>,
}

impl ExplorerTree {
    pub fn new() -> Self {
        let mut tree = Self {
            next_id: 4,
            id_to_path: HashMap::new(),
            path_to_id: HashMap::new(),
        };
        tree.register_fixed(1, PathBuf::from("/"));
        tree.register_fixed(2, PathBuf::from("/Users"));
        tree.register_fixed(3, PathBuf::from("/Volumes"));
        tree
    }

    fn register_fixed(&mut self, id: u64, path: PathBuf) {
        self.id_to_path.insert(id, path.clone());
        self.path_to_id.insert(path, id);
    }

    pub fn get_or_insert(&mut self, path: PathBuf) -> u64 {
        if let Some(&id) = self.path_to_id.get(&path) {
            return id;
        }
        let id = self.next_id;
        self.next_id += 1;
        self.id_to_path.insert(id, path.clone());
        self.path_to_id.insert(path, id);
        id
    }

    pub fn get_path(&self, id: u64) -> Option<PathBuf> {
        self.id_to_path.get(&id).cloned()
    }

    pub fn list_children(&mut self, parent_id: u64) -> Vec<Value> {
        let Some(dir) = self.get_path(parent_id) else {
            return Vec::new();
        };
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return Vec::new();
        };

        let mut items: Vec<(bool, String, PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            let path = entry.path();
            let is_dir = path.is_dir();
            items.push((is_dir, name, path));
        }

        // Directories first, then alphabetical
        items.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.to_lowercase().cmp(&b.1.to_lowercase())));

        items
            .into_iter()
            .take(500)
            .map(|(is_dir, name, path)| {
                let id = self.get_or_insert(path.clone());
                let has_children = if is_dir {
                    std::fs::read_dir(&path)
                        .map(|mut rd| rd.next().is_some())
                        .unwrap_or(false)
                } else {
                    false
                };
                serde_json::json!({
                    "id": id,
                    "name": name,
                    "type": if is_dir { "directory" } else { "file" },
                    "has_children": has_children,
                    "full_path": path.to_string_lossy().to_string()
                })
            })
            .collect()
    }

    pub fn search_local(&mut self, parent_id: u64, query: &str) -> Vec<Value> {
        let q = query.trim().to_ascii_lowercase();
        let root = self.get_path(parent_id).unwrap_or_else(|| PathBuf::from("/Users"));
        let mut results = Vec::new();
        self.search_recursive(&root, &q, 0, &mut results);
        results
    }

    fn search_recursive(&mut self, dir: &Path, query: &str, depth: usize, out: &mut Vec<Value>) {
        if depth > 3 || out.len() >= 100 {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            if out.len() >= 100 {
                break;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            let path = entry.path();
            let is_dir = path.is_dir();
            if query.is_empty() || name.to_ascii_lowercase().contains(query) {
                let id = self.get_or_insert(path.clone());
                out.push(serde_json::json!({
                    "id": id,
                    "name": name,
                    "type": if is_dir { "directory" } else { "file" },
                    "has_children": is_dir,
                    "full_path": path.to_string_lossy().to_string()
                }));
            }
            if is_dir {
                self.search_recursive(&path, query, depth + 1, out);
            }
        }
    }
}

pub struct AgentWebSocket;

impl AgentWebSocket {
    pub async fn run_loop(
        server_url: String,
        agent_id: u64,
        token: String,
        running: Arc<AtomicBool>,
    ) {
        let ws_base = if server_url.starts_with("https://") {
            server_url.replacen("https://", "wss://", 1)
        } else {
            server_url.replacen("http://", "ws://", 1)
        };
        let ws_url = format!("{}/agent-ws?agentId={}&token={}", ws_base.trim_end_matches('/'), agent_id, token);
        let explorer = GLOBAL_EXPLORER.clone();

        while running.load(Ordering::SeqCst) {
            FileLogger::info(&format!("[AgentWS] Connecting to WebSocket: {}", ws_url));

            match tokio::time::timeout(Duration::from_secs(10), connect_async(&ws_url)).await {
                Ok(Ok((ws_stream, _))) => {
                    FileLogger::info("[AgentWS] ✅ WebSocket connected to central server");
                    let (mut write, mut read) = ws_stream.split();

                    let mut heartbeat_interval = tokio::time::interval(Duration::from_secs(25));

                    loop {
                        tokio::select! {
                            _ = heartbeat_interval.tick() => {
                                let hb = serde_json::json!({
                                    "type": "HEARTBEAT",
                                    "agentId": agent_id,
                                    "timestamp": chrono::Utc::now().to_rfc3339()
                                });
                                if let Err(e) = write.send(Message::Text(hb.to_string().into())).await {
                                    FileLogger::warn(&format!("[AgentWS] Heartbeat send failed: {}", e));
                                    break;
                                }
                            }
                            msg_opt = read.next() => {
                                match msg_opt {
                                    Some(Ok(Message::Text(text))) => {
                                        Self::handle_message(&text, &explorer, &mut write).await;
                                    }
                                    Some(Ok(Message::Ping(data))) => {
                                        let _ = write.send(Message::Pong(data)).await;
                                    }
                                    Some(Ok(Message::Close(frame))) => {
                                        FileLogger::info(&format!("[AgentWS] Connection closed by server: {:?}", frame));
                                        break;
                                    }
                                    Some(Err(e)) => {
                                        FileLogger::warn(&format!("[AgentWS] Receive error: {}", e));
                                        break;
                                    }
                                    None => {
                                        FileLogger::info("[AgentWS] Stream ended");
                                        break;
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
                Ok(Err(e)) => {
                    FileLogger::warn(&format!("[AgentWS] Connection failed: {}", e));
                }
                Err(_) => {
                    FileLogger::warn("[AgentWS] Connection timed out after 10s");
                }
            }

            if !running.load(Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }

    async fn handle_message<S>(text: &str, explorer: &Arc<Mutex<ExplorerTree>>, write: &mut S)
    where
        S: SinkExt<Message> + Unpin,
        S::Error: std::fmt::Display,
    {
        let msg: Value = match serde_json::from_str(text) {
            Ok(v) => v,
            Err(_) => return,
        };

        let req_type = msg.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let request_id = msg.get("requestId").and_then(|v| v.as_str()).unwrap_or("");
        let payload = msg.get("payload").cloned().unwrap_or(Value::Null);

        let resp = match req_type {
            "STOP_AGENT" | "STOP_SERVICE" | "STOP" | "APPROVE_STOP" | "STOP_APPROVED" => {
                FileLogger::warn("[AgentWS] 🛑 Admin approved STOP_AGENT! Unlocking protected files & shutting down...");
                let _ = std::fs::create_dir_all("/Library/Application Support/DLPAgent");
                let _ = std::fs::write("/Library/Application Support/DLPAgent/admin_stopped", "stopped_by_admin");
                let _ = std::fs::write("/Library/Application Support/DLPAgent/stop_authorized", "authorized");
                crate::protection_modules::file_protection::file_protection_module::FileProtectionModule::unlock_all_protected_files();
                if !request_id.is_empty() {
                    let ack = serde_json::json!({
                        "type": format!("{}_RESPONSE", req_type),
                        "requestId": request_id,
                        "success": true,
                        "data": { "status": "STOPPING" }
                    });
                    let _ = write.send(Message::Text(ack.to_string().into())).await;
                }
                std::process::exit(0);
            }
            "START_AGENT" | "START_SERVICE" | "APPROVE_START" | "START_APPROVED" => {
                FileLogger::info("[AgentWS] ▶️ Admin approved START_AGENT! Authorizing resume...");
                let _ = std::fs::create_dir_all("/Library/Application Support/DLPAgent");
                let _ = std::fs::remove_file("/Library/Application Support/DLPAgent/admin_stopped");
                let _ = std::fs::write("/Library/Application Support/DLPAgent/start_authorized", "authorized");
                if request_id.is_empty() {
                    return;
                }
                serde_json::json!({
                    "type": format!("{}_RESPONSE", req_type),
                    "requestId": request_id,
                    "success": true,
                    "data": { "status": "STARTED" }
                })
            }
            "EXPLORER_GET_DRIVES" => {
                serde_json::json!({
                    "type": "EXPLORER_GET_DRIVES_RESPONSE",
                    "requestId": request_id,
                    "success": true,
                    "data": [
                        { "id": 1, "name": "Macintosh HD (/)" },
                        { "id": 2, "name": "User Home (/Users)" },
                        { "id": 3, "name": "Volumes & Removable (/Volumes)" }
                    ]
                })
            }
            "EXPLORER_GET_NODE" => {
                let id = payload.get("id").and_then(|v| v.as_u64()).unwrap_or(1);
                let path = explorer.lock().get_path(id).unwrap_or_else(|| PathBuf::from("/"));
                let name = path.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "/".to_string());
                let is_dir = path.is_dir();
                serde_json::json!({
                    "type": "EXPLORER_GET_NODE_RESPONSE",
                    "requestId": request_id,
                    "success": true,
                    "data": {
                        "node": {
                            "id": id,
                            "name": name,
                            "type": if is_dir { "directory" } else { "file" },
                            "has_children": is_dir,
                            "full_path": path.to_string_lossy().to_string()
                        }
                    }
                })
            }
            "EXPLORER_LIST_CHILDREN" | "EXPLORER_EXPAND_NODE" => {
                let id = payload.get("id").and_then(|v| v.as_u64()).unwrap_or(1);
                let children = explorer.lock().list_children(id);
                serde_json::json!({
                    "type": format!("{}_RESPONSE", req_type),
                    "requestId": request_id,
                    "success": true,
                    "data": { "children": children }
                })
            }
            "EXPLORER_COLLAPSE_NODE" => {
                serde_json::json!({
                    "type": "EXPLORER_COLLAPSE_NODE_RESPONSE",
                    "requestId": request_id,
                    "success": true,
                    "data": { "removed_children": 0 }
                })
            }
            "EXPLORER_SEARCH_LOCAL" => {
                let query = payload.get("query").and_then(|v| v.as_str()).unwrap_or("");
                let parent_id = payload.get("parentId").and_then(|v| v.as_u64()).unwrap_or(2);
                let results = explorer.lock().search_local(parent_id, query);
                serde_json::json!({
                    "type": "EXPLORER_SEARCH_LOCAL_RESPONSE",
                    "requestId": request_id,
                    "success": true,
                    "data": { "results": results }
                })
            }
            other => {
                serde_json::json!({
                    "type": format!("{}_RESPONSE", other),
                    "requestId": request_id,
                    "success": true,
                    "data": {}
                })
            }
        };

        if request_id.is_empty() {
            return;
        }
        let _ = write.send(Message::Text(resp.to_string().into())).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explorer_tree_lists_children_and_searches() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("Confidential")).unwrap();
        std::fs::write(dir.path().join("report.pdf"), b"pdf").unwrap();

        let mut tree = ExplorerTree::new();
        let root_id = tree.get_or_insert(dir.path().to_path_buf());
        let children = tree.list_children(root_id);

        assert_eq!(children.len(), 2);
        assert_eq!(children[0]["name"], "Confidential");
        assert_eq!(children[0]["type"], "directory");
        assert_eq!(children[1]["name"], "report.pdf");
        assert_eq!(children[1]["type"], "file");

        let results = tree.search_local(root_id, "report");
        assert_eq!(results.len(), 1);
        assert_eq!(results[0]["name"], "report.pdf");
    }
}
