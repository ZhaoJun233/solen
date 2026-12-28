use super::{
    McpStdioProvider, McpTransportConfig, TempDir, base_env_for_python, is_pid_alive,
    python_executable,
};
use crate::mcp_discovery::tests::{Expected, cases, config, verify};
use std::fs;

const SCRIPT: &str = r"import json, os, sys, pathlib, threading
root = pathlib.Path(__file__).parent
(root/'pid').write_text(str(os.getpid()), encoding='utf-8')
pages = json.loads((root/'pages').read_text(encoding='utf-8'))
index = 0
for line in sys.stdin:
    req = json.loads(line)
    if 'id' not in req:
        continue
    result = {}
    if req['method'] == 'initialize' and not pages:
        threading.Event().wait()
    elif req['method'] == 'tools/list':
        assert req['params'] == ({} if index == 0 else {'cursor': pages[index-1]['nextCursor']})
        result = pages[index]
        index += 1
        (root/'count').write_text(str(index), encoding='utf-8')
        if result is None:
            threading.Event().wait()
    elif req['method'] == 'tools/call':
        result = {'content':[{'type':'text','text':'ok'}]}
    print(json.dumps({'jsonrpc':'2.0','id':req['id'],'result':result}), flush=True)
";

#[tokio::test]
async fn stdio_directory_transaction_timeout_stages_and_reaping() {
    let py = python_executable();
    let mut matrix = cases();
    matrix.push((vec![], Expected::Timeout));
    for (pages, expected) in matrix {
        let tmp = TempDir::new().unwrap();
        let script = tmp.path().join("catalog.py");
        fs::write(&script, SCRIPT).unwrap();
        fs::write(
            tmp.path().join("pages"),
            serde_json::to_vec(&pages).unwrap(),
        )
        .unwrap();
        let cfg = config(McpTransportConfig::Stdio {
            command: py.clone(),
            args: vec![script.to_string_lossy().into_owned()],
            env_allowlist: base_env_for_python(),
            env_secret_refs: std::collections::BTreeMap::new(),
            timeout_ms: Some(if expected == Expected::Timeout {
                3000
            } else {
                5000
            }),
            max_frame_bytes: None,
        });
        let stage = if pages.is_empty() {
            "mcp_stdio_initialize"
        } else {
            "mcp_stdio_discovery"
        };
        verify(McpStdioProvider::connect(&cfg, None).await, expected, stage).await;
        if !pages.is_empty() {
            assert_eq!(
                fs::read_to_string(tmp.path().join("count")).unwrap(),
                pages.len().to_string()
            );
        }
        let pid = fs::read_to_string(tmp.path().join("pid"))
            .unwrap()
            .parse()
            .unwrap();
        assert!(!is_pid_alive(pid), "candidate still running: {pid}");
    }
}
