use super::{
    STDIO_SCRIPT, assert_pid_dead, python_executable, stdio_server_config, tool_ctx,
    wait_for_pid_pair, wait_for_pids_in_file,
};
use serde_json::json;
use solen_core::{error::SolenError, policy::ToolMutability, ports::ToolProvider};
use solen_plugins::McpStdioProvider;

#[tokio::test]
async fn stdio_deadlines_identify_the_blocked_exchange() {
    let python = python_executable();
    for (variant, stage) in [
        ("initialize", "mcp_stdio_initialize"),
        ("tools/list", "mcp_stdio_discovery"),
        ("hang", "mcp_stdio"),
    ] {
        let tmp = tempfile::tempdir().expect("tempdir");
        let script = tmp.path().join("stages.py");
        std::fs::write(&script, STDIO_SCRIPT).expect("write script");
        let pids = tmp.path().join("child");
        let cfg = stdio_server_config(
            "stage",
            &python,
            &script,
            variant,
            4_000,
            &["stdio.hang"],
            &pids,
        );
        let connected = McpStdioProvider::connect(&cfg, None).await;
        let error = if variant == "hang" {
            let provider = connected.expect("discovery");
            let pair = tmp.path().join("pair");
            let error = provider
                .call(
                    &tool_ctx(1, ToolMutability::ReadOnly),
                    "stdio.hang",
                    json!({"pid_file":pair}),
                )
                .await
                .expect_err("hang");
            let (_, grandchild) = wait_for_pid_pair(&pair).await;
            assert_pid_dead(grandchild, "grandchild").await;
            error
        } else {
            connected.expect_err("blocked handshake or discovery")
        };
        assert_eq!(error, SolenError::Timeout { component: stage });
        let pid = wait_for_pids_in_file(&pids, 1).await;
        assert_pid_dead(*pid.first().expect("child"), stage).await;
    }
}
