//! 四个 MCP 工具通过官方 SDK 的 stdio 传输复用 CLI 编译和工单库。

use crate::bridge::cli::{run_compile, CompileArgs, FrontendKind, OutputFormat};
use crate::evolve::suggestions::{StoreError, SuggestionStatus, SuggestionStore};
use rmcp::{
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, Implementation, ProtocolVersion, ServerCapabilities, ServerConfig},
    schemars, tool, tool_handler, tool_router, ErrorData, ServerHandler, ServiceExt,
};
use serde::Deserialize;
use serde_json::json;

struct Hedwig {
    store_path: String,
    tool_router: ToolRouter<Self>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Ticket {
    /// list_suggestions 返回的能力 ID。
    id: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Compile {
    /// 输入文件路径。
    input: String,
    frontend: Option<FrontendKind>,
    workspace_root: Option<String>,
    program: Option<String>,
    program_type: Option<String>,
    format: Option<OutputFormat>,
    rule_out: Option<String>,
    report_out: Option<String>,
}

type ToolResult = Result<CallToolResult, ErrorData>;

#[tool_router]
impl Hedwig {
    #[tool(description = "按 ID 列出待确认工单")]
    fn list_suggestions(&self) -> ToolResult {
        let items = self.store()?.pending().map_err(store_error)?;
        let suggestions: Vec<_> = items
            .iter()
            .map(|s| {
                json!({
                    "id": s.capability.id(),
                    "kind": s.kind.as_str(),
                    "status": s.status.as_str(),
                    "origin": s.origin.as_str(),
                    "capability": s.capability.to_string(),
                })
            })
            .collect();
        Ok(CallToolResult::structured(
            json!({ "suggestions": suggestions }),
        ))
    }

    #[tool(description = "确认工单并返回能力")]
    fn confirm_suggestion(&self, Parameters(Ticket { id }): Parameters<Ticket>) -> ToolResult {
        let cap = self
            .store()?
            .resolve(&id, SuggestionStatus::Confirmed)
            .map_err(store_error)?;
        Ok(CallToolResult::structured(json!({
            "id": id, "status": "confirmed", "capability": cap.to_string(),
        })))
    }

    #[tool(description = "拒绝工单并记录终态")]
    fn reject_suggestion(&self, Parameters(Ticket { id }): Parameters<Ticket>) -> ToolResult {
        self.store()?
            .resolve(&id, SuggestionStatus::Rejected)
            .map_err(store_error)?;
        Ok(CallToolResult::structured(
            json!({ "id": id, "status": "rejected" }),
        ))
    }

    #[tool(description = "用 CLI 的编译管线生成规则和报告")]
    fn compile(&self, Parameters(request): Parameters<Compile>) -> ToolResult {
        let mut args = CompileArgs::new(
            request.input,
            request.workspace_root.unwrap_or_else(|| "/".into()),
        );
        args.program = request.program.unwrap_or_default();
        args.program_type = request.program_type.unwrap_or_default();
        args.frontend = request.frontend.unwrap_or(args.frontend);
        args.format = request.format.unwrap_or(args.format);
        args.rule_out = request.rule_out.unwrap_or(args.rule_out);
        args.report_out = request.report_out.unwrap_or(args.report_out);
        run_compile(&args).map_err(|e| {
            ErrorData::internal_error(
                format!(
                    "{e}（当前前端: {}；源码/配置/ELF 输入请用 frontend 参数指定）",
                    args.frontend.as_str()
                ),
                None,
            )
        })?;
        Ok(CallToolResult::structured(json!({
            "ok": true, "frontend": args.frontend.as_str(), "rules": args.rule_out, "report": args.report_out,
        })))
    }

    fn store(&self) -> Result<SuggestionStore, ErrorData> {
        SuggestionStore::open(&self.store_path).map_err(store_error)
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for Hedwig {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_protocol_version(ProtocolVersion::V_2025_03_26)
            .with_server_info(Implementation::new("hedwig", env!("CARGO_PKG_VERSION")))
    }
}

fn store_error(error: StoreError) -> ErrorData {
    match error {
        StoreError::UnknownSuggestion(_) | StoreError::AlreadyResolved(_) => {
            ErrorData::invalid_params(error.to_string(), None)
        }
        other => ErrorData::internal_error(other.to_string(), None),
    }
}

/// 保持命令同步入口，异步运行时只用于 stdio 传输。
pub(super) fn serve(store_path: String) -> Result<(), Box<dyn std::error::Error>> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            Hedwig {
                store_path,
                tool_router: Hedwig::tool_router(),
            }
            .serve(rmcp::transport::stdio())
            .await?
            .waiting()
            .await?;
            Ok(())
        })
}
