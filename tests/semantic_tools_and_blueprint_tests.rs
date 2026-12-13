//! End-to-end tests for semantic prompt intent extraction (`Action x Subject`),
//! workflow sequence detection, concrete tool recommendations, `tracepoint blueprint`,
//! and `tracepoint data location|stats|export|delete`.

use chrono::{Duration, TimeZone, Utc};
use serde_json::json;
use std::process::Command;
use tempfile::TempDir;

use tracepoint::analysis::run_full_analysis;
use tracepoint::config::AppConfig;
use tracepoint::database::Database;
use tracepoint::ingestion::{persist_event_envelope, IngestOutcome};
use tracepoint::opportunities::render_tool_blueprint;
use tracepoint::providers::registry::ProviderRegistry;

#[test]
fn semantic_ui_and_api_docs_prompts_generate_concrete_tool_proposals_without_storing_prompts() {
    let mut db = Database::open_in_memory().unwrap();
    let config = AppConfig::default();
    let registry = ProviderRegistry::new();
    let salt = "semantic-salt";
    let now = Utc.with_ymd_and_hms(2026, 12, 13, 20, 0, 0).unwrap();

    // 5 sessions across 3 days, 2 projects, and 3 providers where the developer
    // repeatedly verifies UI layouts after edits (in both English and Turkish).
    let ui_sessions = [
        ("claude-code", "ui-s1", "/work/conire", 4, "Please verify the mobile UI layout and responsive screens after the edit — secret_ui_token_999"),
        ("codex", "ui-s2", "/work/conire", 3, "UI ekranlarını kontrol et, responsive tasarım düzenini doğrula"),
        ("antigravity", "ui-s3", "/work/other-app", 2, "Check visual UI component layout regression across screen viewports"),
        ("claude-code", "ui-s4", "/work/conire", 1, "Inspect mobile UI screen design again, it is still broken"),
        ("codex", "ui-s5", "/work/other-app", 1, "Verify frontend UI layout changes across desktop and mobile screen"),
    ];

    for (prov, sid, cwd, days_ago, prompt_text) in ui_sessions {
        let adapter = registry.find(prov).unwrap();
        let base_ts = now - Duration::days(days_ago);

        let prompt_payload = match prov {
            "antigravity" => json!({
                "conversationId": sid,
                "workspacePaths": [cwd],
                "hookEventName": "UserPromptSubmit",
                "prompt": prompt_text
            }),
            _ => json!({
                "session_id": sid,
                "cwd": cwd,
                "hook_event_name": "UserPromptSubmit",
                "prompt": prompt_text
            }),
        };
        let mut p_env = adapter
            .parse_event(&prompt_payload.to_string(), Some("UserPromptSubmit"), salt)
            .unwrap();
        p_env.timestamp = base_ts.to_rfc3339();
        assert!(matches!(
            persist_event_envelope(&mut db, p_env).unwrap(),
            IngestOutcome::Stored(_)
        ));

        // Follow with a file edit + browser check in the same session to trigger ui_edit_verify_loop.
        let edit_payload = match prov {
            "antigravity" => json!({
                "conversationId": sid,
                "workspacePaths": [cwd],
                "hookEventName": "PostToolUse",
                "toolCall": {"name": "write_file", "args": {"file_path": "/work/conire/App.tsx"}}
            }),
            _ => json!({
                "session_id": sid,
                "cwd": cwd,
                "hook_event_name": "PostToolUse",
                "tool_name": "Edit",
                "tool_input": {"file_path": "/work/conire/App.tsx"}
            }),
        };
        let mut e_env = adapter
            .parse_event(&edit_payload.to_string(), Some("PostToolUse"), salt)
            .unwrap();
        e_env.timestamp = (base_ts + Duration::seconds(15)).to_rfc3339();
        let _ = persist_event_envelope(&mut db, e_env).unwrap();

        let browser_payload = match prov {
            "antigravity" => json!({
                "conversationId": sid,
                "workspacePaths": [cwd],
                "hookEventName": "PostToolUse",
                "toolCall": {"name": "browser_subagent", "args": {}}
            }),
            _ => json!({
                "session_id": sid,
                "cwd": cwd,
                "hook_event_name": "PostToolUse",
                "tool_name": "browser",
                "tool_input": {}
            }),
        };
        let mut b_env = adapter
            .parse_event(&browser_payload.to_string(), Some("PostToolUse"), salt)
            .unwrap();
        b_env.timestamp = (base_ts + Duration::seconds(30)).to_rfc3339();
        let _ = persist_event_envelope(&mut db, b_env).unwrap();
    }

    run_full_analysis(&mut db, &config).unwrap();

    // Verify zero raw prompt text was persisted anywhere in events.
    let events = db.list_events(None).unwrap();
    for ev in &events {
        assert!(!ev.metadata_json.contains("secret_ui_token_999"));
        assert!(!ev.metadata_json.contains("ekranlarını"));
        assert!(!ev.metadata_json.contains("App.tsx"));
    }

    // Verify semantic task intent AND workflow loop patterns were detected across 3 providers.
    let patterns = db.list_patterns(false).unwrap();
    assert!(
        patterns.iter().any(|p| p.observation_type == "recurring_task_intent"
            && p.category == "verify_ui_layout"
            && p.providers.len() == 3),
        "Expected cross-provider verify_ui_layout task intent pattern; got: {:?}",
        patterns
    );
    assert!(
        patterns.iter().any(|p| p.observation_type == "workflow_sequence"
            && p.category == "ui_edit_verify_loop"),
        "Expected ui_edit_verify_loop workflow sequence pattern"
    );

    // Verify concrete UI Verification (Plugin / Skill / Helper) proposal & agent-ready blueprint.
    let opps = db.list_opportunities(None).unwrap();
    let ui_opp = opps
        .iter()
        .find(|o| o.title.contains("UI Change & Layout Verification"))
        .expect("Expected concrete UI Verification recommendation");
    assert_eq!(ui_opp.supporting_evidence.recommended_tool_kind, "plugin_or_skill");
    assert!(ui_opp
        .supporting_evidence
        .recommended_tool_proposal
        .contains("Playwright"));
    assert!(!ui_opp.supporting_evidence.personal_workflow_benefit.is_empty());

    let blueprint = render_tool_blueprint(ui_opp);
    assert!(blueprint.contains("# Tracepoint Tool Blueprint:"));
    assert!(blueprint.contains("Draft `SKILL.md` Starter"));
    assert!(blueprint.contains("External market demand has not been validated."));
    assert!(!blueprint.contains("secret_ui_token_999"));
}

#[test]
fn repeated_concise_instruction_and_gemini_ui_thrash_generate_rule_and_skill_blueprints() {
    let mut db = Database::open_in_memory().unwrap();
    let config = AppConfig::default();
    let registry = ProviderRegistry::new();
    let salt = "habits-thrash-salt";
    let now = Utc.with_ymd_and_hms(2026, 12, 13, 22, 0, 0).unwrap();

    // Scenario A: Repeatedly telling Claude "kısa cevap ver" / "be concise" across 5 sessions & 3 days.
    let claude = registry.find("claude-code").unwrap();
    let concise_prompts = [
        "Kısa cevap ver lütfen, bu fonksiyon ne yapıyor?",
        "Uzun yazma, kısaca özetle",
        "Be concise, just explain the error",
        "Kısa tut, 2 cümlede anlat",
        "Keep it short, what changed?",
    ];
    for (i, prompt) in concise_prompts.iter().enumerate() {
        let payload = json!({
            "session_id": format!("concise-s{}", i),
            "cwd": "/work/app-a",
            "hook_event_name": "UserPromptSubmit",
            "prompt": prompt
        })
        .to_string();
        let mut env = claude.parse_event(&payload, None, salt).unwrap();
        env.timestamp = (now - Duration::days((i % 3) as i64)).to_rfc3339();
        persist_event_envelope(&mut db, env).unwrap();
    }

    // Scenario B: Gemini CLI repeatedly editing UI design and breaking layout ("bozuldu", "geri al").
    let gemini = registry.find("gemini-cli").unwrap();
    for i in 0..5 {
        let base_ts = now - Duration::days((i % 3) as i64);
        let sid = format!("gem-thrash-s{}", i);

        // Prompt mentioning UI design
        let p1 = json!({
            "session_id": sid,
            "cwd": "/work/conire",
            "hook_event_name": "BeforeAgent",
            "timestamp": base_ts.to_rfc3339(),
            "prompt": "Ana ekran tasarım düzenini güncelle"
        })
        .to_string();
        persist_event_envelope(&mut db, gemini.parse_event(&p1, None, salt).unwrap()).unwrap();

        // 4 rapid file writes in the same session
        for w in 0..4 {
            let edit = json!({
                "session_id": sid,
                "cwd": "/work/conire",
                "hook_event_name": "AfterTool",
                "timestamp": (base_ts + Duration::seconds(10 + w * 10)).to_rfc3339(),
                "tool_name": "replace",
                "tool_input": {"file_path": "/work/conire/src/Screen.tsx"},
                "tool_response": {"returnDisplay": "ok"}
            })
            .to_string();
            persist_event_envelope(&mut db, gemini.parse_event(&edit, None, salt).unwrap()).unwrap();
        }

        // Turkish regression / revert prompt ("bozuldu, geri al")
        let p2 = json!({
            "session_id": sid,
            "cwd": "/work/conire",
            "hook_event_name": "BeforeAgent",
            "timestamp": (base_ts + Duration::seconds(60)).to_rfc3339(),
            "prompt": "Tasarım yine bozuldu, eski haline geri al ve tekrar yap"
        })
        .to_string();
        persist_event_envelope(&mut db, gemini.parse_event(&p2, None, salt).unwrap()).unwrap();
    }

    run_full_analysis(&mut db, &config).unwrap();

    // Ensure raw Turkish prompt strings were NEVER stored in SQLite.
    for ev in db.list_events(None).unwrap() {
        assert!(!ev.metadata_json.contains("Kısa cevap"));
        assert!(!ev.metadata_json.contains("bozuldu"));
        assert!(!ev.metadata_json.contains("Screen.tsx"));
    }

    let opps = db.list_opportunities(None).unwrap();

    // 1. Concise-response rule recommendation with ready-to-paste CLAUDE.md snippet.
    let rule_opp = opps
        .iter()
        .find(|o| o.title.contains("Concise Response Rule"))
        .expect("Expected Concise Response Rule recommendation");
    assert_eq!(rule_opp.supporting_evidence.recommended_tool_kind, "agent_rule");
    let rule_bp = render_tool_blueprint(rule_opp);
    assert!(rule_bp.contains("CLAUDE.md"));
    assert!(rule_bp.contains("## Workflow Preference"));

    // 2. UI design thrash guardrail recommending plugin + SKILL.md starter.
    let thrash_opp = opps
        .iter()
        .find(|o| o.title.contains("UI Stability Guardrail"))
        .expect("Expected UI Stability Guardrail recommendation for Gemini edit thrash");
    assert_eq!(
        thrash_opp.supporting_evidence.recommended_tool_kind,
        "plugin_or_skill"
    );
    let thrash_bp = render_tool_blueprint(thrash_opp);
    assert!(thrash_bp.contains("Playwright"));
    assert!(thrash_bp.contains("Draft `SKILL.md` Starter"));
}

#[test]
fn cli_blueprint_and_data_subcommands_work_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("tp_home");
    let bin = env!("CARGO_BIN_EXE_tracepoint");

    // Initialize and seed 5 API docs sessions across 3 days directly into DB.
    assert!(Command::new(bin)
        .arg("init")
        .env("TRACEPOINT_HOME", &home)
        .status()
        .unwrap()
        .success());

    let now = Utc::now();
    {
        let mut db = Database::open(&home.join("tracepoint.db")).unwrap();
        let registry = ProviderRegistry::new();
        let adapter = registry.find("claude-code").unwrap();
        for i in 0..5 {
            let payload = json!({
                "session_id": format!("doc-s{}", i),
                "cwd": if i % 2 == 0 { "/work/api-a" } else { "/work/api-b" },
                "hook_event_name": "UserPromptSubmit",
                "prompt": "Generate OpenAPI api docs and request examples for our new endpoints"
            })
            .to_string();
            let mut env = adapter.parse_event(&payload, None, "salt").unwrap();
            env.timestamp = (now - Duration::days((i % 3) as i64)).to_rfc3339();
            persist_event_envelope(&mut db, env).unwrap();
        }
    }

    // 1. `tracepoint data location`
    let loc_out = Command::new(bin)
        .args(["data", "location"])
        .env("TRACEPOINT_HOME", &home)
        .output()
        .unwrap();
    assert!(loc_out.status.success());
    assert!(String::from_utf8_lossy(&loc_out.stdout).contains("tracepoint.db"));

    // 2. `tracepoint data stats`
    let stats_out = Command::new(bin)
        .args(["data", "stats"])
        .env("TRACEPOINT_HOME", &home)
        .output()
        .unwrap();
    assert!(stats_out.status.success());
    assert!(String::from_utf8_lossy(&stats_out.stdout).contains("claude-code"));

    // 3. `tracepoint data export` returns valid sanitized JSON with generated opportunity
    let export_out = Command::new(bin)
        .args(["data", "export"])
        .env("TRACEPOINT_HOME", &home)
        .output()
        .unwrap();
    assert!(export_out.status.success());
    let exported: serde_json::Value =
        serde_json::from_slice(&export_out.stdout).expect("export must be valid JSON");
    let opps = exported["opportunities"].as_array().unwrap();
    assert!(!opps.is_empty());
    let opp_id = opps[0]["id"].as_str().unwrap();

    // 4. `tracepoint blueprint <opp_id>`
    let bp_file = tmp.path().join("brief.md");
    let bp_out = Command::new(bin)
        .args(["blueprint", opp_id, "--output", bp_file.to_str().unwrap()])
        .env("TRACEPOINT_HOME", &home)
        .output()
        .unwrap();
    assert!(bp_out.status.success());
    assert!(bp_file.exists());
    let bp_text = String::from_utf8_lossy(&bp_out.stdout);
    assert!(bp_text.contains("# Tracepoint Tool Blueprint:"));
    assert!(bp_text.contains("API Docs & Request Example Generator"));

    // 5. `tracepoint data delete` requires explicit confirmation
    let del_refused = Command::new(bin)
        .args(["data", "delete"])
        .env("TRACEPOINT_HOME", &home)
        .output()
        .unwrap();
    assert!(!del_refused.status.success());
    assert!(home.join("tracepoint.db").exists());

    let del_ok = Command::new(bin)
        .args(["data", "delete", "--confirm-delete-all-data"])
        .env("TRACEPOINT_HOME", &home)
        .output()
        .unwrap();
    assert!(del_ok.status.success());
    assert!(!home.join("tracepoint.db").exists());
}
