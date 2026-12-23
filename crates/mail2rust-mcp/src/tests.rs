use super::*;

#[test]
fn test_tools_manifest_structure() {
    let manifest = get_tools_manifest();
    let tools = manifest.as_array().expect("Tools must be an array");
    assert_eq!(tools.len(), 15);

    let names: Vec<&str> = tools
        .iter()
        .filter_map(|t| t.get("name").and_then(|n| n.as_str()))
        .collect();

    for expected in [
        "mail2rust_sniff",
        "mail2rust_validate_pst",
        "mail2rust_convert",
        "mail2rust_audit",
        "mail2rust_split",
        "mail2rust_merge",
        "mail2rust_nk2_inspect",
        "mail2rust_nk2_edit",
        "mail2rust_outlook_attach",
        "mail2rust_outlook_attach_extract",
        "mail2rust_outlook_attach_strip",
        "mail2rust_outlook_stats",
        "mail2rust_outlook_contacts",
        "mail2rust_office_addins",
        "mail2rust_office_addins_toggle",
    ] {
        assert!(names.contains(&expected), "Missing MCP tool {expected}");
    }

    // Verify mail2rust_outlook_attach_extract is advertised as mutating (readOnlyHint: false)
    let attach_extract_tool = tools
        .iter()
        .find(|t| t["name"] == "mail2rust_outlook_attach_extract")
        .expect("mail2rust_outlook_attach_extract in manifest");
    assert_eq!(attach_extract_tool["annotations"]["readOnlyHint"], false);
    assert_eq!(attach_extract_tool["annotations"]["destructiveHint"], true);
}

#[test]
fn test_handle_initialize() {
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05"
        }
    });
    let resp = handle_jsonrpc_request(&req).expect("Response expected");
    assert_eq!(resp["id"], 1);
    assert_eq!(resp["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(resp["result"]["serverInfo"]["name"], "mail2rust-mcp");
    assert_eq!(resp["result"]["serverInfo"]["version"], env!("CARGO_PKG_VERSION"));
}

#[test]
fn test_handle_tools_list() {
    let req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    });
    let resp = handle_jsonrpc_request(&req).expect("Response expected");
    assert_eq!(resp["id"], 2);
    let tools = resp["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 15);
    for t in tools {
        assert!(t.get("annotations").is_some(), "Missing annotations on {}", t["name"]);
    }
}

#[test]
fn test_outlook_tools_and_policy_gate_32003() {
    let temp = tempfile::tempdir().unwrap();
    let fx = mail2rust_outlook::fixtures::generate_all_outlook_fixtures(temp.path()).unwrap();

    // Read-only NK2 inspect succeeds under default ReadOnlyOnly
    let inspect_req = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "mail2rust_nk2_inspect",
            "arguments": { "path": fx.nk2_path.to_string_lossy() }
        }
    });
    let inspect_resp = handle_jsonrpc_request(&inspect_req).unwrap();
    assert_eq!(inspect_resp["result"]["isError"], false);

    // Mutating NK2 edit under default ReadOnlyOnly returns -32003
    let edit_req = json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {
            "name": "mail2rust_nk2_edit",
            "arguments": {
                "path": fx.nk2_path.to_string_lossy(),
                "dedup": true,
                "confirm_destructive": true
            }
        }
    });
    let denied_ro = handle_jsonrpc_request(&edit_req).unwrap();
    assert_eq!(denied_ro["error"]["code"], -32003);

    // Mutating Office toggle under ReadOnlyOnly returns -32003
    let toggle_req = json!({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "tools/call",
        "params": {
            "name": "mail2rust_office_addins_toggle",
            "arguments": { "prog_id": "Titan.OutlookAddin", "enable": false, "confirm_destructive": true }
        }
    });
    let denied_toggle = handle_jsonrpc_request(&toggle_req).unwrap();
    assert_eq!(denied_toggle["error"]["code"], -32003);

    // Mutating under AllowMutating without confirm_destructive=true still returns -32003
    let no_confirm_req = json!({
        "jsonrpc": "2.0",
        "id": 13,
        "method": "tools/call",
        "params": {
            "name": "mail2rust_nk2_edit",
            "arguments": { "path": fx.nk2_path.to_string_lossy(), "dedup": true }
        }
    });
    let denied_no_confirm = handle_jsonrpc_request_with_policy(&no_confirm_req, PolicyMode::AllowMutating).unwrap();
    assert_eq!(denied_no_confirm["error"]["code"], -32003);

    // Mutating under AllowMutating with confirm_destructive=true succeeds
    let ok_edit = handle_jsonrpc_request_with_policy(&edit_req, PolicyMode::AllowMutating).unwrap();
    assert_eq!(ok_edit["result"]["isError"], false);

    // Read-only Office addins offline regf scan works
    let off_req = json!({
        "jsonrpc": "2.0",
        "id": 14,
        "method": "tools/call",
        "params": {
            "name": "mail2rust_office_addins",
            "arguments": {
                "hives": [fx.ntuser_dat_path.to_string_lossy(), fx.software_hive_path.to_string_lossy()],
                "appdata_microsoft": fx.appdata_microsoft_dir.to_string_lossy()
            }
        }
    });
    let off_resp = handle_jsonrpc_request(&off_req).unwrap();
    assert_eq!(off_resp["result"]["isError"], false);
}

#[test]
fn test_handle_unknown_method() {
    let req = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "non_existent_method"
    });
    let resp = handle_jsonrpc_request(&req).expect("Response expected");
    assert_eq!(resp["error"]["code"], -32601);
}

#[test]
fn test_tools_call_sniff_and_validate_e2e() {
    let cargo_manifest = env!("CARGO_MANIFEST_DIR");
    let workspace_root = Path::new(cargo_manifest)
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");

    let sample_pst = workspace_root.join("samples/pst/sample_unicode.pst");
    let sample_mbox = workspace_root.join("samples/mbox/sample_mailbox.mbox");

    // 1. Sniff Mbox
    let sniff_res =
        call_tool("mail2rust_sniff", &json!({ "path": sample_mbox.to_string_lossy() })).expect("Sniff must succeed");
    assert_eq!(sniff_res["enum_variant"], "Mbox");

    // 2. Sniff PST
    let sniff_pst =
        call_tool("mail2rust_sniff", &json!({ "path": sample_pst.to_string_lossy() })).expect("Sniff PST must succeed");
    assert_eq!(sniff_pst["enum_variant"], "Pst");

    // 3. Validate PST
    let val_pst = call_tool(
        "mail2rust_validate_pst",
        &json!({ "path": sample_pst.to_string_lossy() }),
    )
    .expect("Validate PST must succeed");
    assert_eq!(val_pst["is_valid"], true);
    assert_eq!(val_pst["crc_match"], true);
}

#[test]
fn test_tools_call_convert_audit_and_merge_e2e() {
    let cargo_manifest = env!("CARGO_MANIFEST_DIR");
    let workspace_root = Path::new(cargo_manifest)
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");
    let sample_mbox = workspace_root.join("samples/mbox/sample_mailbox.mbox");

    let temp_dir = tempfile::tempdir().expect("tempdir");
    let dest_pst = temp_dir.path().join("converted.pst");
    let dest_csv = temp_dir.path().join("audit.csv");
    let split_dir = temp_dir.path().join("splits");

    // 1. Convert MBOX -> PST
    let conv_res = call_tool(
        "mail2rust_convert",
        &json!({
            "source": sample_mbox.to_string_lossy(),
            "destination": dest_pst.to_string_lossy(),
            "target_format": "pst",
            "dedup": true
        }),
    )
    .expect("Convert must succeed");
    assert_eq!(conv_res["status"], "success");
    assert!(conv_res["messages_written"].as_u64().unwrap() > 0);

    // 2. Validate newly generated PST
    let val_res = call_tool("mail2rust_validate_pst", &json!({ "path": dest_pst.to_string_lossy() }))
        .expect("Validate converted PST must succeed");
    assert_eq!(val_res["is_valid"], true);
    assert_eq!(val_res["crc_match"], true);

    // 3. Audit PST
    let audit_res = call_tool(
        "mail2rust_audit",
        &json!({
            "path": dest_pst.to_string_lossy(),
            "case_number": "CASE-TEST",
            "examiner": "MCP-Agent",
            "bates_prefix": "EVIDENCE",
            "output_csv": dest_csv.to_string_lossy()
        }),
    )
    .expect("Audit must succeed");
    assert_eq!(audit_res["case_number"], "CASE-TEST");
    assert!(dest_csv.exists());

    // 4. Split PST
    let split_res = call_tool(
        "mail2rust_split",
        &json!({
            "source": dest_pst.to_string_lossy(),
            "destination_dir": split_dir.to_string_lossy(),
            "max_volume_mb": 5,
            "target_format": "mbox"
        }),
    )
    .expect("Split must succeed");
    assert!(split_res["volumes_count"].as_u64().unwrap() > 0);

    // 5. JSON-RPC Dispatch test
    let jsonrpc_req = json!({
        "jsonrpc": "2.0",
        "id": 100,
        "method": "tools/call",
        "params": {
            "name": "mail2rust_sniff",
            "arguments": {
                "path": dest_pst.to_string_lossy()
            }
        }
    });
    let rpc_resp = handle_jsonrpc_request(&jsonrpc_req).expect("Response expected");
    assert_eq!(rpc_resp["id"], 100);
    assert_eq!(rpc_resp["result"]["isError"], false);

    let bad_args = handle_jsonrpc_request(&json!({
        "jsonrpc": "2.0",
        "id": 101,
        "method": "tools/call",
        "params": {
            "name": "mail2rust_sniff",
            "arguments": "not_object"
        }
    }))
    .expect("Response expected");
    assert_eq!(bad_args["error"]["code"], -32602);

    let unknown_tool = handle_jsonrpc_request(&json!({
        "jsonrpc": "2.0",
        "id": 102,
        "method": "tools/call",
        "params": {
            "name": "__nonexistent_mail2rust_tool",
            "arguments": {}
        }
    }))
    .expect("Response expected");
    assert_eq!(unknown_tool["error"]["code"], -32601);

    // 6. Verify PolicyMode::ReadOnlyOnly blocks all disk-writing legacy & attach_extract tools with -32003
    let blocked_pst = temp_dir.path().join("blocked.pst");
    let blocked_split = temp_dir.path().join("blocked_split");
    let blocked_merge = temp_dir.path().join("blocked_merge.pst");
    let blocked_csv = temp_dir.path().join("blocked.csv");
    let blocked_att = temp_dir.path().join("blocked_att");
    for (name, args) in [
        (
            "mail2rust_convert",
            json!({ "source": sample_mbox.to_string_lossy(), "destination": blocked_pst.to_string_lossy(), "confirm_destructive": true }),
        ),
        (
            "mail2rust_split",
            json!({ "source": dest_pst.to_string_lossy(), "destination_dir": blocked_split.to_string_lossy(), "confirm_destructive": true }),
        ),
        (
            "mail2rust_merge",
            json!({ "sources": [dest_pst.to_string_lossy()], "destination": blocked_merge.to_string_lossy(), "confirm_destructive": true }),
        ),
        (
            "mail2rust_audit",
            json!({ "path": dest_pst.to_string_lossy(), "output_csv": blocked_csv.to_string_lossy(), "confirm_destructive": true }),
        ),
        (
            "mail2rust_outlook_attach_extract",
            json!({ "source": dest_pst.to_string_lossy(), "extract_dir": blocked_att.to_string_lossy(), "confirm_destructive": true }),
        ),
    ] {
        let blocked = handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 200,
            "method": "tools/call",
            "params": { "name": name, "arguments": args }
        }))
        .unwrap();
        assert_eq!(
            blocked["error"]["code"], -32003,
            "expected -32003 for {name}: {blocked}"
        );
    }
    assert!(!blocked_pst.exists());
    assert!(!blocked_split.exists());
    assert!(!blocked_merge.exists());
    assert!(!blocked_csv.exists());
    assert!(!blocked_att.exists());

    // Read-only audit WITHOUT output_csv (and with whitespace-only output_csv) succeeds under ReadOnlyOnly
    for (req_id, args) in [
        (201, json!({ "path": dest_pst.to_string_lossy() })),
        (211, json!({ "path": dest_pst.to_string_lossy(), "output_csv": "   " })),
    ] {
        let ro_audit = handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {
                "name": "mail2rust_audit",
                "arguments": args
            }
        }))
        .unwrap();
        assert_eq!(ro_audit["result"]["isError"], false);
    }

    // DryRunOnly blocks non-dry-run (-32003) and allows dry_run=true preview without writing files
    let dry_only_path = temp_dir.path().join("dry_only.pst");
    let dry_only_blocked = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 212,
            "method": "tools/call",
            "params": {
                "name": "mail2rust_convert",
                "arguments": {
                    "source": sample_mbox.to_string_lossy(),
                    "destination": dry_only_path.to_string_lossy(),
                    "confirm_destructive": true
                }
            }
        }),
        PolicyMode::DryRunOnly,
    )
    .unwrap();
    assert_eq!(dry_only_blocked["error"]["code"], -32003);
    assert!(!dry_only_path.exists());

    let dry_only_ok = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 213,
            "method": "tools/call",
            "params": {
                "name": "mail2rust_convert",
                "arguments": {
                    "source": sample_mbox.to_string_lossy(),
                    "destination": dry_only_path.to_string_lossy(),
                    "dry_run": true,
                    "confirm_destructive": true
                }
            }
        }),
        PolicyMode::DryRunOnly,
    )
    .unwrap();
    assert_eq!(dry_only_ok["result"]["isError"], false);
    let dry_payload: Value =
        serde_json::from_str(dry_only_ok["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(dry_payload["dry_run"], true);
    assert_eq!(dry_payload["applied"], false);
    assert!(dry_payload["arguments"].get("confirm_destructive").is_none());
    assert!(!dry_only_path.exists());

    // AllowMutating with dry_run=true (no confirm_destructive) previews without writing
    let allow_dry = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 214,
            "method": "tools/call",
            "params": {
                "name": "mail2rust_audit",
                "arguments": {
                    "path": dest_pst.to_string_lossy(),
                    "output_csv": blocked_csv.to_string_lossy(),
                    "dry_run": true
                }
            }
        }),
        PolicyMode::AllowMutating,
    )
    .unwrap();
    assert_eq!(allow_dry["result"]["isError"], false);
    assert!(!blocked_csv.exists());

    // AllowMutating without confirm_destructive returns -32003, with confirm_destructive=true succeeds
    let allowed_pst = temp_dir.path().join("allowed.pst");
    let conv_no_confirm = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 202,
            "method": "tools/call",
            "params": {
                "name": "mail2rust_convert",
                "arguments": {
                    "source": sample_mbox.to_string_lossy(),
                    "destination": allowed_pst.to_string_lossy()
                }
            }
        }),
        PolicyMode::AllowMutating,
    )
    .unwrap();
    assert_eq!(conv_no_confirm["error"]["code"], -32003);
    assert!(!allowed_pst.exists());

    let conv_ok = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 203,
            "method": "tools/call",
            "params": {
                "name": "mail2rust_convert",
                "arguments": {
                    "source": sample_mbox.to_string_lossy(),
                    "destination": allowed_pst.to_string_lossy(),
                    "confirm_destructive": true
                }
            }
        }),
        PolicyMode::AllowMutating,
    )
    .unwrap();
    assert_eq!(conv_ok["result"]["isError"], false);
    assert!(allowed_pst.is_file());

    // AllowMutating + confirm_destructive=true writes audit CSV
    let audit_ok = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 204,
            "method": "tools/call",
            "params": {
                "name": "mail2rust_audit",
                "arguments": {
                    "path": dest_pst.to_string_lossy(),
                    "output_csv": blocked_csv.to_string_lossy(),
                    "confirm_destructive": true
                }
            }
        }),
        PolicyMode::AllowMutating,
    )
    .unwrap();
    assert_eq!(audit_ok["result"]["isError"], false);
    assert!(blocked_csv.is_file());
}

#[test]
fn test_split_rejects_zero_negative_and_overflowing_max_volume_mb_with_32602() {
    for bad_val in [json!(0), json!(-5), json!(u64::MAX), json!("100")] {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 301,
            "method": "tools/call",
            "params": {
                "name": "mail2rust_split",
                "arguments": {
                    "source": "dummy.mbox",
                    "destination_dir": "out",
                    "max_volume_mb": bad_val,
                    "dry_run": true
                }
            }
        });
        let resp = handle_jsonrpc_request_with_policy(&req, PolicyMode::DryRunOnly).expect("response");
        assert_eq!(
            resp["error"]["code"], -32602,
            "expected -32602 for max_volume_mb={bad_val}: {resp}"
        );
    }

    // Direct call_tool must also fail cleanly without overflow/panic
    assert!(
        call_tool(
            "mail2rust_split",
            &json!({ "source": "dummy.mbox", "destination_dir": "out", "max_volume_mb": 0 })
        )
        .is_err()
    );
    assert!(
        call_tool(
            "mail2rust_split",
            &json!({ "source": "dummy.mbox", "destination_dir": "out", "max_volume_mb": u64::MAX })
        )
        .is_err()
    );
}

#[test]
fn test_initialize_advertises_guap_rollback_and_legacy_schema_precedence() {
    let init_resp = handle_jsonrpc_request(&json!({
        "jsonrpc": "2.0",
        "id": 400,
        "method": "initialize",
        "params": { "protocolVersion": "2024-11-05" }
    }))
    .unwrap();
    assert_eq!(
        init_resp["result"]["capabilities"]["experimental"]["guapRollback"],
        true
    );

    // -32003 policy check MUST precede -32602 schema validation on legacy mutating tools
    for (policy, args) in [
        (PolicyMode::ReadOnlyOnly, json!({})),
        (PolicyMode::DryRunOnly, json!({ "source": 123 })),
        (
            PolicyMode::AllowMutating,
            json!({ "source": 123, "confirm_destructive": "false" }),
        ),
    ] {
        let resp = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 401,
                "method": "tools/call",
                "params": { "name": "mail2rust_convert", "arguments": args }
            }),
            policy,
        )
        .unwrap();
        assert_eq!(resp["error"]["code"], -32003, "expected -32003 for {policy:?}: {resp}");
    }

    // With dry_run=true (policy passes), missing required or invalid type returns -32602
    for (tool, args) in [
        ("mail2rust_sniff", json!({})),
        ("mail2rust_convert", json!({ "source": "a.mbox", "dry_run": true })),
        (
            "mail2rust_convert",
            json!({
                "source": "a.mbox",
                "destination": "b.pst",
                "target_format": "zip",
                "dry_run": true
            }),
        ),
        (
            "mail2rust_merge",
            json!({ "sources": [123], "destination": "m.pst", "dry_run": true }),
        ),
    ] {
        let resp = handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 402,
                "method": "tools/call",
                "params": { "name": tool, "arguments": args }
            }),
            PolicyMode::DryRunOnly,
        )
        .unwrap();
        assert_eq!(resp["error"]["code"], -32602, "expected -32602 for {tool}: {resp}");
    }
}

#[test]
fn test_guap_rollback_policy_matrix_and_legacy_roundtrips() {
    let cargo_manifest = env!("CARGO_MANIFEST_DIR");
    let workspace_root = Path::new(cargo_manifest)
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");
    let sample_mbox = workspace_root.join("samples/mbox/sample_mailbox.mbox");

    let temp_dir = tempfile::tempdir().unwrap();

    // 1. Policy matrix on guap/rollback
    let fake_snap = json!({
        "snapshot_id": "rb-test-1",
        "action": "mail2rust_convert",
        "target": temp_dir.path().join("x.pst").to_string_lossy(),
        "captured_at_utc": "2026-12-01T00:00:00Z",
        "before_state": { "destination": temp_dir.path().join("x.pst").to_string_lossy(), "dest_existed": false },
        "restore_hint": "Remove x.pst",
        "restorable": true
    });
    assert_eq!(
            handle_jsonrpc_request_with_policy(
                &json!({ "jsonrpc": "2.0", "id": 500, "method": "guap/rollback", "params": { "snapshot": fake_snap, "confirm_destructive": true } }),
                PolicyMode::ReadOnlyOnly
            )
            .unwrap()["error"]["code"],
            -32003
        );
    assert_eq!(
        handle_jsonrpc_request_with_policy(
            &json!({ "jsonrpc": "2.0", "id": 501, "method": "guap/rollback", "params": { "snapshot": fake_snap } }),
            PolicyMode::DryRunOnly
        )
        .unwrap()["error"]["code"],
        -32003
    );
    // Unissued fake_snap must be rejected even with dry_run=true
    assert_eq!(
            handle_jsonrpc_request_with_policy(
                &json!({ "jsonrpc": "2.0", "id": 5011, "method": "guap/rollback", "params": { "snapshot": fake_snap, "dry_run": true } }),
                PolicyMode::DryRunOnly
            )
            .unwrap()["error"]["code"],
            -32003
        );
    // Server-issued dry-run preview snapshot succeeds under DryRunOnly with dry_run=true
    let dry_preview_pst = temp_dir.path().join("dry_preview.pst");
    let dry_issue_resp = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 5012,
            "method": "tools/call",
            "params": {
                "name": "mail2rust_convert",
                "arguments": {
                    "source": sample_mbox.to_string_lossy(),
                    "destination": dry_preview_pst.to_string_lossy(),
                    "dry_run": true
                }
            }
        }),
        PolicyMode::DryRunOnly,
    )
    .unwrap();
    let dry_issue_payload: Value =
        serde_json::from_str(dry_issue_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let dry_issued_snap = dry_issue_payload["rollback_snapshot"].clone();
    assert_eq!(
            handle_jsonrpc_request_with_policy(
                &json!({ "jsonrpc": "2.0", "id": 502, "method": "guap/rollback", "params": { "snapshot": dry_issued_snap, "dry_run": true } }),
                PolicyMode::DryRunOnly
            )
            .unwrap()["result"]["structuredContent"]["status"],
            "dry_run"
        );
    assert_eq!(
        handle_jsonrpc_request_with_policy(
            &json!({ "jsonrpc": "2.0", "id": 503, "method": "guap/rollback", "params": { "snapshot": fake_snap } }),
            PolicyMode::AllowMutating
        )
        .unwrap()["error"]["code"],
        -32003
    );

    let non_restorable = json!({
        "snapshot_id": "rb-test-2",
        "action": "mail2rust_convert",
        "target": "x.pst",
        "captured_at_utc": "2026-12-01T00:00:00Z",
        "before_state": {},
        "restore_hint": "Manual",
        "restorable": false
    });
    assert_eq!(
            handle_jsonrpc_request_with_policy(
                &json!({ "jsonrpc": "2.0", "id": 504, "method": "guap/rollback", "params": { "snapshot": non_restorable, "confirm_destructive": true } }),
                PolicyMode::AllowMutating
            )
            .unwrap()["error"]["code"],
            -32602
        );
    // Non-restorable and malformed params still yield -32003 first under ReadOnlyOnly and DryRunOnly (when dry_run != Some(true))
    assert_eq!(
            handle_jsonrpc_request_with_policy(
                &json!({ "jsonrpc": "2.0", "id": 505, "method": "guap/rollback", "params": { "snapshot": non_restorable } }),
                PolicyMode::ReadOnlyOnly
            )
            .unwrap()["error"]["code"],
            -32003
        );
    assert_eq!(
            handle_jsonrpc_request_with_policy(
                &json!({ "jsonrpc": "2.0", "id": 5051, "method": "guap/rollback", "params": { "snapshot": "malformed", "dry_run": "bad" } }),
                PolicyMode::ReadOnlyOnly
            )
            .unwrap()["error"]["code"],
            -32003
        );
    assert_eq!(
        handle_jsonrpc_request_with_policy(
            &json!({ "jsonrpc": "2.0", "id": 5052, "method": "guap/rollback", "params": {} }),
            PolicyMode::DryRunOnly
        )
        .unwrap()["error"]["code"],
        -32003
    );
    assert_eq!(
            handle_jsonrpc_request_with_policy(
                &json!({ "jsonrpc": "2.0", "id": 5053, "method": "guap/rollback", "params": { "snapshot": non_restorable } }),
                PolicyMode::DryRunOnly
            )
            .unwrap()["error"]["code"],
            -32003
        );
    assert_eq!(
            handle_jsonrpc_request_with_policy(
                &json!({ "jsonrpc": "2.0", "id": 5054, "method": "guap/rollback", "params": { "snapshot": "malformed", "dry_run": "bad" } }),
                PolicyMode::DryRunOnly
            )
            .unwrap()["error"]["code"],
            -32003
        );
    assert_eq!(
            handle_jsonrpc_request_with_policy(
                &json!({ "jsonrpc": "2.0", "id": 5055, "method": "guap/rollback", "params": { "snapshot": fake_snap, "dry_run": false } }),
                PolicyMode::DryRunOnly
            )
            .unwrap()["error"]["code"],
            -32003
        );
    // Once dry_run=true is supplied under DryRunOnly, missing snapshot / non-restorable yield -32602
    assert_eq!(
        handle_jsonrpc_request_with_policy(
            &json!({ "jsonrpc": "2.0", "id": 5056, "method": "guap/rollback", "params": { "dry_run": true } }),
            PolicyMode::DryRunOnly
        )
        .unwrap()["error"]["code"],
        -32602
    );
    assert_eq!(
            handle_jsonrpc_request_with_policy(
                &json!({ "jsonrpc": "2.0", "id": 5057, "method": "guap/rollback", "params": { "snapshot": non_restorable, "dry_run": true } }),
                PolicyMode::DryRunOnly
            )
            .unwrap()["error"]["code"],
            -32602
        );

    let unknown_action = json!({
        "snapshot_id": "rb-test-3",
        "action": "mail2rust_nonexistent",
        "target": "x",
        "captured_at_utc": "2026-12-01T00:00:00Z",
        "before_state": {},
        "restore_hint": "none",
        "restorable": true
    });
    assert_eq!(
            handle_jsonrpc_request_with_policy(
                &json!({ "jsonrpc": "2.0", "id": 506, "method": "guap/rollback", "params": { "snapshot": unknown_action, "confirm_destructive": true } }),
                PolicyMode::AllowMutating
            )
            .unwrap()["error"]["code"],
            -32601
        );

    // 2. Round-trip convert + checkpoint cleanup
    let conv_pst = temp_dir.path().join("conv_rb").join("out.pst");
    let conv_chk = temp_dir.path().join("conv.ckpt.json");
    let conv_resp = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 510,
            "method": "tools/call",
            "params": {
                "name": "mail2rust_convert",
                "arguments": {
                    "source": sample_mbox.to_string_lossy(),
                    "destination": conv_pst.to_string_lossy(),
                    "checkpoint_file": conv_chk.to_string_lossy(),
                    "confirm_destructive": true
                }
            }
        }),
        PolicyMode::AllowMutating,
    )
    .unwrap();
    let conv_payload: Value =
        serde_json::from_str(conv_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(conv_pst.is_file());
    assert!(conv_chk.is_file());

    let rb_conv = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 511,
            "method": "guap/rollback",
            "params": { "snapshot": conv_payload["rollback_snapshot"], "confirm_destructive": true }
        }),
        PolicyMode::AllowMutating,
    )
    .unwrap();
    assert_eq!(rb_conv["result"]["structuredContent"]["status"], "rolled_back");
    assert!(!conv_pst.exists());
    assert!(!conv_pst.parent().unwrap().exists());
    assert!(!conv_chk.exists());

    // 3. Round-trip audit CSV (both newly created and pre-existing restored)
    let audit_csv = temp_dir.path().join("audit_rb.csv");
    std::fs::write(&audit_csv, "OLD_HEADER\n1,2\n").unwrap();
    let audit_resp = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 512,
            "method": "tools/call",
            "params": {
                "name": "mail2rust_audit",
                "arguments": {
                    "path": sample_mbox.to_string_lossy(),
                    "output_csv": audit_csv.to_string_lossy(),
                    "confirm_destructive": true
                }
            }
        }),
        PolicyMode::AllowMutating,
    )
    .unwrap();
    let audit_payload: Value =
        serde_json::from_str(audit_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_ne!(std::fs::read_to_string(&audit_csv).unwrap(), "OLD_HEADER\n1,2\n");
    handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 513,
            "method": "guap/rollback",
            "params": { "snapshot": audit_payload["rollback_snapshot"], "confirm_destructive": true }
        }),
        PolicyMode::AllowMutating,
    )
    .unwrap();
    assert_eq!(std::fs::read_to_string(&audit_csv).unwrap(), "OLD_HEADER\n1,2\n");

    // 4. Round-trip split + new dir cleanup
    let split_dir = temp_dir.path().join("split_rb_dir");
    let split_resp = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 514,
            "method": "tools/call",
            "params": {
                "name": "mail2rust_split",
                "arguments": {
                    "source": sample_mbox.to_string_lossy(),
                    "destination_dir": split_dir.to_string_lossy(),
                    "max_volume_mb": 5,
                    "target_format": "mbox",
                    "confirm_destructive": true
                }
            }
        }),
        PolicyMode::AllowMutating,
    )
    .unwrap();
    let split_payload: Value =
        serde_json::from_str(split_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(split_dir.is_dir());
    handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 515,
            "method": "guap/rollback",
            "params": { "snapshot": split_payload["rollback_snapshot"], "confirm_destructive": true }
        }),
        PolicyMode::AllowMutating,
    )
    .unwrap();
    assert!(!split_dir.exists());

    // 5. Round-trip merge cleanup
    let merge_pst = temp_dir.path().join("merge_rb.pst");
    let merge_resp = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 516,
            "method": "tools/call",
            "params": {
                "name": "mail2rust_merge",
                "arguments": {
                    "sources": [sample_mbox.to_string_lossy()],
                    "destination": merge_pst.to_string_lossy(),
                    "confirm_destructive": true
                }
            }
        }),
        PolicyMode::AllowMutating,
    )
    .unwrap();
    let merge_payload: Value =
        serde_json::from_str(merge_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(merge_pst.is_file());
    handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 517,
            "method": "guap/rollback",
            "params": { "snapshot": merge_payload["rollback_snapshot"], "confirm_destructive": true }
        }),
        PolicyMode::AllowMutating,
    )
    .unwrap();
    assert!(!merge_pst.exists());

    // 6. Outer dispatcher delegates guap/rollback to Outlook registry (NK2 roundtrip)
    let fx = mail2rust_outlook::fixtures::generate_all_outlook_fixtures(temp_dir.path()).unwrap();
    let orig_nk2 = std::fs::read(&fx.nk2_path).unwrap();
    let nk2_resp = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 518,
            "method": "tools/call",
            "params": {
                "name": "mail2rust_nk2_edit",
                "arguments": {
                    "path": fx.nk2_path.to_string_lossy(),
                    "add_email": "outer@titan.corp",
                    "confirm_destructive": true
                }
            }
        }),
        PolicyMode::AllowMutating,
    )
    .unwrap();
    let nk2_payload: Value = serde_json::from_str(nk2_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_ne!(std::fs::read(&fx.nk2_path).unwrap(), orig_nk2);
    let nk2_rb = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 519,
            "method": "guap/rollback",
            "params": { "snapshot": nk2_payload["rollback_snapshot"], "confirm_destructive": true }
        }),
        PolicyMode::AllowMutating,
    )
    .unwrap();
    assert_eq!(nk2_rb["result"]["structuredContent"]["status"], "rolled_back");
    assert_eq!(std::fs::read(&fx.nk2_path).unwrap(), orig_nk2);
}

#[test]
fn test_convert_rollback_prunes_new_parent_dir_with_colocated_checkpoint() {
    let cargo_manifest = env!("CARGO_MANIFEST_DIR");
    let workspace_root = Path::new(cargo_manifest)
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");
    let sample_mbox = workspace_root.join("samples/mbox/sample_mailbox.mbox");

    let temp_dir = tempfile::tempdir().unwrap();

    // Case 1: destination and checkpoint_file share a newly created parent directory
    let new_dir = temp_dir.path().join("conv_with_chk");
    let out_pst = new_dir.join("out.pst");
    let chk_json = new_dir.join("chk.json");
    assert!(!new_dir.exists());

    let conv_resp = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 600,
            "method": "tools/call",
            "params": {
                "name": "mail2rust_convert",
                "arguments": {
                    "source": sample_mbox.to_string_lossy(),
                    "destination": out_pst.to_string_lossy(),
                    "checkpoint_file": chk_json.to_string_lossy(),
                    "confirm_destructive": true
                }
            }
        }),
        PolicyMode::AllowMutating,
    )
    .unwrap();
    assert_eq!(conv_resp["result"]["isError"], false);
    let conv_payload: Value =
        serde_json::from_str(conv_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(out_pst.is_file());
    assert!(chk_json.is_file());
    assert!(new_dir.is_dir());
    assert_eq!(
        conv_payload["rollback_snapshot"]["before_state"]["dest_parent_existed"],
        false
    );
    assert_eq!(
        conv_payload["rollback_snapshot"]["before_state"]["checkpoint_parent_existed"],
        false
    );

    let rb_resp = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 601,
            "method": "guap/rollback",
            "params": {
                "snapshot": conv_payload["rollback_snapshot"],
                "confirm_destructive": true
            }
        }),
        PolicyMode::AllowMutating,
    )
    .unwrap();
    assert_eq!(rb_resp["result"]["isError"], false);
    assert_eq!(rb_resp["result"]["structuredContent"]["status"], "rolled_back");
    assert!(!out_pst.exists(), "converted PST must be removed");
    assert!(!chk_json.exists(), "checkpoint file must be removed");
    assert!(
        !new_dir.exists(),
        "newly created parent directory must be pruned after removing both files"
    );

    // Case 2: destination in existing dir, checkpoint_file in its own newly created parent directory
    let existing_dir = temp_dir.path().join("existing_dest_dir");
    std::fs::create_dir_all(&existing_dir).unwrap();
    let separate_chk_dir = temp_dir.path().join("separate_chk_dir");
    let out_pst_2 = existing_dir.join("out2.pst");
    let chk_json_2 = separate_chk_dir.join("chk2.json");

    let conv_resp_2 = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 602,
            "method": "tools/call",
            "params": {
                "name": "mail2rust_convert",
                "arguments": {
                    "source": sample_mbox.to_string_lossy(),
                    "destination": out_pst_2.to_string_lossy(),
                    "checkpoint_file": chk_json_2.to_string_lossy(),
                    "confirm_destructive": true
                }
            }
        }),
        PolicyMode::AllowMutating,
    )
    .unwrap();
    assert_eq!(conv_resp_2["result"]["isError"], false);
    let conv_payload_2: Value =
        serde_json::from_str(conv_resp_2["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(out_pst_2.is_file());
    assert!(chk_json_2.is_file());
    assert_eq!(
        conv_payload_2["rollback_snapshot"]["before_state"]["dest_parent_existed"],
        true
    );
    assert_eq!(
        conv_payload_2["rollback_snapshot"]["before_state"]["checkpoint_parent_existed"],
        false
    );

    let rb_resp_2 = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 603,
            "method": "guap/rollback",
            "params": {
                "snapshot": conv_payload_2["rollback_snapshot"],
                "confirm_destructive": true
            }
        }),
        PolicyMode::AllowMutating,
    )
    .unwrap();
    assert_eq!(rb_resp_2["result"]["structuredContent"]["status"], "rolled_back");
    assert!(!out_pst_2.exists());
    assert!(!chk_json_2.exists());
    assert!(existing_dir.is_dir(), "pre-existing destination parent dir must remain");
    assert!(
        !separate_chk_dir.exists(),
        "newly created checkpoint parent dir must be pruned"
    );
}

#[test]
fn test_guap_rollback_rejects_unissued_forged_tampered_dry_on_live_and_replay() {
    let cargo_manifest = env!("CARGO_MANIFEST_DIR");
    let workspace_root = Path::new(cargo_manifest)
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");
    let sample_mbox = workspace_root.join("samples/mbox/sample_mailbox.mbox");

    let temp_dir = tempfile::tempdir().unwrap();
    let fx = mail2rust_outlook::fixtures::generate_all_outlook_fixtures(temp_dir.path()).unwrap();
    let victim_file = temp_dir.path().join("victim.txt");
    std::fs::write(&victim_file, "DO_NOT_OVERWRITE_OR_DELETE").unwrap();

    // 1. Unissued snapshot_id rejected with -32003 for both legacy and delegated Outlook actions
    for (action, target) in [
        ("mail2rust_convert", victim_file.to_string_lossy().into_owned()),
        ("mail2rust_nk2_edit", victim_file.to_string_lossy().into_owned()),
    ] {
        let unissued = json!({
            "snapshot_id": format!("rb-unissued-{action}"),
            "action": action,
            "target": target,
            "captured_at_utc": "2026-12-13T00:00:00Z",
            "before_state": {
                "destination": victim_file.to_string_lossy(),
                "dest_existed": false
            },
            "restore_hint": "forged",
            "restorable": true
        });
        for params in [
            json!({ "snapshot": unissued, "dry_run": true }),
            json!({ "snapshot": unissued, "confirm_destructive": true }),
        ] {
            let err = handle_jsonrpc_request_with_policy(
                &json!({ "jsonrpc": "2.0", "id": 700, "method": "guap/rollback", "params": params }),
                PolicyMode::AllowMutating,
            )
            .unwrap();
            assert_eq!(
                err["error"]["code"], -32003,
                "expected -32003 for unissued {action}: {err}"
            );
        }
    }
    assert_eq!(
        std::fs::read_to_string(&victim_file).unwrap(),
        "DO_NOT_OVERWRITE_OR_DELETE"
    );

    // 2. Dry-run preview snapshots (legacy & Outlook) work with dry_run=true, rejected on live (!dry_run)
    let dry_csv = temp_dir.path().join("dry_audit.csv");
    let dry_audit_resp = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 701,
            "method": "tools/call",
            "params": {
                "name": "mail2rust_audit",
                "arguments": {
                    "path": sample_mbox.to_string_lossy(),
                    "output_csv": dry_csv.to_string_lossy(),
                    "dry_run": true
                }
            }
        }),
        PolicyMode::DryRunOnly,
    )
    .unwrap();
    let dry_audit_payload: Value =
        serde_json::from_str(dry_audit_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let dry_audit_snap = dry_audit_payload["rollback_snapshot"].clone();
    assert_eq!(
        handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 702,
                "method": "guap/rollback",
                "params": { "snapshot": dry_audit_snap, "confirm_destructive": true }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap()["error"]["code"],
        -32003,
        "legacy dry-run snapshot must be rejected on live rollback"
    );
    assert_eq!(
        handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 703,
                "method": "guap/rollback",
                "params": { "snapshot": dry_audit_snap, "dry_run": true }
            }),
            PolicyMode::DryRunOnly,
        )
        .unwrap()["result"]["structuredContent"]["status"],
        "dry_run",
        "rejected live attempt must not evict dry-run snapshot"
    );

    let dry_nk2_resp = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 704,
            "method": "tools/call",
            "params": {
                "name": "mail2rust_nk2_edit",
                "arguments": {
                    "path": fx.nk2_path.to_string_lossy(),
                    "dedup": true,
                    "dry_run": true
                }
            }
        }),
        PolicyMode::DryRunOnly,
    )
    .unwrap();
    let dry_nk2_payload: Value =
        serde_json::from_str(dry_nk2_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let dry_nk2_snap = dry_nk2_payload["rollback_snapshot"].clone();
    assert_eq!(
        handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 705,
                "method": "guap/rollback",
                "params": { "snapshot": dry_nk2_snap, "confirm_destructive": true }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap()["error"]["code"],
        -32003,
        "Outlook dry-run snapshot must be rejected on live rollback"
    );
    assert_eq!(
        handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 706,
                "method": "guap/rollback",
                "params": { "snapshot": dry_nk2_snap, "dry_run": true }
            }),
            PolicyMode::DryRunOnly,
        )
        .unwrap()["result"]["structuredContent"]["status"],
        "dry_run"
    );

    // 3. Live-issued legacy snapshot: forged before_state, tampered path, dry->live, and replay rejection
    let live_pst = temp_dir.path().join("live_auth.pst");
    let live_conv_resp = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 707,
            "method": "tools/call",
            "params": {
                "name": "mail2rust_convert",
                "arguments": {
                    "source": sample_mbox.to_string_lossy(),
                    "destination": live_pst.to_string_lossy(),
                    "confirm_destructive": true
                }
            }
        }),
        PolicyMode::AllowMutating,
    )
    .unwrap();
    let live_conv_payload: Value =
        serde_json::from_str(live_conv_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let live_conv_snap = live_conv_payload["rollback_snapshot"].clone();
    assert!(live_pst.is_file());

    // Forged before_state (overwriting dest_existed + previous_dest_hex)
    let mut forged_before = live_conv_snap.clone();
    forged_before["before_state"]["dest_existed"] = json!(true);
    forged_before["before_state"]["previous_dest_hex"] = json!("deadbeef");
    assert_eq!(
        handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 708,
                "method": "guap/rollback",
                "params": { "snapshot": forged_before, "confirm_destructive": true }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap()["error"]["code"],
        -32003
    );

    // Tampered path in target / before_state.destination -> must not touch victim_file
    let mut tampered_path = live_conv_snap.clone();
    tampered_path["target"] = json!(victim_file.to_string_lossy());
    tampered_path["before_state"]["destination"] = json!(victim_file.to_string_lossy());
    assert_eq!(
        handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 709,
                "method": "guap/rollback",
                "params": { "snapshot": tampered_path, "confirm_destructive": true }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap()["error"]["code"],
        -32003
    );
    assert_eq!(
        std::fs::read_to_string(&victim_file).unwrap(),
        "DO_NOT_OVERWRITE_OR_DELETE"
    );

    // Dry-run preview on live-issued snapshot must succeed without evicting
    assert_eq!(
        handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 710,
                "method": "guap/rollback",
                "params": { "snapshot": live_conv_snap, "dry_run": true }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap()["result"]["structuredContent"]["status"],
        "dry_run"
    );
    assert!(live_pst.is_file());

    // Live rollback succeeds and evicts snapshot
    assert_eq!(
        handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 711,
                "method": "guap/rollback",
                "params": { "snapshot": live_conv_snap, "confirm_destructive": true }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap()["result"]["structuredContent"]["status"],
        "rolled_back"
    );
    assert!(!live_pst.exists());

    // Replay of already-consumed snapshot must fail with -32003
    assert_eq!(
        handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 712,
                "method": "guap/rollback",
                "params": { "snapshot": live_conv_snap, "confirm_destructive": true }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap()["error"]["code"],
        -32003
    );

    // 4. Live-issued delegated Outlook snapshot: tampered backup_path, dry->live, and replay rejection
    let orig_nk2 = std::fs::read(&fx.nk2_path).unwrap();
    let live_nk2_resp = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 713,
            "method": "tools/call",
            "params": {
                "name": "mail2rust_nk2_edit",
                "arguments": {
                    "path": fx.nk2_path.to_string_lossy(),
                    "add_email": "authcheck@titan.corp",
                    "confirm_destructive": true
                }
            }
        }),
        PolicyMode::AllowMutating,
    )
    .unwrap();
    let live_nk2_payload: Value =
        serde_json::from_str(live_nk2_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let live_nk2_snap = live_nk2_payload["rollback_snapshot"].clone();

    let mut tampered_nk2 = live_nk2_snap.clone();
    tampered_nk2["before_state"]["destination"] = json!(victim_file.to_string_lossy());
    assert_eq!(
        handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 714,
                "method": "guap/rollback",
                "params": { "snapshot": tampered_nk2, "confirm_destructive": true }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap()["error"]["code"],
        -32003
    );
    assert_eq!(
        std::fs::read_to_string(&victim_file).unwrap(),
        "DO_NOT_OVERWRITE_OR_DELETE"
    );

    // Dry-run then live then replay rejection on Outlook snapshot
    assert_eq!(
        handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 715,
                "method": "guap/rollback",
                "params": { "snapshot": live_nk2_snap, "dry_run": true }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap()["result"]["structuredContent"]["status"],
        "dry_run"
    );
    assert_eq!(
        handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 716,
                "method": "guap/rollback",
                "params": { "snapshot": live_nk2_snap, "confirm_destructive": true }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap()["result"]["structuredContent"]["status"],
        "rolled_back"
    );
    assert_eq!(std::fs::read(&fx.nk2_path).unwrap(), orig_nk2);
    assert_eq!(
        handle_jsonrpc_request_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 717,
                "method": "guap/rollback",
                "params": { "snapshot": live_nk2_snap, "confirm_destructive": true }
            }),
            PolicyMode::AllowMutating,
        )
        .unwrap()["error"]["code"],
        -32003
    );
}

#[test]
fn test_issued_snapshot_registry_bounded_at_1024_entries() {
    let mut reg = IssuedSnapshotRegistry::default();
    for i in 0..(MAX_ISSUED_SNAPSHOTS + 10) {
        let snap = RollbackSnapshot::new("mail2rust_convert", format!("t_{i}.pst"), json!({ "i": i }), "rm", true)
            .with_snapshot_id(format!("rb-bound-{i}"));
        reg.record(snap, i % 2 == 0);
    }
    assert_eq!(reg.entries.len(), MAX_ISSUED_SNAPSHOTS);
    assert_eq!(reg.order.len(), MAX_ISSUED_SNAPSHOTS);
    for i in 0..10 {
        assert!(
            reg.get(&format!("rb-bound-{i}")).is_none(),
            "oldest rb-bound-{i} must be evicted"
        );
    }
    for i in 10..(MAX_ISSUED_SNAPSHOTS + 10) {
        assert!(
            reg.get(&format!("rb-bound-{i}")).is_some(),
            "recent rb-bound-{i} must remain"
        );
    }
}

#[test]
fn test_audit_dry_run_does_not_leak_existing_file_contents_and_bounded_line_rejects_oversized() {
    let temp_dir = tempfile::tempdir().unwrap();
    let secret_file = temp_dir.path().join("secret.txt");
    std::fs::write(&secret_file, "TOP_SECRET_OAUTH_TOKEN_DO_NOT_LEAK").unwrap();

    let resp = handle_jsonrpc_request_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 901,
            "method": "tools/call",
            "params": {
                "name": "mail2rust_audit",
                "arguments": {
                    "path": "nonexistent.mbox",
                    "output_csv": secret_file.to_string_lossy(),
                    "dry_run": true
                }
            }
        }),
        PolicyMode::DryRunOnly,
    )
    .unwrap();
    let text = resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        !text.contains("TOP_SECRET_OAUTH_TOKEN_DO_NOT_LEAK"),
        "dry-run snapshot must never read or echo arbitrary file contents"
    );
    let payload: Value = serde_json::from_str(text).unwrap();
    assert!(payload["rollback_snapshot"]["before_state"]["previous_csv"].is_null());

    // Bounded stdio line reader rejects lines exceeding max_bytes and drains cleanly to next line
    let input = b"0123456789ABCDEF\n{\"ok\":true}\n";
    let mut cursor = std::io::Cursor::new(&input[..]);
    let mut line = String::new();
    assert_eq!(read_bounded_line(&mut cursor, &mut line, 8).unwrap(), Some(true));
    assert_eq!(read_bounded_line(&mut cursor, &mut line, 32).unwrap(), Some(false));
    assert_eq!(line.trim(), "{\"ok\":true}");
    assert_eq!(read_bounded_line(&mut cursor, &mut line, 32).unwrap(), None);
}

#[test]
fn test_persistent_rollback_dir_cross_instance_auth_replay_tamper_and_dry_run() {
    let cargo_manifest = env!("CARGO_MANIFEST_DIR");
    let workspace_root = Path::new(cargo_manifest)
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");
    let sample_mbox = workspace_root.join("samples/mbox/sample_mailbox.mbox");

    let temp_dir = tempfile::tempdir().unwrap();
    let rb_dir = temp_dir.path().join("rollback_store");
    let audit_csv = temp_dir.path().join("audit_persist.csv");
    std::fs::write(&audit_csv, "PRIOR_CSV\n1,2\n").unwrap();

    let reg_a = Mutex::new(IssuedSnapshotRegistry::with_dir(&rb_dir).unwrap());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::symlink_metadata(&rb_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    // Dry-run preview must never persist a file to rollback_dir.
    let dry_resp = handle_jsonrpc_request_with_registry(
        &json!({
            "jsonrpc": "2.0",
            "id": 910,
            "method": "tools/call",
            "params": {
                "name": "mail2rust_audit",
                "arguments": {
                    "path": sample_mbox.to_string_lossy(),
                    "output_csv": audit_csv.to_string_lossy(),
                    "dry_run": true
                }
            }
        }),
        PolicyMode::DryRunOnly,
        &reg_a,
    )
    .unwrap();
    assert_eq!(dry_resp["result"]["isError"], false);
    assert_eq!(std::fs::read_dir(&rb_dir).unwrap().count(), 0);

    // Live action persists <snapshot_id>.rollback.json atomically.
    let live_resp = handle_jsonrpc_request_with_registry(
        &json!({
            "jsonrpc": "2.0",
            "id": 911,
            "method": "tools/call",
            "params": {
                "name": "mail2rust_audit",
                "arguments": {
                    "path": sample_mbox.to_string_lossy(),
                    "output_csv": audit_csv.to_string_lossy(),
                    "confirm_destructive": true
                }
            }
        }),
        PolicyMode::AllowMutating,
        &reg_a,
    )
    .unwrap();
    assert_eq!(live_resp["result"]["isError"], false);
    let live_payload: Value =
        serde_json::from_str(live_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let snap = live_payload["rollback_snapshot"].clone();
    let snap_id = snap["snapshot_id"].as_str().unwrap();
    let snap_file = rb_dir.join(format!("{snap_id}.rollback.json"));
    assert!(snap_file.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::symlink_metadata(&snap_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert_ne!(std::fs::read_to_string(&audit_csv).unwrap(), "PRIOR_CSV\n1,2\n");

    // Fresh registry B (empty memory, same rollback_dir) verifies from disk.
    let reg_b = Mutex::new(IssuedSnapshotRegistry::with_dir(&rb_dir).unwrap());

    // Tampered snapshot is rejected with -32003 and leaves the stored file intact.
    let mut tampered = snap.clone();
    tampered["restore_hint"] = json!("tampered");
    let tampered_resp = handle_jsonrpc_request_with_registry(
        &json!({
            "jsonrpc": "2.0",
            "id": 912,
            "method": "guap/rollback",
            "params": { "snapshot": tampered, "confirm_destructive": true }
        }),
        PolicyMode::AllowMutating,
        &reg_b,
    )
    .unwrap();
    assert_eq!(tampered_resp["error"]["code"], -32003);
    assert!(snap_file.is_file());

    // Authentic snapshot succeeds once on fresh registry B and deletes the file.
    let ok_rb = handle_jsonrpc_request_with_registry(
        &json!({
            "jsonrpc": "2.0",
            "id": 913,
            "method": "guap/rollback",
            "params": { "snapshot": &snap, "confirm_destructive": true }
        }),
        PolicyMode::AllowMutating,
        &reg_b,
    )
    .unwrap();
    assert_eq!(ok_rb["result"]["structuredContent"]["status"], "rolled_back");
    assert_eq!(std::fs::read_to_string(&audit_csv).unwrap(), "PRIOR_CSV\n1,2\n");
    assert!(!snap_file.exists());

    // Replay fails with -32003 on both B and A.
    for (req_id, reg) in [(914, &reg_b), (915, &reg_a)] {
        let replay = handle_jsonrpc_request_with_registry(
            &json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "guap/rollback",
                "params": { "snapshot": &snap, "confirm_destructive": true }
            }),
            PolicyMode::AllowMutating,
            reg,
        )
        .unwrap();
        assert_eq!(replay["error"]["code"], -32003);
    }

    // Reject invalid snapshot IDs and oversized files.
    for bad_id in [
        "",
        "../escape",
        "a/b",
        "a\\b",
        "a\0b",
        "a\nb",
        ".hidden",
        "a..b",
        "bad!id",
    ] {
        assert!(!validate_snapshot_id(bad_id), "expected invalid id: {bad_id:?}");
    }
    let long_id = "a".repeat(MAX_SNAPSHOT_ID_LEN + 1);
    assert!(!validate_snapshot_id(&long_id));

    let oversized_snap =
        RollbackSnapshot::new("mail2rust_audit", "t.csv", json!({}), "rm", true).with_snapshot_id("rb-oversized-1");
    let oversized_path = rb_dir.join("rb-oversized-1.rollback.json");
    let oversized_file = std::fs::File::create(&oversized_path).unwrap();
    oversized_file.set_len((MAX_ROLLBACK_RECEIPT_BYTES + 1) as u64).unwrap();
    drop(oversized_file);
    let oversized_val = serde_json::to_value(&oversized_snap).unwrap();
    let oversized_res = reg_b
        .lock()
        .unwrap()
        .verify_and_checkout(&oversized_snap, &oversized_val, false);
    assert_eq!(oversized_res.unwrap_err().code, -32003);
    assert!(oversized_path.is_file());

    // Reject symlinked rollback directory and symlinked snapshot file on Unix.
    #[cfg(unix)]
    {
        let real_dir = temp_dir.path().join("real_rb");
        std::fs::create_dir(&real_dir).unwrap();
        let sym_dir = temp_dir.path().join("sym_rb");
        std::os::unix::fs::symlink(&real_dir, &sym_dir).unwrap();
        assert!(IssuedSnapshotRegistry::with_dir(&sym_dir).is_err());

        let sym_snap =
            RollbackSnapshot::new("mail2rust_audit", "t.csv", json!({}), "rm", true).with_snapshot_id("rb-symlink-1");
        let target_file = temp_dir.path().join("target_snap.json");
        std::fs::write(&target_file, serde_json::to_vec(&sym_snap).unwrap()).unwrap();
        let sym_file = rb_dir.join("rb-symlink-1.rollback.json");
        std::os::unix::fs::symlink(&target_file, &sym_file).unwrap();
        let sym_val = serde_json::to_value(&sym_snap).unwrap();
        let sym_res = reg_b.lock().unwrap().verify_and_checkout(&sym_snap, &sym_val, false);
        assert_eq!(sym_res.unwrap_err().code, -32003);
        assert!(target_file.is_file());
    }
}

#[test]
fn test_convert_inline_backup_cap_matches_rollback_receipt_limit() {
    let temp_dir = tempfile::tempdir().unwrap();
    let rb_dir = temp_dir.path().join("rollback");
    let sample_mbox = temp_dir.path().join("sample.mbox");
    std::fs::write(
        &sample_mbox,
        b"From a@example.com Mon Nov 01 12:00:00 2026\nFrom: a@example.com\nSubject: Hi\n\nBody\n",
    )
    .unwrap();

    // 1. Pre-existing 6 MiB file (> 4 MiB cap): must mark restorable=false cleanly instead of
    // emitting a >10 MiB hex snapshot that silently fails rollback-dir persistence.
    let big_dest = temp_dir.path().join("big_existing.mbox");
    std::fs::write(&big_dest, vec![b'X'; 6 * 1024 * 1024]).unwrap();

    let reg = Mutex::new(IssuedSnapshotRegistry::with_dir(&rb_dir).unwrap());
    let big_resp = handle_jsonrpc_request_with_registry(
        &json!({
            "jsonrpc": "2.0",
            "id": 920,
            "method": "tools/call",
            "params": {
                "name": "mail2rust_convert",
                "arguments": {
                    "source": sample_mbox.to_string_lossy(),
                    "destination": big_dest.to_string_lossy(),
                    "confirm_destructive": true
                }
            }
        }),
        PolicyMode::AllowMutating,
        &reg,
    )
    .unwrap();
    assert_eq!(big_resp["result"]["isError"], false);
    let big_payload: Value = serde_json::from_str(big_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(big_payload["rollback_snapshot"]["restorable"], false);
    assert!(big_payload["rollback_snapshot"]["before_state"]["previous_dest_hex"].is_null());

    // 2. Pre-existing 4 MiB file (at cap): 8 MiB hex persists cleanly under 10 MiB receipt cap
    // and restores byte-for-byte in a fresh cross-process registry.
    let ok_bytes = vec![0x5Au8; 4 * 1024 * 1024];
    let ok_dest = temp_dir.path().join("ok_existing.mbox");
    std::fs::write(&ok_dest, &ok_bytes).unwrap();

    let ok_resp = handle_jsonrpc_request_with_registry(
        &json!({
            "jsonrpc": "2.0",
            "id": 921,
            "method": "tools/call",
            "params": {
                "name": "mail2rust_convert",
                "arguments": {
                    "source": sample_mbox.to_string_lossy(),
                    "destination": ok_dest.to_string_lossy(),
                    "confirm_destructive": true
                }
            }
        }),
        PolicyMode::AllowMutating,
        &reg,
    )
    .unwrap();
    assert_eq!(ok_resp["result"]["isError"], false);
    let ok_payload: Value = serde_json::from_str(ok_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let snap = ok_payload["rollback_snapshot"].clone();
    assert_eq!(snap["restorable"], true);

    let reg_b = Mutex::new(IssuedSnapshotRegistry::with_dir(&rb_dir).unwrap());
    let rb_resp = handle_jsonrpc_request_with_registry(
        &json!({
            "jsonrpc": "2.0",
            "id": 922,
            "method": "guap/rollback",
            "params": { "snapshot": &snap, "confirm_destructive": true }
        }),
        PolicyMode::AllowMutating,
        &reg_b,
    )
    .unwrap();
    assert_eq!(rb_resp["result"]["structuredContent"]["status"], "rolled_back");
    assert_eq!(std::fs::read(&ok_dest).unwrap(), ok_bytes);
}
