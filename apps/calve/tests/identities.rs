use calve_testkit::Env;

/// Reviewers are separate OpenAEVC principals; self-review can be forbidden per pack, and a
/// reviewer's grant limits what it can do.
#[test]
fn reviewer_identity_and_self_review_rule() {
    let mut env = Env::new(env!("CARGO_BIN_EXE_clv"));
    let root = env.path().join("p");
    let p = root.to_str().unwrap();
    env.ok(&["init", p]);
    env.enable_toy(std::path::Path::new(p));
    let reviewer = env.ok(&["--project", p, "authority", "identity-add", "reviewer"]);
    assert!(reviewer["principal"].as_str().unwrap().starts_with("pri_"));
    assert_eq!(
        env.ok(&["--project", p, "authority", "identities"])[0]["name"],
        "reviewer"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let project = env.ok(&["project", "list"])[0]["project_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let key = env
            .path()
            .join("d/calve/authority")
            .join(project)
            .join("identities/reviewer.toml");
        let mode = std::fs::metadata(key).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "identity keys are private");
    }
    std::fs::write(root.join("a.txt"), "a\n").unwrap();
    let pack = env.ok(&[
        "--project",
        p,
        "pack",
        "create",
        "change",
        "--require-review",
        "--forbid-self-review",
    ]);
    let id = pack["id"].as_str().unwrap();
    env.ok(&[
        "--project",
        p,
        "pack",
        "capture",
        id,
        "a.txt",
        "--generation",
        "1",
    ]);
    let g = env.ok(&["--project", p, "pack", "show", id])["generation"].to_string();
    // The reviewer's grant does not include sealing; OpenAEVC refuses it.
    let denied = env.fails(&[
        "--project",
        p,
        "--as",
        "reviewer",
        "pack",
        "seal",
        id,
        "--generation",
        &g,
    ]);
    assert!(denied.contains("FORBIDDEN"), "{denied}");
    env.ok(&["--project", p, "pack", "seal", id, "--generation", &g]);
    let own = env.fails(&[
        "--project",
        p,
        "pack",
        "approve",
        id,
        "--generation",
        &g,
        "--reason",
        "mine",
    ]);
    assert!(own.contains("self-review"), "{own}");
    let explain = env.ok(&["--project", p, "view", "pack", id])["explain"].clone();
    assert!(
        explain["satisfied"]
            .to_string()
            .contains("self-review forbidden"),
        "{explain}"
    );
    env.ok(&[
        "--project",
        p,
        "--as",
        "reviewer",
        "pack",
        "approve",
        id,
        "--generation",
        &g,
        "--reason",
        "looks good",
    ]);
    let reviews = env.ok(&["--project", p, "pack", "review", id]);
    assert_eq!(reviews[0]["reviewer"], reviewer["principal"]);
    env.ok(&["--project", p, "pack", "qualify", id, "--generation", &g]);
    env.ok(&["--project", p, "pack", "promote", id, "--generation", &g]);
    let removed = env.ok(&[
        "--project",
        p,
        "authority",
        "identity-remove",
        "reviewer",
        "--yes",
    ]);
    assert_eq!(removed["revoked_grants"].as_array().unwrap().len(), 1);
    env.fails(&["--project", p, "--as", "reviewer", "status"]);
}

/// SEC-12: on a real mutation (a reviewer's approval), a valid grant succeeds while an absent,
/// revoked or expired `evidence.append` grant is refused by OpenAEVC as `CAPABILITY_DENIED` with
/// the runtime's own cause kept, and no refused attempt changes the reviews, pack or grants.
#[test]
fn review_authority_valid_absent_revoked_and_expired_grants() {
    let mut env = Env::new(env!("CARGO_BIN_EXE_clv"));
    let root = env.path().join("p");
    let p = root.to_str().unwrap();
    env.ok(&["init", p]);
    env.enable_toy(std::path::Path::new(p));
    let at = |seconds: i128| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as i128;
        openaevc::protocol::Timestamp::from_unix_nanos(now + seconds * 1_000_000_000).to_string()
    };
    let identity = |name: &str| {
        env.ok(&[
            "--project",
            p,
            "authority",
            "identity-add",
            name,
            "--action",
            "namespace.read",
            "--action",
            "object.read",
        ])["principal"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let append = |principal: &str, expires: &str| {
        env.ok(&[
            "--project",
            p,
            "authority",
            "grant",
            principal,
            "--action",
            "evidence.append",
            "--expires-at",
            expires,
            "--apply",
        ])["grant_id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let valid = identity("valid");
    identity("absent");
    let revoked = identity("revoked");
    let expired = identity("expired");
    append(&valid, &at(3600));
    let gone = append(&revoked, &at(3600));
    env.ok(&["--project", p, "authority", "revoke", &gone, "--yes"]);
    append(&expired, &at(3));

    std::fs::write(root.join("a.txt"), "a\n").unwrap();
    let id = env.ok(&[
        "--project",
        p,
        "pack",
        "create",
        "change",
        "--require-review",
    ])["id"]
        .as_str()
        .unwrap()
        .to_owned();
    env.ok(&[
        "--project",
        p,
        "pack",
        "capture",
        &id,
        "a.txt",
        "--generation",
        "1",
    ]);
    let g = env.ok(&["--project", p, "pack", "show", &id])["generation"].to_string();
    env.ok(&["--project", p, "pack", "seal", &id, "--generation", &g]);
    std::thread::sleep(std::time::Duration::from_secs(4));

    let state = || {
        (
            env.ok(&["--project", p, "pack", "show", &id]),
            env.ok(&["--project", p, "pack", "review", &id]),
            env.ok(&["--project", p, "authority", "grants"]),
        )
    };
    let before = state();
    let approve = |who: &str| {
        env.run(&[
            "--project",
            p,
            "--as",
            who,
            "pack",
            "approve",
            &id,
            "--generation",
            &g,
            "--reason",
            "synthetic authority check",
        ])
    };
    for (who, cause) in [
        ("absent", "FORBIDDEN"),
        ("revoked", "CAPABILITY_REVOKED"),
        ("expired", "CAPABILITY_EXPIRED"),
    ] {
        let refused = approve(who);
        assert!(
            !refused.success && refused.value.is_null(),
            "{who}: {}",
            refused.stderr
        );
        let error: serde_json::Value = serde_json::from_str(&refused.stderr).unwrap();
        assert_eq!(
            error["error"]["code"], "CAPABILITY_DENIED",
            "{who}: {error}"
        );
        assert_eq!(error["error"]["retryable"], false, "{who}: {error}");
        assert_eq!(
            error["error"]["detail"]["openaevc"]["code"], cause,
            "{who}: {error}"
        );
        assert_eq!(state(), before, "{who} changed durable state");
    }
    let approved = approve("valid");
    assert!(approved.success, "{}", approved.stderr);
    let reviews = env.ok(&["--project", p, "pack", "review", &id]);
    assert_eq!(reviews.as_array().unwrap().len(), 1);
    assert_eq!(reviews[0]["reviewer"], valid.as_str());
}

/// M4-03: Calve's own gate before materialization writes working files. A principal without the
/// file domain's write action is refused before anything is journaled or written; the owner's
/// identical request then applies.
#[test]
fn materialization_requires_the_write_action_before_any_effect() {
    let mut env = Env::new(env!("CARGO_BIN_EXE_clv"));
    let root = env.path().join("p");
    let p = root.to_str().unwrap();
    env.ok(&["init", p]);
    env.enable_toy(std::path::Path::new(p));
    let promote = |content: &str| {
        std::fs::write(root.join("a.txt"), content).unwrap();
        let id = env.ok(&["--project", p, "pack", "create", "change"])["id"]
            .as_str()
            .unwrap()
            .to_owned();
        env.ok(&[
            "--project",
            p,
            "pack",
            "capture-tree",
            &id,
            ".",
            "--generation",
            "1",
        ]);
        let g = env.ok(&["--project", p, "pack", "show", &id])["generation"].to_string();
        for step in ["seal", "qualify"] {
            env.ok(&["--project", p, "pack", step, &id, "--generation", &g]);
        }
        env.ok(&["--project", p, "pack", "promote", &id, "--generation", &g])["promoted_digest"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let v1 = promote("one\n");
    let baseline = env.ok(&["--project", p, "baseline", "create", "v1", &v1])["id"]
        .as_str()
        .unwrap()
        .to_owned();
    promote("two\n");
    env.ok(&["--project", p, "authority", "identity-add", "reader"]);
    let state = || {
        (
            std::fs::read_to_string(root.join("a.txt")).unwrap(),
            env.ok(&["--project", p, "materialize", "list"]),
            env.ok(&["--project", p, "baseline", "list"]),
        )
    };
    let before = state();
    let apply = [
        "--project",
        p,
        "baseline",
        "materialize",
        &baseline,
        "--apply",
        "--activate",
    ];
    let refused = env.run(&[&["--as", "reader"][..], &apply[..]].concat());
    assert!(
        !refused.success && refused.value.is_null(),
        "{}",
        refused.stderr
    );
    assert!(
        refused.stderr.contains("not authorized to write") && refused.stderr.contains("a.txt"),
        "{}",
        refused.stderr
    );
    assert_eq!(state(), before, "a refused materialization changed state");
    let applied = env.ok(&apply);
    assert_eq!(applied["applied"], true, "{applied}");
    assert_eq!(
        std::fs::read_to_string(root.join("a.txt")).unwrap(),
        "one\n"
    );
}

/// SEC-21 / M4-08 at Calve's boundary: review evidence binds to the reviewed pack's current
/// generation and sealed candidate. A review at another generation is refused without a record,
/// an approval of one pack never qualifies another, a rejection blocks qualification, and only a
/// matching approval qualifies. The runtime's own binding check is upstream's
/// (`verification::check_binding`, `scenario_b_reopen_invalidates_evidence`).
#[test]
fn review_evidence_binds_to_its_own_pack_generation_and_candidate() {
    let mut env = Env::new(env!("CARGO_BIN_EXE_clv"));
    let root = env.path().join("p");
    let p = root.to_str().unwrap();
    env.ok(&["init", p]);
    env.enable_toy(std::path::Path::new(p));
    env.ok(&["--project", p, "authority", "identity-add", "reviewer"]);
    let sealed = |file: &str| {
        std::fs::write(root.join(file), "x\n").unwrap();
        let id = env.ok(&["--project", p, "pack", "create", file, "--require-review"])["id"]
            .as_str()
            .unwrap()
            .to_owned();
        env.ok(&[
            "--project",
            p,
            "pack",
            "capture",
            &id,
            file,
            "--generation",
            "1",
        ]);
        let g = env.ok(&["--project", p, "pack", "show", &id])["generation"].to_string();
        env.ok(&["--project", p, "pack", "seal", &id, "--generation", &g]);
        (id, g)
    };
    let (a, ga) = sealed("a.txt");
    let (b, gb) = sealed("b.txt");
    let (c, gc) = sealed("c.txt");
    let review = |decision: &str, id: &str, g: &str| {
        env.run(&[
            "--project",
            p,
            "--as",
            "reviewer",
            "pack",
            decision,
            id,
            "--generation",
            g,
            "--reason",
            "synthetic binding check",
        ])
    };
    let qualify =
        |id: &str, g: &str| env.run(&["--project", p, "pack", "qualify", id, "--generation", g]);
    let state = |id: &str| {
        (
            env.ok(&["--project", p, "pack", "show", id]),
            env.ok(&["--project", p, "pack", "review", id]),
        )
    };
    let error = |out: &calve_testkit::Run| -> serde_json::Value {
        assert!(
            !out.success && out.value.is_null(),
            "{} {}",
            out.value,
            out.stderr
        );
        serde_json::from_str(&out.stderr[out.stderr.find('{').unwrap()..]).unwrap()
    };

    // Another generation of the same pack: refused before any record or evidence exists.
    let before = state(&a);
    let wrong = (ga.parse::<u64>().unwrap() + 1).to_string();
    let refused = error(&review("approve", &a, &wrong));
    assert_eq!(refused["error"]["code"], "PRODUCT_ERROR", "{refused}");
    assert!(
        refused["error"]["message"]
            .as_str()
            .unwrap()
            .starts_with("generation conflict"),
        "{refused}"
    );
    assert_eq!(state(&a), before);

    // `pack qualify` passes OpenAEVC's RefreshQualification receipt through (v0.1.0 contract):
    // an unmet policy leaves the pack SEALED, and promotion is the gate that refuses.
    let unqualified = |id: &str, g: &str| {
        let before = state(id);
        let receipt = qualify(id, g);
        assert!(receipt.success, "{}", receipt.stderr);
        assert_eq!(
            receipt.value["result"]["state"], "SEALED",
            "{}",
            receipt.value
        );
        assert_eq!(state(id), before);
        let refused = error(&env.run(&["--project", p, "pack", "promote", id, "--generation", g]));
        assert_eq!(
            refused["error"]["code"], "OPENAEVC_OPERATION_REJECTED",
            "{refused}"
        );
        assert_eq!(refused["error"]["exit_code"], 9, "{refused}");
        assert_eq!(
            refused["error"]["detail"]["openaevc"]["code"], "NOT_QUALIFIED",
            "{refused}"
        );
        assert_eq!(state(id), before);
    };

    // An approval of pack A neither appears on nor qualifies pack B.
    assert!(review("approve", &a, &ga).success);
    assert_eq!(state(&b).1, serde_json::json!([]));
    unqualified(&b, &gb);

    // A rejection is recorded and does not qualify.
    assert!(review("reject", &c, &gc).success);
    unqualified(&c, &gc);

    // The matching approval qualifies its own pack, which then promotes.
    let receipt = qualify(&a, &ga);
    assert_eq!(
        receipt.value["result"]["state"], "QUALIFIED",
        "{}",
        receipt.stderr
    );
    env.ok(&["--project", p, "pack", "promote", &a, "--generation", &ga]);
}
