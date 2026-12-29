//! Seal and promotion preflight, expected candidate, idempotent retry and result (P11).

use calve_testkit::Isolated;
use std::fs;
use std::process::Command;

use calve_testkit::Env;

#[test]
fn snapshot_verification_preserves_runtime_fact_admission() {
    let mut env = Env::new(env!("CARGO_BIN_EXE_clv"));
    let root = env.path().join("project");
    let p = root.to_str().unwrap();
    env.ok(&["init", p]);
    env.enable_toy(&root);
    let denied = [
        ("fact-reserved.toy", "runtime-reserved"),
        ("fact-lookalike.toy", "outside the extension's namespace"),
        ("fact-duplicate.toy", "produced twice"),
        ("fact-over-limit.toy", "too many facts"),
    ];
    let contents = b"synthetic fixture";
    for path in ["fact-owned.toy", "fact-limit.toy"]
        .into_iter()
        .chain(denied.iter().map(|(path, _)| *path))
    {
        fs::write(root.join(path), contents).unwrap();
    }
    let digest = openaevc::crypto::sha256(contents).to_string();
    let run = |args: &[&str]| env.run(&[&["--direct", "--project", p][..], args].concat());
    let ok = |args: &[&str]| {
        let result = run(args);
        assert!(result.success, "{}", result.stderr);
        result.value
    };
    let created = ok(&[
        "pack",
        "create",
        "Verifier facts",
        "--require-snapshot-verification",
    ]);
    let pack = created["id"].as_str().unwrap();
    ok(&["pack", "capture-tree", pack, ".", "--generation", "1"]);
    let generation = ok(&["pack", "show", pack])["generation"].to_string();
    ok(&["pack", "seal", pack, "--generation", &generation]);
    let before = ok(&["pack", "show", pack]);
    let events = || {
        ok(&[
            "activity",
            "--pack",
            pack,
            "--source",
            "openaevc",
            "--type",
            "verification.completed",
        ])
    };
    let before_events = events();
    let verify = |path: &'static str| {
        [
            "pack",
            "verify",
            pack,
            "--generation",
            &generation,
            "--path",
            path,
            "--digest",
            &digest,
        ]
    };
    for (path, reason) in denied {
        let result = run(&verify(path));
        assert!(
            !result.success && result.value.is_null(),
            "{}",
            result.stderr
        );
        let error: serde_json::Value = serde_json::from_str(&result.stderr).unwrap();
        let upstream = &error["error"]["detail"]["openaevc"];
        assert_eq!(upstream["code"], "EXTENSION_FAILED");
        assert_eq!(
            upstream["extension_error"]["extension_id"],
            "org.example.toy"
        );
        assert!(
            upstream["message"].as_str().unwrap().contains(reason),
            "{error}"
        );
    }
    assert_eq!(ok(&["pack", "show", pack]), before);
    assert_eq!(events(), before_events);
    ok(&["pack", "qualify", pack, "--generation", &generation]);
    assert_eq!(ok(&["pack", "show", pack])["state"], "SEALED");

    let owned = ok(&verify("fact-owned.toy"));
    assert_eq!(owned["facts"]["org.example.toy.fixture"], true);
    let at_limit = ok(&verify("fact-limit.toy"));
    assert_eq!(at_limit["facts"].as_object().unwrap().len(), 1024);
    ok(&["pack", "qualify", pack, "--generation", &generation]);
    let promoted = ok(&["pack", "promote", pack, "--generation", &generation]);
    assert!(promoted["promoted_digest"].is_string());
}

/// The evaluator ingestion path keeps the runtime's fact admission on both routes: a refused
/// result is an error, never an evaluation, and leaves the pack and its events unchanged.
#[test]
fn evaluation_preserves_runtime_fact_admission_on_both_routes() {
    let mut env = Env::new(env!("CARGO_BIN_EXE_clv"));
    let root = env.path().join("project");
    let p = root.to_str().unwrap();
    env.ok(&["init", p]);
    env.enable_toy(&root);
    fs::write(root.join("eval-fact-reserved.toy"), b"synthetic fixture").unwrap();
    let ok = |args: &[&str]| {
        let result = env.run(&[&["--direct", "--project", p][..], args].concat());
        assert!(result.success, "{}", result.stderr);
        result.value
    };
    let pack = ok(&["pack", "create", "Evaluator facts"])["id"]
        .as_str()
        .unwrap()
        .to_owned();
    ok(&["pack", "capture-tree", &pack, ".", "--generation", "1"]);
    let generation = ok(&["pack", "show", &pack])["generation"].to_string();
    ok(&["pack", "seal", &pack, "--generation", &generation]);
    let state = || {
        (
            ok(&["pack", "show", &pack]),
            ok(&[
                "activity",
                "--pack",
                &pack,
                "--source",
                "openaevc",
                "--type",
                "evaluation.completed",
            ]),
        )
    };
    let before = state();
    let evaluate = |route: &[&str], backend: &str| {
        let args = [
            route,
            &["--verbose", "--project", p, "pack", "evaluate", &pack],
            &["--generation", &generation],
        ]
        .concat();
        let result = env.run(&args);
        assert!(
            !result.success && result.value.is_null(),
            "{}",
            result.stderr
        );
        assert!(
            result
                .stderr
                .contains(&format!("calve: backend={backend} ")),
            "{}",
            result.stderr
        );
        let json = &result.stderr[result.stderr.find('{').unwrap()..];
        let error: serde_json::Value = serde_json::from_str(json).unwrap();
        let upstream = &error["error"]["detail"]["openaevc"];
        assert_eq!(upstream["code"], "EXTENSION_FAILED", "{error}");
        assert_eq!(
            upstream["extension_error"]["extension_id"],
            "org.example.toy"
        );
        assert!(
            upstream["message"]
                .as_str()
                .unwrap()
                .contains("runtime-reserved"),
            "{error}"
        );
    };
    evaluate(&["--direct"], "embedded");
    assert_eq!(state(), before);
    env.ok(&["daemon", "start"]);
    evaluate(&[], "daemon");
    env.ok(&["daemon", "stop"]);
    assert_eq!(state(), before);
}

#[test]
fn promotion_preflight_expected_candidate_retry_and_result() {
    let mut env = Env::new(env!("CARGO_BIN_EXE_clv"));
    let root = env.path().join("project");
    let p = root.to_str().unwrap().to_owned();
    env.ok(&["init", &p]);
    env.enable_toy(&root);
    fs::write(root.join("toy.toml"), "").unwrap();
    fs::write(root.join("a.toy"), "one").unwrap();
    let run = |args: &[&str]| env.ok(&[&["--project", p.as_str()][..], args].concat());
    let id = run(&["pack", "create", "P"])["id"]
        .as_str()
        .unwrap()
        .to_owned();
    run(&["pack", "capture", &id, "a.toy", "--generation", "1"]);
    let g = run(&["pack", "show", &id])["generation"].to_string();
    let seal = run(&["pack", "seal", &id, "--generation", &g, "--preflight"]);
    assert_eq!(seal["candidate"]["effects"], 1, "{seal}");
    assert!(seal["blockers"].as_array().unwrap().is_empty(), "{seal}");
    let candidate = run(&["pack", "seal", &id, "--generation", &g])["candidate_digest"]
        .as_str()
        .unwrap()
        .to_owned();
    // Not yet qualified: the preflight says so and is not ready.
    let pre = run(&["pack", "promote", &id, "--generation", &g, "--preflight"]);
    assert_eq!(pre["ready"], false, "{pre}");
    assert_eq!(pre["candidate"], candidate.as_str());
    assert_eq!(pre["capability"]["allowed"], true);
    run(&["pack", "qualify", &id, "--generation", &g]);
    let pre = run(&["pack", "promote", &id, "--generation", &g, "--preflight"]);
    assert_eq!(pre["ready"], true, "{pre}");
    assert!(pre["qualification"]["current"] == true, "{pre}");

    // A candidate other than the reviewed one: STALE_VIEW (exit 3), JSON and human.
    let other = format!("sha256:{}", "0".repeat(64));
    let stale = |json: bool| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_clv"));
        c.isolated(env.path().join("d"), env.path().join("c"))
            .args(["--no-daemon-start", "--project", &p]);
        if json {
            c.arg("--json");
        }
        c.args([
            "pack",
            "promote",
            &id,
            "--generation",
            &g,
            "--candidate",
            &other,
        ]);
        c.output().unwrap()
    };
    let out = stale(true);
    assert_eq!(out.status.code(), Some(3));
    let err: serde_json::Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "STALE_VIEW");
    assert_eq!(err["error"]["detail"]["current"], candidate.as_str());
    let out = stale(false);
    assert_eq!(out.status.code(), Some(3));
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.starts_with("calve: STALE_VIEW: "), "{text}");

    let promoted = run(&[
        "pack",
        "promote",
        &id,
        "--generation",
        &g,
        "--candidate",
        &candidate,
    ]);
    let digest = promoted["promoted_digest"].as_str().unwrap().to_owned();
    assert!(promoted["receipt"].is_string(), "{promoted}");
    assert_eq!(
        promoted["promotion_record"]["record"]["candidate"],
        candidate.as_str()
    );
    assert!(
        promoted["follow_up"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f.as_str().unwrap().contains(&digest))
    );
    // A retry is the same promotion, not a second one.
    let again = run(&["pack", "promote", &id, "--generation", &g]);
    assert_eq!(again["already_promoted"], true);
    assert_eq!(again["promoted_digest"], digest.as_str());
    assert_eq!(
        again["promotion_record"]["digest"],
        promoted["promotion_record"]["digest"]
    );
}
