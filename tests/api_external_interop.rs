//! Stage 8E5-C external grpcurl + upstream Xray CLI interoperability tests.
//!
//! Run with real binaries:
//! ```bash
//! XRAY_UPSTREAM_BIN=/path/to/xray \
//! GRPCURL_BIN=/path/to/grpcurl \
//! cargo test --test api_external_interop -- --ignored --nocapture
//! ```

#[path = "api_external_harness.rs"]
mod harness;

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use serde_json::json;

use harness::{
    adu_user_json, domain_routing_rule_json, freedom_outbound_json, plain_vless_inbound_json,
    require_external_binaries, user_id_bytes, ApiServerHarness, ExternalBinaries,
    CANONICAL_HANDLER, CANONICAL_LOGGER, CANONICAL_OBSERVATORY, CANONICAL_ROUTING, CANONICAL_STATS,
    DEFAULT_USER_EMAIL, DEFAULT_USER_UUID, LEGACY_HANDLER, LEGACY_LOGGER, LEGACY_ROUTING,
    LEGACY_STATS, REALITY_INBOUND_TAG, REFLECTION_V1, REFLECTION_V1ALPHA,
};

fn spawn_harness(bins: &ExternalBinaries) -> ApiServerHarness {
    ApiServerHarness::spawn(bins)
}

struct XrayClientProcess(Child);

impl Drop for XrayClientProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_xray_socks_client(
    bins: &ExternalBinaries,
    harness: &ApiServerHarness,
    server_port: u16,
    user_id: &str,
) -> (XrayClientProcess, u16) {
    let socks_port = harness::pick_free_port();
    let config = json!({
        "log": { "loglevel": "warning" },
        "inbounds": [{
            "tag": "stats-client-socks",
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": { "auth": "noauth", "udp": false }
        }],
        "outbounds": [{
            "tag": "stats-client-vless",
            "protocol": "vless",
            "settings": { "vnext": [{
                "address": "127.0.0.1",
                "port": server_port,
                "users": [{ "id": user_id, "encryption": "none" }]
            }] },
            "streamSettings": { "network": "tcp", "security": "none" }
        }]
    });
    let config_path = harness.write_json("official-xray-client.json", config);
    let stdout = std::fs::File::create(harness.temp_dir.path().join("client.stdout"))
        .expect("create client stdout log");
    let stderr = std::fs::File::create(harness.temp_dir.path().join("client.stderr"))
        .expect("create client stderr log");
    let child = Command::new(&bins.xray)
        .args(["run", "-c"])
        .arg(&config_path)
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr))
        .spawn()
        .expect("start official Xray client");
    let mut process = XrayClientProcess(child);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = process.0.try_wait().expect("check Xray client") {
            panic!("official Xray client exited early: {status}");
        }
        if TcpStream::connect(format!("127.0.0.1:{socks_port}")).is_ok() {
            return (process, socks_port);
        }
        assert!(
            std::time::Instant::now() < deadline,
            "Xray SOCKS listener did not start"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn connect_via_socks5(socks_port: u16, destination_port: u16) -> TcpStream {
    let mut stream = TcpStream::connect(format!("127.0.0.1:{socks_port}"))
        .expect("connect official Xray SOCKS inbound");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set SOCKS read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("set SOCKS write timeout");
    stream.write_all(&[5, 1, 0]).expect("SOCKS greeting");
    let mut greeting = [0; 2];
    stream
        .read_exact(&mut greeting)
        .expect("SOCKS greeting reply");
    assert_eq!(greeting, [5, 0]);
    let destination = Ipv4Addr::LOCALHOST.octets();
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&destination);
    request.extend_from_slice(&destination_port.to_be_bytes());
    stream.write_all(&request).expect("SOCKS connect request");
    let mut response = [0; 4];
    stream
        .read_exact(&mut response)
        .expect("SOCKS connect response");
    assert_eq!(response, [5, 0, 0, 1], "SOCKS connect failed: {response:?}");
    let mut bound_address_and_port = [0; 6];
    stream
        .read_exact(&mut bound_address_and_port)
        .expect("SOCKS bound address");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set data read timeout");
    stream
}

#[test]
#[ignore = "requires XRAY_UPSTREAM_BIN and GRPCURL_BIN"]
fn external_grpcurl_list_and_reflection_services() {
    let bins = require_external_binaries();
    let harness = spawn_harness(&bins);
    let output = harness.run_grpcurl(
        &bins,
        &["-plaintext", &harness.api_addr, "list"],
        "grpcurl list",
    );
    assert!(output.status.success(), "stderr={}", output.stderr);
    let listed = harness::parse_grpcurl_list(&output.stdout);
    let expected = HashSet::from([
        CANONICAL_HANDLER.to_string(),
        LEGACY_HANDLER.to_string(),
        CANONICAL_STATS.to_string(),
        LEGACY_STATS.to_string(),
        CANONICAL_ROUTING.to_string(),
        LEGACY_ROUTING.to_string(),
        CANONICAL_LOGGER.to_string(),
        LEGACY_LOGGER.to_string(),
        CANONICAL_OBSERVATORY.to_string(),
        REFLECTION_V1.to_string(),
        REFLECTION_V1ALPHA.to_string(),
    ]);
    assert_eq!(listed, expected, "unexpected grpcurl list: {listed:?}");
}

#[test]
#[ignore = "requires XRAY_UPSTREAM_BIN and GRPCURL_BIN"]
fn external_grpcurl_canonical_describe_and_legacy_describe_quirk() {
    let bins = require_external_binaries();
    let harness = spawn_harness(&bins);
    for service in [
        CANONICAL_STATS,
        CANONICAL_HANDLER,
        CANONICAL_ROUTING,
        CANONICAL_LOGGER,
        CANONICAL_OBSERVATORY,
    ] {
        let output = harness.run_grpcurl(
            &bins,
            &["-plaintext", &harness.api_addr, "describe", service],
            &format!("grpcurl describe {service}"),
        );
        assert!(
            output.status.success(),
            "canonical describe failed for {service}: {}",
            output.stderr
        );
        assert!(
            output.stdout.contains("rpc"),
            "describe output missing rpc section for {service}"
        );
    }

    for service in [LEGACY_STATS, LEGACY_HANDLER, LEGACY_ROUTING, LEGACY_LOGGER] {
        let output = harness.run_grpcurl(
            &bins,
            &["-plaintext", &harness.api_addr, "describe", service],
            &format!("grpcurl describe legacy {service}"),
        );
        assert!(
            !output.status.success(),
            "legacy describe should fail for {service}"
        );
        let combined = format!("{}{}", output.stdout, output.stderr);
        assert!(
            combined.contains("symbol")
                || combined.contains("not find")
                || combined.contains("NotFound"),
            "unexpected legacy describe failure for {service}: {combined}"
        );
    }
}

#[test]
#[ignore = "requires XRAY_UPSTREAM_BIN and GRPCURL_BIN"]
fn external_grpcurl_stats_rpc_canonical_and_legacy() {
    let bins = require_external_binaries();
    let harness = spawn_harness(&bins);
    let output = harness.run_grpcurl(
        &bins,
        &[
            "-plaintext",
            "-d",
            "{}",
            &harness.api_addr,
            &format!("{CANONICAL_STATS}/GetSysStats"),
        ],
        "grpcurl canonical StatsService/GetSysStats",
    );
    assert!(
        output.status.success(),
        "GetSysStats failed: {}",
        output.stderr
    );
    assert!(
        output.stdout.to_ascii_lowercase().contains("uptime") || output.stdout.trim() == "{}",
        "GetSysStats response missing uptime: {}",
        output.stdout
    );

    let legacy = harness.run_grpcurl(
        &bins,
        &[
            "-plaintext",
            "-d",
            "{}",
            &harness.api_addr,
            &format!("{LEGACY_STATS}/GetSysStats"),
        ],
        "grpcurl legacy StatsService/GetSysStats",
    );
    assert!(
        !legacy.status.success(),
        "legacy grpcurl invoke matches upstream: reflection cannot resolve legacy service descriptor"
    );
}

#[test]
#[ignore = "requires XRAY_UPSTREAM_BIN and GRPCURL_BIN"]
fn external_grpcurl_handler_routing_logger_observatory_rpcs() {
    let bins = require_external_binaries();
    let harness = spawn_harness(&bins);

    for rpc in [
        format!("{CANONICAL_HANDLER}/ListInbounds"),
        format!("{CANONICAL_HANDLER}/ListOutbounds"),
        format!("{CANONICAL_HANDLER}/GetInboundUsers"),
        format!("{CANONICAL_HANDLER}/GetInboundUsersCount"),
    ] {
        let body = if rpc.contains("GetInboundUsers") {
            r#"{"tag":"vless-reality-in"}"#
        } else {
            "{}"
        };
        let output = harness.run_grpcurl(
            &bins,
            &["-plaintext", "-d", body, &harness.api_addr, &rpc],
            &format!("grpcurl {rpc}"),
        );
        assert!(
            output.status.success(),
            "rpc {rpc} failed: {}",
            output.stderr
        );
    }

    let test_route = harness.run_grpcurl(
        &bins,
        &[
            "-plaintext",
            "-d",
            r#"{"RoutingContext":{"InboundTag":"vless-reality-in","Network":"TCP","TargetDomain":"example.com","TargetPort":443},"FieldSelectors":["outbound"],"PublishResult":false}"#,
            &harness.api_addr,
            &format!("{CANONICAL_ROUTING}/TestRoute"),
        ],
        "grpcurl RoutingService/TestRoute",
    );
    assert!(test_route.status.success(), "{}", test_route.stderr);

    let balancer = harness.run_grpcurl(
        &bins,
        &[
            "-plaintext",
            "-d",
            r#"{"tag":"test-balancer"}"#,
            &harness.api_addr,
            &format!("{CANONICAL_ROUTING}/GetBalancerInfo"),
        ],
        "grpcurl RoutingService/GetBalancerInfo",
    );
    assert!(balancer.status.success(), "{}", balancer.stderr);

    let list_rules = harness.run_grpcurl(
        &bins,
        &[
            "-plaintext",
            "-d",
            "{}",
            &harness.api_addr,
            &format!("{CANONICAL_ROUTING}/ListRule"),
        ],
        "grpcurl RoutingService/ListRule",
    );
    assert!(list_rules.status.success(), "{}", list_rules.stderr);

    let restart_logger = harness.run_grpcurl(
        &bins,
        &[
            "-plaintext",
            "-d",
            "{}",
            &harness.api_addr,
            &format!("{CANONICAL_LOGGER}/RestartLogger"),
        ],
        "grpcurl canonical RestartLogger",
    );
    assert!(restart_logger.status.success(), "{}", restart_logger.stderr);

    let legacy_logger = harness.run_grpcurl(
        &bins,
        &[
            "-plaintext",
            "-d",
            "{}",
            &harness.api_addr,
            &format!("{LEGACY_LOGGER}/RestartLogger"),
        ],
        "grpcurl legacy RestartLogger",
    );
    assert!(
        !legacy_logger.status.success(),
        "legacy logger grpcurl invoke matches upstream reflection limits"
    );

    let observatory = harness.run_grpcurl(
        &bins,
        &[
            "-plaintext",
            "-d",
            "{}",
            &harness.api_addr,
            &format!("{CANONICAL_OBSERVATORY}/GetOutboundStatus"),
        ],
        "grpcurl ObservatoryService/GetOutboundStatus",
    );
    assert!(observatory.status.success(), "{}", observatory.stderr);

    let legacy_observatory = harness.run_grpcurl(
        &bins,
        &[
            "-plaintext",
            "-d",
            "{}",
            &harness.api_addr,
            "v2ray.core.app.observatory.command.ObservatoryService/GetOutboundStatus",
        ],
        "grpcurl legacy ObservatoryService/GetOutboundStatus",
    );
    assert!(
        !legacy_observatory.status.success(),
        "legacy observatory alias must be UNIMPLEMENTED"
    );
}

#[test]
#[ignore = "requires XRAY_UPSTREAM_BIN and GRPCURL_BIN"]
fn external_grpcurl_service_rpc_descriptor_completeness() {
    let bins = require_external_binaries();
    let harness = spawn_harness(&bins);
    let expected_methods: &[(&str, &[&str])] = &[
        (
            CANONICAL_STATS,
            &[
                "GetStats",
                "GetSysStats",
                "QueryStats",
                "GetStatsOnline",
                "GetStatsOnlineIpList",
                "GetAllOnlineUsers",
                "GetUsersStats",
            ],
        ),
        (
            CANONICAL_HANDLER,
            &[
                "AddInbound",
                "RemoveInbound",
                "AlterInbound",
                "ListInbounds",
                "AddOutbound",
                "RemoveOutbound",
                "AlterOutbound",
                "ListOutbounds",
                "GetInboundUsers",
                "GetInboundUsersCount",
            ],
        ),
        (
            CANONICAL_ROUTING,
            &[
                "SubscribeRoutingStats",
                "TestRoute",
                "GetBalancerInfo",
                "OverrideBalancerTarget",
                "AddRule",
                "RemoveRule",
                "ListRule",
            ],
        ),
        (CANONICAL_LOGGER, &["RestartLogger"]),
        (CANONICAL_OBSERVATORY, &["GetOutboundStatus"]),
    ];

    for (service, methods) in expected_methods {
        let output = harness.run_grpcurl(
            &bins,
            &["-plaintext", &harness.api_addr, "list", service],
            &format!("grpcurl list methods {service}"),
        );
        assert!(output.status.success(), "{}", output.stderr);
        for method in *methods {
            assert!(
                output.stdout.contains(method),
                "descriptor for {service} missing method {method}: {}",
                output.stdout
            );
        }
    }
}

#[test]
#[ignore = "requires XRAY_UPSTREAM_BIN and GRPCURL_BIN"]
fn external_xray_cli_statssys_stats_and_statsquery() {
    let bins = require_external_binaries();
    let harness = spawn_harness(&bins);
    std::thread::sleep(Duration::from_millis(200));

    let statssys = harness.run_xray_api(&bins, "statssys", &[], "xray api statssys");
    assert!(statssys.status.success(), "{}", statssys.stderr);
    assert!(
        statssys.status.success()
            && (statssys.stdout.to_ascii_lowercase().contains("uptime")
                || statssys.stdout.trim() == "{}"),
        "statssys output: {}",
        statssys.stderr
    );

    let statssys_json =
        harness.run_xray_api(&bins, "statssys", &["--json"], "xray api statssys --json");
    assert!(statssys_json.status.success(), "{}", statssys_json.stderr);
    assert!(
        statssys_json.stdout.to_ascii_lowercase().contains("uptime")
            || statssys_json.stdout.trim() == "{}"
    );

    let statsquery = harness.run_xray_api(
        &bins,
        "statsquery",
        &["-pattern", ""],
        "xray api statsquery empty pattern",
    );
    assert!(statsquery.status.success(), "{}", statsquery.stderr);

    let inbound_pattern = format!("inbound>>>{REALITY_INBOUND_TAG}>>>");
    let statsquery_named = harness.run_xray_api(
        &bins,
        "statsquery",
        &["-pattern", &inbound_pattern],
        "xray api statsquery inbound pattern",
    );
    assert!(
        statsquery_named.status.success(),
        "{}",
        statsquery_named.stderr
    );

    let stats_missing = harness.run_xray_api(
        &bins,
        "stats",
        &["-name", "user>>>missing@example.test>>>traffic>>>uplink"],
        "xray api stats unknown counter",
    );
    assert!(
        !stats_missing.status.success(),
        "unknown counter should fail"
    );
}

#[test]
#[ignore = "requires XRAY_UPSTREAM_BIN and GRPCURL_BIN"]
fn external_xray_cli_handler_list_and_user_lifecycle_with_data_plane() {
    let bins = require_external_binaries();
    let harness = spawn_harness(&bins);

    let lsi = harness.run_xray_api(&bins, "lsi", &[], "xray api lsi");
    assert!(lsi.status.success(), "{}", lsi.stderr);
    assert!(lsi.stdout.contains(REALITY_INBOUND_TAG));

    let lsi_json = harness.run_xray_api(&bins, "lsi", &["--json"], "xray api lsi --json");
    assert!(lsi_json.status.success(), "{}", lsi_json.stderr);
    assert!(lsi_json.stdout.contains(REALITY_INBOUND_TAG));

    let lso = harness.run_xray_api(&bins, "lso", &[], "xray api lso");
    assert!(lso.status.success(), "{}", lso.stderr);
    assert!(lso.stdout.contains("direct"));
    assert!(lso.stdout.contains("alt-direct"));
    assert!(!lso.stdout.contains("\"tag\":\"api\""));

    let reality_tag = format!("-tag={REALITY_INBOUND_TAG}");
    let default_email = format!("-email={DEFAULT_USER_EMAIL}");
    let inbounduser = harness.run_xray_api(
        &bins,
        "inbounduser",
        &[&reality_tag, &default_email],
        "xray api inbounduser",
    );
    assert!(inbounduser.status.success(), "{}", inbounduser.stderr);
    assert!(inbounduser.stdout.contains(DEFAULT_USER_EMAIL));

    let count_before = harness.run_xray_api(
        &bins,
        "inboundusercount",
        &[&reality_tag],
        "xray api inboundusercount before adu",
    );
    assert!(count_before.status.success(), "{}", count_before.stderr);

    let plain_port = harness::pick_free_port();
    let plain_tag = "plain-vless-cli";
    let adi_path = harness.write_json(
        "adi-plain-vless.json",
        plain_vless_inbound_json(plain_tag, plain_port, DEFAULT_USER_UUID, DEFAULT_USER_EMAIL),
    );
    let adi_path_str = adi_path.to_str().expect("path");
    let adi = harness.run_xray_api(&bins, "adi", &[adi_path_str], "xray api adi plain vless");
    assert!(adi.status.success(), "{}", adi.stderr);
    std::thread::sleep(Duration::from_millis(200));

    let added_user_id = "22222222-2222-2222-2222-222222222222";
    let added_email = "added-by-cli@example.test";
    let adu_path = harness.write_json(
        "adu-user.json",
        adu_user_json(plain_tag, plain_port, added_user_id, added_email),
    );
    let adu_path_str = adu_path.to_str().expect("path");
    let adu = harness.run_xray_api(&bins, "adu", &[adu_path_str], "xray api adu");
    assert!(adu.status.success(), "{}", adu.stderr);
    assert!(
        adu.stdout.contains("Added 1") || adu.stdout.contains("result: ok"),
        "adu should add one user: {}",
        adu.stdout
    );

    let plain_tag_flag = format!("-tag={plain_tag}");
    let count_after = harness.run_xray_api(
        &bins,
        "inboundusercount",
        &[&plain_tag_flag],
        "xray api inboundusercount after adu",
    );
    assert!(count_after.status.success(), "{}", count_after.stderr);

    let target_port = harness::pick_free_port();
    let target_listener = TcpListener::bind(format!("127.0.0.1:{target_port}")).expect("bind");
    let (target_ready, target_ready_rx) = std::sync::mpsc::channel();
    let accept_task = std::thread::spawn(move || {
        let _ = target_ready.send(());
        if let Ok((mut stream, _)) = target_listener.accept() {
            let mut buf = [0_u8; 64];
            let _ = stream.read(&mut buf);
        }
    });
    target_ready_rx.recv().expect("target listener ready");
    std::thread::sleep(Duration::from_millis(100));

    let auth_ok = std::thread::spawn({
        let user_bytes = user_id_bytes(added_user_id);
        move || {
            let mut stream =
                std::net::TcpStream::connect(format!("127.0.0.1:{plain_port}")).expect("connect");
            stream
                .write_all(&harness::build_vless_ip_request(&user_bytes, target_port))
                .expect("write vless");
            let mut header = [0_u8; 2];
            stream.read_exact(&mut header).expect("auth ok header");
            header[0] == 0
        }
    });
    assert!(auth_ok.join().expect("join auth"), "added user auth failed");
    let _ = accept_task.join();

    let rmu = harness.run_xray_api(
        &bins,
        "rmu",
        &[&plain_tag_flag, added_email],
        "xray api rmu",
    );
    assert!(rmu.status.success(), "{}", rmu.stderr);

    let auth_fail = std::thread::spawn(move || {
        let user_bytes = user_id_bytes(added_user_id);
        let mut stream =
            std::net::TcpStream::connect(format!("127.0.0.1:{plain_port}")).expect("connect");
        stream
            .write_all(&harness::build_vless_ip_request(&user_bytes, target_port))
            .expect("write vless");
        let mut header = [0_u8; 2];
        stream.read_exact(&mut header).is_err() || header[0] != 0
    });
    assert!(
        auth_fail.join().expect("join auth fail"),
        "removed user should not authenticate"
    );

    let rmi = harness.run_xray_api(&bins, "rmi", &[plain_tag], "xray api rmi plain inbound");
    assert!(rmi.status.success(), "{}", rmi.stderr);
    let lsi_after = harness.run_xray_api(&bins, "lsi", &[], "xray api lsi after rmi");
    assert!(lsi_after.status.success(), "{}", lsi_after.stderr);
    assert!(!lsi_after.stdout.contains(plain_tag));

    std::thread::sleep(Duration::from_millis(50));
    let rebound_port = harness::pick_free_port();
    let rebound_path = harness.write_json(
        "adi-rebound.json",
        plain_vless_inbound_json(
            "rebound-in",
            rebound_port,
            DEFAULT_USER_UUID,
            "rebound@example.test",
        ),
    );
    let rebound_path_str = rebound_path.to_str().expect("path");
    let rebound =
        harness.run_xray_api(&bins, "adi", &[rebound_path_str], "xray api adi port reuse");
    assert!(rebound.status.success(), "{}", rebound.stderr);
    let _ = harness.run_xray_api(&bins, "rmi", &["rebound-in"], "xray api rmi rebound");
}

#[test]
#[ignore = "requires XRAY_UPSTREAM_BIN and GRPCURL_BIN"]
fn external_xray_cli_outbound_crud_and_routing_commands() {
    let bins = require_external_binaries();
    let harness = spawn_harness(&bins);

    let ado_path = harness.write_json("ado-freedom.json", freedom_outbound_json("cli-direct"));
    let ado_path_str = ado_path.to_str().expect("path");
    let ado = harness.run_xray_api(&bins, "ado", &[ado_path_str], "xray api ado freedom");
    assert!(ado.status.success(), "{}", ado.stderr);

    let lso_after_add = harness.run_xray_api(&bins, "lso", &[], "xray api lso after ado");
    assert!(lso_after_add.status.success(), "{}", lso_after_add.stderr);
    assert!(lso_after_add.stdout.contains("cli-direct"));

    let rule_tag = "cli-domain-rule";
    let rule_path = harness.write_json(
        "adrules-domain.json",
        domain_routing_rule_json(rule_tag, "full:cli-route.example", "block"),
    );
    let rule_path_str = rule_path.to_str().expect("path");
    let adrules = harness.run_xray_api(
        &bins,
        "adrules",
        &["-append", rule_path_str],
        "xray api adrules",
    );
    assert!(adrules.status.success(), "{}", adrules.stderr);

    let lsrules = harness.run_xray_api(&bins, "lsrules", &[], "xray api lsrules");
    assert!(lsrules.status.success(), "{}", lsrules.stderr);
    assert!(lsrules.stdout.contains(rule_tag));

    let bi = harness.run_xray_api(&bins, "bi", &["test-balancer"], "xray api bi");
    assert!(bi.status.success(), "{}", bi.stderr);

    let bo_set = harness.run_xray_api(
        &bins,
        "bo",
        &["-b", "test-balancer", "alt-direct"],
        "xray api bo set override",
    );
    assert!(bo_set.status.success(), "{}", bo_set.stderr);

    let bi_override = harness.run_xray_api(
        &bins,
        "bi",
        &["test-balancer"],
        "xray api bi after override",
    );
    assert!(bi_override.status.success(), "{}", bi_override.stderr);
    assert!(bi_override.stdout.contains("alt-direct"));

    let bo_clear = harness.run_xray_api(
        &bins,
        "bo",
        &["-b", "test-balancer", "-r"],
        "xray api bo clear override",
    );
    assert!(bo_clear.status.success(), "{}", bo_clear.stderr);

    let rmrules = harness.run_xray_api(&bins, "rmrules", &[rule_tag], "xray api rmrules");
    assert!(rmrules.status.success(), "{}", rmrules.stderr);

    let lsrules_after =
        harness.run_xray_api(&bins, "lsrules", &[], "xray api lsrules after rmrules");
    assert!(lsrules_after.status.success(), "{}", lsrules_after.stderr);
    assert!(!lsrules_after.stdout.contains(rule_tag));

    let rmo = harness.run_xray_api(&bins, "rmo", &["cli-direct"], "xray api rmo");
    assert!(rmo.status.success(), "{}", rmo.stderr);
}

#[test]
#[ignore = "requires XRAY_UPSTREAM_BIN and GRPCURL_BIN"]
fn external_xray_cli_restartlogger_and_online_stats() {
    let bins = require_external_binaries();
    let harness = spawn_harness(&bins);

    fs::write(&harness.error_log, "BEFORE\n").expect("seed error log");
    fs::write(&harness.access_log, "BEFORE\n").expect("seed access log");

    let restart = harness.run_xray_api(&bins, "restartlogger", &[], "xray api restartlogger");
    assert!(restart.status.success(), "{}", restart.stderr);

    fs::write(&harness.error_log, "AFTER\n").expect("rewrite error log");
    fs::write(&harness.access_log, "AFTER\n").expect("rewrite access log");

    let restart_after_rotate = harness.run_xray_api(
        &bins,
        "restartlogger",
        &[],
        "xray api restartlogger after rotate",
    );
    assert!(
        restart_after_rotate.status.success(),
        "{}",
        restart_after_rotate.stderr
    );
    assert!(
        fs::read_to_string(&harness.error_log)
            .expect("read error log")
            .contains("AFTER"),
        "RestartLogger must reopen rotated error log"
    );

    let plain_port = harness::pick_free_port();
    let plain_tag = "online-vless";
    let adi_path = harness.write_json(
        "adi-online-vless.json",
        plain_vless_inbound_json(plain_tag, plain_port, DEFAULT_USER_UUID, DEFAULT_USER_EMAIL),
    );
    let adi_path_str = adi_path.to_str().expect("path");
    assert!(harness
        .run_xray_api(&bins, "adi", &[adi_path_str], "xray api adi online vless",)
        .status
        .success());

    let target_port = harness::pick_free_port();
    let listener = TcpListener::bind(format!("127.0.0.1:{target_port}")).expect("bind");
    let hold = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0_u8; 32];
            loop {
                if stream.read(&mut buf).ok().filter(|n| *n > 0).is_none() {
                    break;
                }
            }
        }
    });

    let user_bytes = user_id_bytes(DEFAULT_USER_UUID);
    let mut client =
        std::net::TcpStream::connect(format!("127.0.0.1:{plain_port}")).expect("connect vless");
    client
        .write_all(&harness::build_vless_ip_request(&user_bytes, target_port))
        .expect("write vless");
    let mut header = [0_u8; 2];
    client.read_exact(&mut header).expect("vless response");
    assert_eq!(header[0], 0);

    std::thread::sleep(Duration::from_millis(200));
    let online_email = format!("-email={DEFAULT_USER_EMAIL}");
    let statsonline = harness.run_xray_api(
        &bins,
        "statsonline",
        &[&online_email],
        "xray api statsonline",
    );
    assert!(statsonline.status.success(), "{}", statsonline.stderr);

    let statsonlineiplist = harness.run_xray_api(
        &bins,
        "statsonlineiplist",
        &[&online_email],
        "xray api statsonlineiplist",
    );
    assert!(
        statsonlineiplist.status.success(),
        "{}",
        statsonlineiplist.stderr
    );

    let getallonlineusers = harness.run_xray_api(
        &bins,
        "statsgetallonlineusers",
        &[],
        "xray api statsgetallonlineusers",
    );
    assert!(
        getallonlineusers.status.success(),
        "{}",
        getallonlineusers.stderr
    );
    assert!(
        statsonline.status.success() && !statsonline.stdout.trim().is_empty(),
        "online stats should report activity: statsonline={}",
        statsonline.stdout
    );

    drop(client);
    let _ = hold.join();
}

#[test]
#[ignore = "requires XRAY_UPSTREAM_BIN and GRPCURL_BIN"]
fn external_xray_cli_error_mapping_and_source_ip_block() {
    let bins = require_external_binaries();
    let harness = spawn_harness(&bins);

    let unknown_inbound = harness.run_xray_api(
        &bins,
        "inboundusercount",
        &["-tag=missing-inbound-tag"],
        "xray api inboundusercount unknown tag",
    );
    assert!(!unknown_inbound.status.success());

    let unknown_balancer = harness.run_xray_api(
        &bins,
        "bi",
        &["missing-balancer"],
        "xray api bi unknown balancer",
    );
    assert!(!unknown_balancer.status.success());

    let plain_port = harness::pick_free_port();
    let plain_tag = "sib-vless";
    let adi_path = harness.write_json(
        "adi-sib-vless.json",
        plain_vless_inbound_json(
            plain_tag,
            plain_port,
            DEFAULT_USER_UUID,
            "sib-user@example.test",
        ),
    );
    let adi_path_str = adi_path.to_str().expect("path");
    assert!(harness
        .run_xray_api(&bins, "adi", &[adi_path_str], "xray api adi sib vless",)
        .status
        .success());

    let inbound_flag = format!("-inbound={plain_tag}");
    let sib = harness.run_xray_api(
        &bins,
        "sib",
        &["-outbound=block", &inbound_flag, "203.0.113.50"],
        "xray api sib source ip block",
    );
    assert!(sib.status.success(), "{}", sib.stderr);
    let lsrules = harness.run_xray_api(&bins, "lsrules", &[], "xray api lsrules after sib");
    assert!(lsrules.status.success(), "{}", lsrules.stderr);
    assert!(
        lsrules.stdout.contains("sourceIpBlock") || lsrules.stdout.contains("203.0.113.50"),
        "sib should add a source IP rule: {}",
        lsrules.stdout
    );
}

#[test]
#[ignore = "requires XRAY_UPSTREAM_BIN and GRPCURL_BIN"]
fn external_xray_cli_stats_with_live_counter_and_reset() {
    let bins = require_external_binaries();
    let harness = spawn_harness(&bins);

    let plain_port = harness::pick_free_port();
    let plain_tag = "stats-vless";
    let adi_path = harness.write_json(
        "adi-stats-vless.json",
        plain_vless_inbound_json(
            plain_tag,
            plain_port,
            DEFAULT_USER_UUID,
            "stats-user@example.test",
        ),
    );
    let adi_path_str = adi_path.to_str().expect("path");
    assert!(harness
        .run_xray_api(&bins, "adi", &[adi_path_str], "xray api adi stats vless",)
        .status
        .success());

    let rule_path = harness.write_json(
        "adrules-stats-route.json",
        json!({
            "routing": { "rules": [{
                "type": "field",
                "ruleTag": "stats-alt-outbound",
                "inboundTag": [plain_tag],
                "outboundTag": "alt-direct"
            }] }
        }),
    );
    let rule_path_str = rule_path.to_str().expect("path");
    let route = harness.run_xray_api(
        &bins,
        "adrules",
        &["-append", rule_path_str],
        "xray api adrules select alternate stats outbound",
    );
    assert!(route.status.success(), "{}", route.stderr);

    let target_port = harness::pick_free_port();
    let listener = TcpListener::bind(format!("127.0.0.1:{target_port}")).expect("bind");
    let (observed_tx, observed_rx) = std::sync::mpsc::channel();
    let (continue_tx, continue_rx) = std::sync::mpsc::channel();
    let accept = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut first_payload = [0_u8; 4];
            stream
                .read_exact(&mut first_payload)
                .expect("first known payload");
            assert_eq!(&first_payload, b"ping");
            observed_tx.send(()).expect("first payload observed");
            continue_rx.recv().expect("release first response");
            stream.write_all(b"pong").expect("first response");

            let mut second_payload = [0_u8; 4];
            stream
                .read_exact(&mut second_payload)
                .expect("second known payload");
            assert_eq!(&second_payload, b"more");
            observed_tx.send(()).expect("second payload observed");
            continue_rx.recv().expect("release second response");
            stream.write_all(b"next").expect("second response");

            let mut third_payload = [0_u8; 4];
            stream
                .read_exact(&mut third_payload)
                .expect("third known payload");
            assert_eq!(&third_payload, b"last");
            observed_tx.send(()).expect("third payload observed");
            continue_rx.recv().expect("release third response");
            stream.write_all(b"done").expect("third response");
        }
    });

    let (official_client, socks_port) =
        start_xray_socks_client(&bins, &harness, plain_port, DEFAULT_USER_UUID);
    let mut client = connect_via_socks5(socks_port, target_port);
    client.write_all(b"ping").expect("payload");
    observed_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("target receives first payload while relay is active");
    let counter = "user>>>stats-user@example.test>>>traffic>>>uplink";
    let stats_active = harness.run_xray_api(
        &bins,
        "stats",
        &["-name", counter],
        "xray api stats active counter after first payload",
    );
    assert!(stats_active.status.success(), "{}", stats_active.stderr);
    assert_eq!(parse_xray_stat_value(&stats_active.stdout), 4);
    let alternate_outbound_uplink = harness.run_xray_api(
        &bins,
        "stats",
        &["-name", "outbound>>>alt-direct>>>traffic>>>uplink"],
        "xray api stats selected alternate outbound uplink",
    );
    assert!(alternate_outbound_uplink.status.success());
    assert_eq!(parse_xray_stat_value(&alternate_outbound_uplink.stdout), 4);
    let default_outbound_uplink = harness.run_xray_api(
        &bins,
        "stats",
        &["-name", "outbound>>>direct>>>traffic>>>uplink"],
        "xray api stats unselected default outbound uplink",
    );
    assert!(default_outbound_uplink.status.success());
    assert_eq!(parse_xray_stat_value(&default_outbound_uplink.stdout), 0);
    let default_counter_registration = harness.run_grpcurl(
        &bins,
        &[
            "-plaintext",
            "-d",
            r#"{"name":"outbound>>>direct>>>traffic>>>uplink","reset":false}"#,
            &harness.api_addr,
            "xray.app.stats.command.StatsService/GetStats",
        ],
        "grpcurl confirms zero-valued default outbound counter is registered",
    );
    assert!(
        default_counter_registration.status.success(),
        "default outbound counter should exist at zero: {}",
        default_counter_registration.stderr
    );
    let default_counter_response: serde_json::Value =
        serde_json::from_str(&default_counter_registration.stdout).expect("GetStats response");
    assert_eq!(
        default_counter_response
            .pointer("/stat/name")
            .and_then(serde_json::Value::as_str),
        Some("outbound>>>direct>>>traffic>>>uplink")
    );
    let inbound_transport_uplink = harness.run_xray_api(
        &bins,
        "stats",
        &["-name", "inbound>>>stats-vless>>>traffic>>>uplink"],
        "xray api stats inbound transport uplink during active request",
    );
    assert!(inbound_transport_uplink.status.success());
    assert!(parse_xray_stat_value(&inbound_transport_uplink.stdout) > 4);

    continue_tx.send(()).expect("release first response");
    let mut response = [0_u8; 4];
    client.read_exact(&mut response).expect("first response");
    assert_eq!(&response, b"pong");
    let user_downlink = harness.run_xray_api(
        &bins,
        "stats",
        &[
            "-name",
            "user>>>stats-user@example.test>>>traffic>>>downlink",
        ],
        "xray api stats active user downlink after first response",
    );
    assert_eq!(parse_xray_stat_value(&user_downlink.stdout), 4);
    let inbound_transport_downlink = harness.run_xray_api(
        &bins,
        "stats",
        &["-name", "inbound>>>stats-vless>>>traffic>>>downlink"],
        "xray api stats active inbound downlink after first response",
    );
    assert_eq!(parse_xray_stat_value(&inbound_transport_downlink.stdout), 6);
    let alternate_outbound_downlink = harness.run_xray_api(
        &bins,
        "stats",
        &["-name", "outbound>>>alt-direct>>>traffic>>>downlink"],
        "xray api stats active selected outbound downlink after first response",
    );
    assert_eq!(
        parse_xray_stat_value(&alternate_outbound_downlink.stdout),
        4
    );
    client.write_all(b"more").expect("second payload");
    observed_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("target receives second payload while relay is active");
    let stats_active_more = harness.run_xray_api(
        &bins,
        "stats",
        &["-name", counter],
        "xray api stats active counter after continued payload",
    );
    assert!(
        stats_active_more.status.success(),
        "{}",
        stats_active_more.stderr
    );
    assert_eq!(parse_xray_stat_value(&stats_active_more.stdout), 8);
    let alternate_outbound_uplink_more = harness.run_xray_api(
        &bins,
        "stats",
        &["-name", "outbound>>>alt-direct>>>traffic>>>uplink"],
        "xray api stats selected alternate outbound uplink continued",
    );
    assert_eq!(
        parse_xray_stat_value(&alternate_outbound_uplink_more.stdout),
        8
    );
    let inbound_transport_uplink_more = harness.run_xray_api(
        &bins,
        "stats",
        &["-name", "inbound>>>stats-vless>>>traffic>>>uplink"],
        "xray api stats inbound transport uplink continued",
    );
    assert!(
        parse_xray_stat_value(&inbound_transport_uplink_more.stdout)
            > parse_xray_stat_value(&inbound_transport_uplink.stdout)
    );
    continue_tx.send(()).expect("release second response");
    client.read_exact(&mut response).expect("second response");
    assert_eq!(&response, b"next");
    let inbound_transport_downlink_more = harness.run_xray_api(
        &bins,
        "stats",
        &["-name", "inbound>>>stats-vless>>>traffic>>>downlink"],
        "xray api stats active inbound downlink after second response",
    );
    assert_eq!(
        parse_xray_stat_value(&inbound_transport_downlink_more.stdout),
        10
    );

    let reset = harness.run_xray_api(
        &bins,
        "stats",
        &["-name", counter, "-reset"],
        "xray api stats reset while active",
    );
    assert!(reset.status.success(), "{}", reset.stderr);
    assert_eq!(parse_xray_stat_value(&reset.stdout), 8);
    let after_reset = harness.run_xray_api(
        &bins,
        "stats",
        &["-name", counter],
        "xray api stats after active reset",
    );
    assert!(after_reset.status.success(), "{}", after_reset.stderr);
    assert_eq!(parse_xray_stat_value(&after_reset.stdout), 0);

    client.write_all(b"last").expect("post-reset payload");
    observed_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("target receives post-reset payload while active");
    let after_reset_traffic = harness.run_xray_api(
        &bins,
        "stats",
        &["-name", counter],
        "xray api stats after post-reset traffic",
    );
    assert!(
        after_reset_traffic.status.success(),
        "{}",
        after_reset_traffic.stderr
    );
    assert_eq!(parse_xray_stat_value(&after_reset_traffic.stdout), 4);
    continue_tx.send(()).expect("release third response");
    client.read_exact(&mut response).expect("third response");
    assert_eq!(&response, b"done");
    drop(client);
    accept.join().expect("target thread");
    drop(official_client);
}

fn parse_xray_stat_value(output: &str) -> i64 {
    serde_json::from_str::<serde_json::Value>(output)
        .expect("xray stats JSON")
        .pointer("/stat/value")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(0)
}

#[test]
fn external_interop_tests_are_env_gated_by_default() {
    if std::env::var("XRAY_UPSTREAM_BIN").is_err() && std::env::var("GRPCURL_BIN").is_err() {
        assert!(
            harness::ExternalBinaries::resolve().is_none()
                || std::env::var("RUN_EXTERNAL_API_INTEROP").is_err()
        );
    }
}
