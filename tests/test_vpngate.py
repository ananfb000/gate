import base64

import pytest

import vpngate
from vpngate import ConfigError, Node


def b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def make_config(**overrides):
    values = dict(
        vpngate_api="http://example.invalid/api",
        vpngate_mirror="https://example.invalid/mirror.json",
        worker_base="https://worker.example.com/check?sstp=vpn:vpn@",
        concurrency=4,
        check_timeout=5.0,
        deadline_s=60.0,
        http_timeout=5.0,
        max_check_nodes=0,
        public_dir="/tmp/public",
        template_html="/tmp/index.html",
        edge_hosts=("a.example.com:443", "b.example.com:443"),
        optimal_api="",
        nodes_url="https://owner.github.io/repo/nodes.txt",
        min_success_ratio=0.0,
        max_residential_per_country=20,
        max_datacenter_per_country=10,
        max_unknown_per_country=5,
    )
    values.update(overrides)
    return vpngate.Config(**values)


# ---------------------------------------------------------------------------
# 配置归一化
# ---------------------------------------------------------------------------
def test_normalize_worker_full_url_kept():
    url = "https://abc.workers.dev/check?sstp=vpn:vpn@"
    assert vpngate.normalize_worker_base(url) == url


def test_normalize_worker_bare_host():
    assert (
        vpngate.normalize_worker_base("abc.workers.dev")
        == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


def test_normalize_worker_missing_query():
    assert (
        vpngate.normalize_worker_base("https://abc.workers.dev/check")
        == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


def test_normalize_worker_incomplete_sstp_value():
    result = vpngate.normalize_worker_base("https://abc.workers.dev/check?sstp=")
    assert result.endswith("sstp=vpn:vpn@")


def test_normalize_worker_placeholder_raises():
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("https://你的域名/check?sstp=vpn:vpn@")
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("https://YOUR_GITHUB_USERNAME.github.io")


def test_normalize_worker_query_without_path():
    assert (
        vpngate.normalize_worker_base("https://abc.workers.dev?sstp=vpn:vpn@")
        == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


def test_normalize_worker_empty_raises():
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("")


# ---------------------------------------------------------------------------
# 端点归一化（含 IPv6）
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "raw,expected",
    [
        ("1.2.3.4:443", "1.2.3.4:443"),
        ("example.com", "example.com:443"),
        ("example.com:8443", "example.com:8443"),
        ("2001:db8::1", "[2001:db8::1]:443"),
        ("[2001:db8::1]:8443", "[2001:db8::1]:8443"),
        ("1.2.3.4:443#备注", "1.2.3.4:443"),
        ("1.2.3.4:99999", None),
        ("", None),
        ("bad host", None),
    ],
)
def test_normalize_endpoint(raw, expected):
    assert vpngate.normalize_endpoint(raw) == expected


def test_parse_edge_hosts_dedupes_and_skips_invalid():
    result = vpngate.parse_edge_hosts("a.com:443, a.com:443, b.com:8443, bad host")
    assert result == ["a.com:443", "b.com:8443"]


# ---------------------------------------------------------------------------
# CSV / 镜像解析
# ---------------------------------------------------------------------------
HEADER = (
    "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,"
    "TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64"
)


def test_parse_csv_reads_header_and_skips_star_rows():
    tcp_config = b64("proto tcp\nremote 219.100.37.153 443\n")
    udp_config = b64("proto udp\nremote 219.100.37.154 1194\n")
    text = "\n".join(
        [
            "*",
            HEADER,
            f"public-vpn-153,219.100.37.153,123456,45,1000000,Japan,JP,10,100,100,100,2weeks,op,,{tcp_config}",
            "*",
            f"public-vpn-154,219.100.37.154,999,80,1000000,Japan,JP,1,1,1,1,2weeks,op,,{udp_config}",
            "#",
        ]
    )
    rows = vpngate.parse_csv(text)
    assert len(rows) == 2
    assert rows[0]["host"] == "public-vpn-153"
    assert rows[0]["country_short"] == "JP"
    assert rows[0]["ping"] == 45

    nodes = vpngate.to_sstp_nodes(rows)
    assert len(nodes) == 1
    assert nodes[0].host == "public-vpn-153.opengw.net"
    assert nodes[0].port == 443


def test_to_sstp_nodes_keeps_full_domain_and_skips_missing_proto():
    rows = [
        {
            "host": "public-vpn-9.vpngate.net",
            "ip": "1.1.1.1",
            "country_long": "Japan",
            "country_short": "JP",
            "config_b64": b64("remote 1.1.1.1 443\n"),
        },
        {
            "host": "public-vpn-10",
            "ip": "1.1.1.2",
            "country_long": "Japan",
            "country_short": "JP",
            "config_b64": b64("proto tcp\nremote 1.1.1.2 443\n"),
        },
    ]
    nodes = vpngate.to_sstp_nodes(rows)
    assert len(nodes) == 1
    assert nodes[0].host == "public-vpn-10.opengw.net"


def test_parse_mirror_json_reads_servers():
    data = [
        {
            "servers": [
                {
                    "hostname": "public-vpn-1",
                    "ip": "1.1.1.1",
                    "countrylong": "Japan",
                    "countryshort": "JP",
                    "ping": "12",
                    "score": "999",
                    "openvpn_configdata_base64": b64("proto tcp\nremote 1.1.1.1 443\n"),
                }
            ]
        },
        1700000000000,
    ]
    rows = vpngate.parse_mirror_json(data)
    assert len(rows) == 1
    assert rows[0]["ping"] == 12
    assert vpngate.to_sstp_nodes(rows)[0].port == 443


# ---------------------------------------------------------------------------
# 去重 / 排序 / 分类
# ---------------------------------------------------------------------------
def test_dedupe_and_prioritize():
    nodes = [
        Node("b.opengw.net", 443, "1.1.1.2", "Japan", "JP", ping=100, score=1),
        Node("a.opengw.net", 443, "1.1.1.1", "Japan", "JP", ping=None, score=5),
        Node("b.opengw.net", 443, "1.1.1.2", "Japan", "JP", ping=100, score=1),
        Node("c.opengw.net", 443, "1.1.1.3", "Japan", "JP", ping=20, score=3),
    ]
    unique = vpngate.dedupe_nodes(nodes)
    assert len(unique) == 3
    ordered = vpngate.prioritize(unique)
    assert [n.host for n in ordered] == ["c.opengw.net", "b.opengw.net", "a.opengw.net"]


def test_classify_prefers_worker_flag():
    assert vpngate.classify_network("GOOGLE LLC", False) == "residential"
    assert vpngate.classify_network("NTT EAST", True) == "datacenter"
    assert vpngate.classify_network("", None) == "unknown"


def test_classify_falls_back_to_org_keywords():
    assert vpngate.classify_network("Google LLC", None) == "datacenter"
    assert vpngate.classify_network("NTT EAST", None) == "residential"
    assert vpngate.classify_network(None, None) == "unknown"


def test_classify_detailed_worker_flag_has_high_confidence():
    assert vpngate.classify_network_detailed("GOOGLE LLC", True) == (
        "datacenter", 0.95, "worker_is_datacenter=true",
    )
    assert vpngate.classify_network_detailed("GOOGLE LLC", False) == (
        "residential", 0.9, "worker_is_datacenter=false",
    )


def test_classify_detailed_keyword_match_has_low_confidence():
    label, confidence, reason = vpngate.classify_network_detailed("NTT EAST", None)
    assert (label, confidence) == ("residential", 0.65)
    assert reason.startswith("org_keyword:")
    assert vpngate.classify_network_detailed("QuadraNet Enterprises", None)[0] == "datacenter"
    assert vpngate.classify_network_detailed(None, None) == ("unknown", 0.0, "no_signal")


def test_classify_detailed_new_keywords():
    # 韩国 / 欧美家宽 ISP
    for org in ("KT Corporation", "SK Broadband", "SK Telecom", "LG Uplus",
                "Spectrum", "Charter Communications", "Cox Communications",
                "Frontier Communications", "CenturyLink"):
        assert vpngate.classify_network(org, None) == "residential", org
    # 机房
    for org in ("QuadraNet", "Choopa", "Contabo", "IONOS", "Oracle Cloud"):
        assert vpngate.classify_network(org, None) == "datacenter", org
    # Worker 标记优先于关键字
    assert vpngate.classify_network("KT Corporation", True) == "datacenter"


def test_config_load_defaults_concurrency_16_and_unknown_cap(monkeypatch):
    monkeypatch.setenv("CHECK_WORKER", "https://check.test.local/check?sstp=vpn:vpn@")
    for key in ("CHECK_CONCURRENCY", "MAX_UNKNOWN_PER_COUNTRY", "MIN_SUCCESS_RATIO",
                "DOMAIN", "EDGE_HOSTS", "HOSTS_ENTRY"):
        monkeypatch.delenv(key, raising=False)
    cfg = vpngate.Config.load()
    assert cfg.concurrency == 16
    assert cfg.max_unknown_per_country == 5
    assert cfg.min_success_ratio == 0.0
    monkeypatch.setenv("MAX_UNKNOWN_PER_COUNTRY", "2")
    assert vpngate.Config.load().max_unknown_per_country == 2


# ---------------------------------------------------------------------------
# 产物
# ---------------------------------------------------------------------------
def sample_data():
    return {
        "countries": {
            "JP": {
                "code": "JP",
                "name": "日本",
                "count": 3,
                "residential": 2,
                "datacenter": 1,
                "unknown": 0,
                "nodes": [
                    {"host": "a.opengw.net", "port": 443, "residential": "residential", "latency_ms": 30},
                    {"host": "b.opengw.net", "port": 443, "residential": "residential", "latency_ms": 50},
                    {"host": "c.opengw.net", "port": 443, "residential": "datacenter", "latency_ms": 10},
                ],
            }
        }
    }


def test_build_nodes_text_caps_and_formats():
    cfg = make_config(max_residential_per_country=1, max_datacenter_per_country=1)
    text = vpngate.build_nodes_text(sample_data(), ["a.example.com:443"], cfg)
    lines = text.strip().splitlines()
    assert len(lines) == 2
    assert lines[0].startswith("a.example.com:443#日本-住宅-01$sstp://vpn:vpn@a.opengw.net:443")
    assert lines[1].startswith("a.example.com:443#日本-机房-01$sstp://vpn:vpn@c.opengw.net:443")


def test_build_nodes_text_sanitizes_remark_and_dedupes_links():
    data = {"countries": {"XX": {"code": "XX", "name": "Bad#Name$X", "nodes": [
        {"host": "a.opengw.net", "port": 443, "residential": "unknown", "latency_ms": 5},
        {"host": "a.opengw.net", "port": 443, "residential": "unknown", "latency_ms": 5},
    ]}}}
    cfg = make_config()
    text = vpngate.build_nodes_text(data, ["edge.example.com:443"], cfg)
    lines = text.strip().splitlines()
    assert len(lines) == 1
    assert "#" in lines[0]
    remark = lines[0].split("#", 1)[1].split("$", 1)[0]
    assert "#" not in remark and "$" not in remark


def test_build_nodes_text_requires_edge_pool():
    with pytest.raises(ConfigError):
        vpngate.build_nodes_text(sample_data(), [], make_config())


def test_build_outputs_stats_and_country_grouping():
    results = [
        {"host": "a.opengw.net", "port": 443, "success": True, "country": "Japan", "country_code": "JP",
         "residential": "residential", "latency_ms": 40, "worker_error": False},
        {"host": "b.opengw.net", "port": 443, "success": True, "country": "Japan", "country_code": "JP",
         "residential": "datacenter", "latency_ms": 10, "worker_error": False},
        {"host": "c.opengw.net", "port": 443, "success": False, "country": "Japan", "country_code": "JP",
         "residential": "unknown", "latency_ms": None, "worker_error": True},
    ]
    data = vpngate.build_outputs(
        results=results,
        raw_count=10,
        sstp_count=8,
        source="vpngate.net/api/iphone",
        worker_host="worker.example.com",
        duration_s=12.34,
        timed_out=0,
    )
    assert data["schema_version"] == vpngate.SCHEMA_VERSION
    assert data["stats"]["success"] == 2
    assert data["stats"]["failed"] == 1
    assert data["stats"]["worker_errors"] == 1
    assert data["stats"]["countries"] == 1
    group = data["countries"]["JP"]
    assert group["count"] == 2
    assert group["residential"] == 1
    assert group["datacenter"] == 1
    assert group["nodes"][0]["host"] == "a.opengw.net"
    assert "available" not in data


def test_build_nodes_text_unknown_has_own_cap_not_datacenter():
    nodes = (
        [{"host": f"dc{i}.opengw.net", "port": 443, "residential": "datacenter", "latency_ms": i}
         for i in range(3)]
        + [{"host": f"u{i}.opengw.net", "port": 443, "residential": "unknown", "latency_ms": 100 + i}
           for i in range(12)]
        + [{"host": f"r{i}.opengw.net", "port": 443, "residential": "residential", "latency_ms": i}
           for i in range(2)]
    )
    data = {"countries": {"JP": {"code": "JP", "name": "日本", "nodes": nodes}}}
    cfg = make_config(max_residential_per_country=2, max_datacenter_per_country=2,
                      max_unknown_per_country=2)
    lines = vpngate.build_nodes_text(data, ["edge.example.com:443"], cfg).strip().splitlines()
    assert len(lines) == 6  # 住宅 2 + 机房 2 + 未知 2，未知没有挤占机房名额
    assert sum("机房" in line for line in lines) == 2
    assert sum("未知" in line for line in lines) == 2


def test_build_nodes_text_stable_first_within_kind():
    data = {"countries": {"JP": {"code": "JP", "name": "日本", "nodes": [
        {"host": "new.opengw.net", "port": 443, "residential": "residential",
         "latency_ms": 10, "stable": False},
        {"host": "old.opengw.net", "port": 443, "residential": "residential",
         "latency_ms": 100, "stable": True},
    ]}}}
    cfg = make_config(max_residential_per_country=1, max_datacenter_per_country=0,
                      max_unknown_per_country=0)
    text = vpngate.build_nodes_text(data, ["edge.example.com:443"], cfg)
    assert "old.opengw.net" in text
    assert "new.opengw.net" not in text


def test_build_outputs_new_stats():
    results = [
        {"host": "a.opengw.net", "port": 443, "success": True, "country": "Japan",
         "country_code": "JP", "residential": "residential", "residential_confidence": 0.9,
         "latency_ms": 40, "worker_error": False, "retried": True, "stable": True},
        {"host": "b.opengw.net", "port": 443, "success": True, "country": "Japan",
         "country_code": "JP", "residential": "residential", "residential_confidence": 0.65,
         "latency_ms": 10, "worker_error": False, "retried": False, "stable": False},
        {"host": "c.opengw.net", "port": 443, "success": False, "country": "Japan",
         "country_code": "JP", "residential": "unknown", "latency_ms": None,
         "worker_error": True, "retried": True, "stable": False},
    ]
    data = vpngate.build_outputs(results=results, raw_count=3, sstp_count=3,
                                 source="test", worker_host="worker.example.com",
                                 duration_s=1.0, timed_out=0)
    assert data["stats"]["residential_high_confidence"] == 1
    assert data["stats"]["stable"] == 1
    assert data["stats"]["new"] == 1
    assert data["stats"]["worker_retried"] == 2
    assert data["countries"]["JP"]["stable"] == 1
    assert data["countries"]["JP"]["new"] == 1


# ---------------------------------------------------------------------------
# 历史稳定性
# ---------------------------------------------------------------------------
def _result(host, success=True):
    return {"host": host, "port": 443, "success": success, "country": "Japan",
            "country_code": "JP", "residential": "residential", "latency_ms": 10}


def test_apply_history_no_previous_is_first_round():
    results = [_result("a.opengw.net"), _result("b.opengw.net", success=False)]
    vpngate.apply_history(results, None)
    assert results[0]["stable"] is True
    assert results[0]["consecutive_successes"] == 1
    assert results[0]["prev_success"] is False
    assert results[1]["stable"] is False
    assert results[1]["consecutive_successes"] == 0


def test_apply_history_stable_only_when_previous_success():
    previous = {"countries": {"JP": {"nodes": [
        {"host": "a.opengw.net", "port": 443, "success": True},
        {"host": "c.opengw.net", "port": 443, "success": False},
    ]}}}
    results = [_result("a.opengw.net"), _result("b.opengw.net"), _result("c.opengw.net")]
    vpngate.apply_history(results, previous)
    assert (results[0]["stable"], results[0]["consecutive_successes"]) == (True, 2)
    assert (results[1]["stable"], results[1]["consecutive_successes"]) == (False, 1)
    assert (results[2]["stable"], results[2]["consecutive_successes"]) == (False, 1)
    assert results[0]["prev_success"] is True
    assert results[1]["prev_success"] is False


class _FakeResponse:
    def __init__(self, status_code=200, payload=None, json_error=False, text=""):
        self.status_code = status_code
        self._payload = payload
        self._json_error = json_error
        self.text = text

    def json(self):
        if self._json_error:
            raise ValueError("not json")
        return self._payload


class _FakeSession:
    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = []

    def get(self, url, timeout=None):
        self.calls.append(url)
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def test_fetch_previous_data_ok_and_failures():
    cfg = make_config(nodes_url="https://owner.github.io/repo/nodes.txt")
    previous = {"countries": {"JP": {"nodes": [{"host": "a.opengw.net", "port": 443}]}}}
    session = _FakeSession([_FakeResponse(200, previous)])
    assert vpngate.fetch_previous_data(cfg, session) == previous
    assert session.calls[0] == "https://owner.github.io/repo/data.json"

    for bad in ([_FakeResponse(404, {})],
                [_FakeResponse(200, {"no_countries": True})],
                [_FakeResponse(200, None, json_error=True)],
                [ConnectionError("down")]):
        assert vpngate.fetch_previous_data(cfg, _FakeSession(bad)) is None
    assert vpngate.fetch_previous_data(
        make_config(nodes_url="https://owner.github.io/repo/"), _FakeSession([])) is None


# ---------------------------------------------------------------------------
# 优选 API：只保留 443 / 8443，丢掉全量列表里的非标准端口
# ---------------------------------------------------------------------------
def test_fetch_optimal_endpoints_filters_nonstandard_ports():
    cfg = make_config(optimal_api="https://a.example.com/all.txt,https://b.example.com/all.txt")
    session = _FakeSession([
        _FakeResponse(200, text=(
            "1.2.3.4:443#HK 12ms\n"
            "5.6.7.8:16102#HK 90ms\n"
            "9.9.9.9:18002#JP 150ms\n"
            "1.2.3.4:443#HK 12ms\n"
        )),
        _FakeResponse(200, text=(
            "10.0.0.1:8443#天诚优选\n"
            "10.0.0.2:1891#天诚优选\n"
            "10.0.0.3:443#天诚优选\n"
        )),
    ])
    assert vpngate.fetch_optimal_endpoints(cfg, session) == [
        "1.2.3.4:443",
        "10.0.0.1:8443",
        "10.0.0.3:443",
    ]


def test_get_combined_edge_hosts_keeps_static_pool_unfiltered():
    cfg = make_config(
        edge_hosts=("static.example.com:443",),
        optimal_api="https://a.example.com/all.txt",
    )
    session = _FakeSession([
        _FakeResponse(200, text="1.2.3.4:1891#天诚优选\n1.2.3.5:443#HK 20ms\n"),
    ])
    assert vpngate.get_combined_edge_hosts(cfg, session) == [
        "static.example.com:443",
        "1.2.3.5:443",
    ]


# ---------------------------------------------------------------------------
# Worker 重试 / 健康检查
# ---------------------------------------------------------------------------
def _check_ok_payload():
    return {
        "success": True, "responseTime": 120, "colo": "NRT",
        "exit": {"ip": "198.51.100.7", "country": "Japan", "country_code": "JP",
                 "city": "Tokyo", "continent": "AS",
                 "asn": {"asn": 1234, "name": "NTT", "org": "NTT EAST"},
                 "is_datacenter": False},
    }


def test_check_one_retries_worker_error_then_succeeds():
    node = Node("a.opengw.net", 443, "1.1.1.1", "Japan", "JP")
    session = _FakeSession([_FakeResponse(500), _FakeResponse(200, _check_ok_payload())])
    result = vpngate.check_one(node, session, "https://worker.example.com/check?sstp=vpn:vpn@", 5.0)
    assert result["success"] is True
    assert result["retried"] is True
    assert result["worker_error"] is False
    assert result["residential"] == "residential"
    assert result["residential_confidence"] == 0.9
    assert result["residential_reason"] == "worker_is_datacenter=false"


def test_check_one_retries_exception_then_succeeds():
    node = Node("a.opengw.net", 443, "1.1.1.1", "Japan", "JP")
    session = _FakeSession([ConnectionError("reset"), _FakeResponse(200, _check_ok_payload())])
    result = vpngate.check_one(node, session, "https://worker.example.com/check?sstp=vpn:vpn@", 5.0)
    assert result["success"] is True
    assert result["retried"] is True


def test_check_one_retry_exhausted_is_worker_error():
    node = Node("a.opengw.net", 443, "1.1.1.1", "Japan", "JP")
    session = _FakeSession([_FakeResponse(500), _FakeResponse(503)])
    result = vpngate.check_one(node, session, "https://worker.example.com/check?sstp=vpn:vpn@", 5.0)
    assert result["success"] is False
    assert result["retried"] is True
    assert result["worker_error"] is True


def test_check_one_node_failure_is_not_retried():
    node = Node("a.opengw.net", 443, "1.1.1.1", "Japan", "JP")
    session = _FakeSession([_FakeResponse(200, {"success": False, "error": "sstp timeout"})])
    result = vpngate.check_one(node, session, "https://worker.example.com/check?sstp=vpn:vpn@", 5.0)
    assert result["success"] is False
    assert result["retried"] is False
    assert result["worker_error"] is False
    assert len(session.calls) == 1


def test_check_worker_health_ok_even_when_probe_target_is_not_sstp():
    cfg = make_config()
    # 探针目标 iplocate 不是 SSTP 节点，payload success=False 仍算 Worker 可用
    session = _FakeSession([_FakeResponse(200, {"success": False, "error": "not sstp"})])
    assert vpngate.check_worker_health(cfg, session) is True
    assert "www.iplocate.io" in session.calls[0]


def test_check_worker_health_fails_fast():
    cfg = make_config()
    with pytest.raises(SystemExit):
        vpngate.check_worker_health(cfg, _FakeSession([_FakeResponse(500)]))
    with pytest.raises(SystemExit):
        vpngate.check_worker_health(cfg, _FakeSession([ConnectionError("down")]))


def test_atomic_write_text(tmp_path):
    target = tmp_path / "out" / "nodes.txt"
    vpngate.atomic_write_text(str(target), "line1\nline2\n")
    assert target.read_text(encoding="utf-8") == "line1\nline2\n"
    assert list(target.parent.glob("*.tmp-*")) == []
