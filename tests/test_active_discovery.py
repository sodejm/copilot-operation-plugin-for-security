"""Offline fingerprinting and stored scanner export tests."""

import json
import tempfile
import unittest
from pathlib import Path

from cops.discovery import import_masscan_json, import_nmap_xml, infer_service_fingerprint
from cops.discovery.active_models import ConfidenceLevel, ObservedConfiguration, ObservedTLS


class TestFingerprints(unittest.TestCase):
    def test_ssh_fingerprint_preserves_banner_uncertainty(self):
        obs = ObservedConfiguration(raw_banner="SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n")
        fp = infer_service_fingerprint("ssh.corp.internal", 22, "tcp", obs)
        self.assertEqual(fp.service_name, "ssh")
        self.assertEqual(fp.product, "OpenSSH")
        self.assertEqual(fp.version, "8.9p1")
        self.assertIsNone(fp.os_inferred)
        self.assertEqual(fp.confidence, ConfidenceLevel.MEDIUM.value)
        self.assertTrue(any("self-reported" in reason for reason in fp.uncertainty_reasons))
        self.assertIn("ssh_protocol_banner", fp.evidence_sources)

    def test_generic_220_banner_does_not_identify_smtp_or_ftp_by_port(self):
        for port in (21, 25, 465, 587):
            with self.subTest(port=port):
                fp = infer_service_fingerprint(
                    "198.51.100.10", port, "tcp", ObservedConfiguration(raw_banner="220 Welcome\r\n")
                )
                self.assertEqual(fp.service_name, f"unknown-{port}")
                self.assertEqual(fp.confidence, ConfidenceLevel.UNCERTAIN.value)

    def test_udp_dns_requires_a_validated_query_response(self):
        for valid, expected in ((True, "dns"), (False, "unknown-5353")):
            with self.subTest(valid=valid):
                observed = ObservedConfiguration(
                    protocol_metadata={"probe_payload": "dns_root_ns_query", "dns_response_validated": valid}
                )
                fingerprint = infer_service_fingerprint("198.51.100.10", 5353, "udp", observed)
                self.assertEqual(fingerprint.service_name, expected)
                self.assertIsNone(fingerprint.product)
                self.assertIsNone(fingerprint.version)

    def test_protocol_specific_220_banner_identifies_service_on_nonstandard_port(self):
        for port, banner, service in (
            (2525, "220 mail.example.com ESMTP Postfix\r\n", "smtp"),
            (2121, "220 FTP service ready\r\n", "ftp"),
        ):
            with self.subTest(port=port):
                fp = infer_service_fingerprint("198.51.100.10", port, "tcp", ObservedConfiguration(raw_banner=banner))
                self.assertEqual(fp.service_name, service)
                self.assertEqual(fp.confidence, ConfidenceLevel.MEDIUM.value)

    def test_http_nginx_fingerprint_with_proxy_uncertainty(self):
        obs = ObservedConfiguration(
            http_status=200,
            http_headers={"Server": "nginx/1.18.0", "Content-Type": "text/html"},
        )
        fp = infer_service_fingerprint("web.corp.internal", 80, "tcp", obs)
        self.assertEqual(fp.service_name, "http")
        self.assertEqual(fp.product, "nginx")
        self.assertEqual(fp.version, "1.18.0")
        self.assertEqual(fp.confidence, ConfidenceLevel.MEDIUM.value)
        self.assertTrue(any("Server header can be masked" in r for r in fp.uncertainty_reasons))

    def test_cloudflare_cdn_masking_detected(self):
        obs = ObservedConfiguration(
            http_status=403,
            http_headers={"Server": "cloudflare", "cf-ray": "823902348092-IAD"},
        )
        fp = infer_service_fingerprint("edge.example.com", 443, "tcp", obs)
        self.assertEqual(fp.service_name, "http")
        self.assertEqual(fp.product, "Cloudflare Edge Proxy")
        self.assertEqual(fp.confidence, ConfidenceLevel.UNCERTAIN.value)
        self.assertTrue(any("Cloudflare reverse proxy fronting origin" in r for r in fp.uncertainty_reasons))

    def test_tls_mismatched_san_records_uncertainty(self):
        tls = ObservedTLS(
            version="TLSv1.3",
            cipher_suite="TLS_AES_256_GCM_SHA384",
            subject_cn="other.internal",
            sans=["other.internal", "alt.internal"],
            valid_until="2028-01-01T00:00:00Z",
        )
        obs = ObservedConfiguration(tls=tls, http_status=200)
        fp = infer_service_fingerprint("target.corp.internal", 443, "tcp", obs)
        self.assertEqual(fp.service_name, "https")
        self.assertEqual(fp.confidence, ConfidenceLevel.LOW.value)
        self.assertTrue(any("does not match target host" in r for r in fp.uncertainty_reasons))

    def test_expired_tls_certificate_uncertainty(self):
        tls = ObservedTLS(
            version="TLSv1.2",
            subject_cn="target.corp.internal",
            sans=["target.corp.internal"],
            valid_until="2020-01-01T00:00:00Z",
        )
        obs = ObservedConfiguration(tls=tls, http_status=200)
        fp = infer_service_fingerprint("target.corp.internal", 443, "tcp", obs)
        self.assertTrue(any("TLS certificate is expired" in r for r in fp.uncertainty_reasons))

    def test_invalid_or_naive_tls_expiry_records_uncertainty(self):
        for expiry in ("invalid", "2028-01-01T00:00:00"):
            with self.subTest(expiry=expiry):
                tls = ObservedTLS(subject_cn="target.example.com", sans=["target.example.com"], valid_until=expiry)
                fp = infer_service_fingerprint("target.example.com", 443, "tcp", ObservedConfiguration(tls=tls))
                self.assertEqual(fp.confidence, ConfidenceLevel.UNCERTAIN.value)
                self.assertTrue(any("expiry date could not be parsed" in reason for reason in fp.uncertainty_reasons))

    def test_tls_handshake_does_not_claim_http(self):
        fp = infer_service_fingerprint(
            "target.example.com", 443, "tcp", ObservedConfiguration(tls=ObservedTLS(version="TLSv1.3"))
        )
        self.assertEqual(fp.service_name, "tls")
        self.assertEqual(fp.evidence_sources, ["tls_handshake"])
        self.assertEqual(fp.confidence, ConfidenceLevel.UNCERTAIN.value)

    def test_port_association_is_not_http_evidence(self):
        for protocol in ("tcp", "udp"):
            with self.subTest(protocol=protocol):
                fp = infer_service_fingerprint("198.51.100.10", 443, protocol, ObservedConfiguration())
                self.assertEqual(fp.service_name, "unknown-443")
                self.assertEqual(fp.evidence_sources, ["port_association"])
                self.assertEqual(fp.confidence, ConfidenceLevel.UNCERTAIN.value)
                self.assertNotIn("http_service_probe", fp.evidence_sources)
                self.assertNotIn("tls_handshake", fp.evidence_sources)

    def test_generic_open_port_without_banner_is_uncertain(self):
        obs = ObservedConfiguration()
        fp = infer_service_fingerprint("198.51.100.10", 9999, "tcp", obs)
        self.assertEqual(fp.service_name, "unknown-9999")
        self.assertEqual(fp.confidence, ConfidenceLevel.UNCERTAIN.value)
        self.assertTrue(
            any("Port accepted TCP connection but emitted no descriptive" in r for r in fp.uncertainty_reasons)
        )


class TestToolOutputImporters(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)

    def test_import_masscan_json(self):
        masscan_data = [
            {
                "ip": "198.51.100.10",
                "timestamp": "1728130000",
                "ports": [{"port": 80, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 58}],
            },
            {
                "ip": "198.51.100.10",
                "timestamp": "1728130005",
                "ports": [{"port": 443, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 58}],
            },
            {
                "ip": "198.51.100.20",
                "timestamp": "1728130010",
                "ports": [
                    {"port": 22, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 60},
                    {"port": 53, "proto": "udp", "status": "open", "reason": "udp-response", "ttl": 60},
                ],
            },
        ]
        file_path = self.root / "masscan.json"
        file_path.write_text(json.dumps(masscan_data), encoding="utf-8")

        session = import_masscan_json(file_path, vantage="external", scope_ref="MASS-01")
        self.assertEqual(session.status, "completed")
        self.assertEqual(len(session.assessments), 4)
        self.assertEqual(set(session.approved_targets), {"198.51.100.10", "198.51.100.20"})
        self.assertEqual(set(session.approved_ports), {80, 443, 22})
        self.assertEqual(session.approved_udp_ports, [53])
        self.assertEqual({assessment.protocol for assessment in session.assessments}, {"tcp", "udp"})
        self.assertEqual(session.assessments[0].provenance.source_type, "masscan_export")

    def test_import_masscan_rejects_unsupported_protocol(self):
        file_path = self.root / "masscan-unsupported.json"
        file_path.write_text(
            json.dumps([{"ip": "198.51.100.10", "ports": [{"port": 53, "proto": "sctp"}]}]),
            encoding="utf-8",
        )

        with self.assertRaisesRegex(ValueError, "Unsupported Masscan protocol"):
            import_masscan_json(file_path)

    def test_import_nmap_xml(self):
        nmap_xml = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sV -oX out.xml 198.51.100.10">
<host>
  <status state="up"/>
  <address addr="198.51.100.10" addrtype="ipv4"/>
  <hostnames>
    <hostname name="web.corp.internal" type="user"/>
  </hostnames>
  <ports>
    <port protocol="tcp" portid="80">
      <state state="open" reason="syn-ack"/>
      <service name="http" product="nginx" version="1.18.0" method="probed"/>
    </port>
    <port protocol="tcp" portid="443">
      <state state="open" reason="syn-ack"/>
      <service name="https" product="nginx" version="1.18.0" tunnel="ssl" method="probed"/>
      <script id="ssl-cert" output="Subject: commonName=web.corp.internal"/>
    </port>
    <port protocol="udp" portid="53">
      <state state="open" reason="udp-response"/>
      <service name="domain" method="table"/>
    </port>
  </ports>
</host>
</nmaprun>
"""
        file_path = self.root / "nmap.xml"
        file_path.write_text(nmap_xml, encoding="utf-8")

        session = import_nmap_xml(file_path, vantage="external", scope_ref="NMAP-01")
        self.assertEqual(len(session.assessments), 3)
        self.assertEqual(session.approved_targets, ["web.corp.internal"])
        self.assertEqual(session.approved_ports, [80, 443])
        self.assertEqual(session.approved_udp_ports, [53])

        p80 = next(a for a in session.assessments if a.port == 80)
        self.assertEqual(p80.inferred_fingerprint.product, "nginx")
        self.assertEqual(p80.inferred_fingerprint.version, "1.18.0")
        self.assertEqual(p80.inferred_fingerprint.confidence, ConfidenceLevel.HIGH.value)

        p443 = next(a for a in session.assessments if a.port == 443)
        self.assertEqual(p443.observed_config.tls.subject_cn, "web.corp.internal")

        p53 = next(a for a in session.assessments if a.port == 53)
        self.assertEqual(p53.protocol, "udp")
        self.assertEqual(p53.inferred_fingerprint.service_name, "domain")
        self.assertIsNone(p53.inferred_fingerprint.product)
        self.assertEqual(p53.inferred_fingerprint.confidence, ConfidenceLevel.LOW.value)

    def test_import_nmap_rejects_unsupported_protocol(self):
        file_path = self.root / "nmap-unsupported.xml"
        file_path.write_text(
            """<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="198.51.100.10" addrtype="ipv4"/>
    <ports>
      <port protocol="sctp" portid="3868"><state state="open"/></port>
    </ports>
  </host>
</nmaprun>
""",
            encoding="utf-8",
        )

        with self.assertRaisesRegex(ValueError, "Unsupported Nmap protocol"):
            import_nmap_xml(file_path)


def test_nmap_import_rejects_declared_entities(tmp_path):
    from cops.discovery.importer import import_nmap_xml

    scan = tmp_path / "entities.xml"
    scan.write_text('<!DOCTYPE nmaprun [<!ENTITY expanded "payload">]><nmaprun>&expanded;</nmaprun>')
    with unittest.TestCase().assertRaisesRegex(ValueError, "entity declarations"):
        import_nmap_xml(scan)
