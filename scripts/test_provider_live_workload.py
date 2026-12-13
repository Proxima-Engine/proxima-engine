#!/usr/bin/env python3
"""Dependency-free unit tests for the shared all-provider workload contract."""
import importlib.util
import os
import pathlib
import unittest

ROOT=pathlib.Path(__file__).resolve().parent
SPEC=importlib.util.spec_from_file_location("provider_live_workload",ROOT/"provider-live-workload.py")
WORKLOAD=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(WORKLOAD)

class ProviderLiveWorkloadTests(unittest.TestCase):
    def test_catalog_contains_all_thirteen_providers(self):
        self.assertEqual(len(WORKLOAD.PROVIDERS),13)
        self.assertEqual(len(set(WORKLOAD.PROVIDERS)),13)

    def test_percentiles_are_interpolated_and_empty_safe(self):
        self.assertEqual(WORKLOAD.percentile([],0.5),None)
        self.assertEqual(WORKLOAD.percentile([1,2,3,4],0.5),2.5)
        self.assertEqual(WORKLOAD.percentile([1,2,3,4],0.95),3.85)

    def test_example_config_has_two_tenant_profiles_for_all_providers(self):
        import json
        config=json.loads((ROOT/"provider-bench-config.example.json").read_text())
        self.assertEqual(set(config),set(WORKLOAD.PROVIDERS))
        for provider,profile in config.items():
            tenants=profile["tenants"]
            with self.subTest(provider=provider):
                self.assertGreaterEqual(len(tenants),2)
                self.assertEqual(len({entry["tenant_id"] for entry in tenants}),len(tenants))
                for entry in tenants:
                    if provider in ("postgres","cockroach","mysql","mariadb","sqlserver","sqlite","oracle"):
                        self.assertTrue(entry.get("query"))
                    if provider in ("elasticsearch","opensearch"):
                        self.assertTrue(entry.get("query"))

    def test_environment_references_expand_recursively(self):
        os.environ["PROXIMA_TEST_VALUE"]="tenant-secret"
        try:
            value=WORKLOAD.expand_env({"dsn":"${PROXIMA_TEST_VALUE}","nested":["${PROXIMA_TEST_VALUE}"]})
            self.assertEqual(value,{"dsn":"tenant-secret","nested":["tenant-secret"]})
        finally:
            os.environ.pop("PROXIMA_TEST_VALUE",None)

    def test_sql_probe_must_be_one_read_only_statement(self):
        for query in ("SELECT tenant_id FROM probe","WITH rows AS (SELECT 1) SELECT tenant_id FROM rows"):
            WORKLOAD.validate_read_query(query)
        for query in ("SELECT 1; SELECT 2","DELETE FROM probe","UPDATE probe SET tenant_id='x'","DROP TABLE probe"):
            with self.subTest(query=query), self.assertRaises(ValueError):
                WORKLOAD.validate_read_query(query)

    def test_tenant_probe_rejects_cross_tenant_result(self):
        WORKLOAD.verify_tenant_value("tenant-a","tenant-a","postgres")
        with self.assertRaisesRegex(RuntimeError,"outside tenant"):
            WORKLOAD.verify_tenant_value("tenant-b","tenant-a","postgres")

    def test_error_sanitizer_redacts_configured_secrets_and_uri_passwords(self):
        message=WORKLOAD.sanitize_error("failed password=topsecret mongodb://user:secret@host/db",["topsecret","secret"])
        self.assertNotIn("topsecret",message)
        self.assertNotIn("secret@",message)
        self.assertIn("[REDACTED]",message)

if __name__=="__main__":
    unittest.main(verbosity=2)
