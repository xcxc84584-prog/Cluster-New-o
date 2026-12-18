import unittest
from cluster.Plugin.P08_CloudStorage.Task.preflight import inspect_rights


class Catalog:
    def __init__(self, schema=True, missing=None, denied=None, excess=None,
                 elevated=False, sequence_usage=True):
        self.schema = schema
        self.missing = missing
        self.denied = denied
        self.excess = excess
        self.elevated = elevated
        self.sequence_usage = sequence_usage

    def execute(self, query, args=()):
        if "to_regnamespace" in query:
            self.row = (1 if self.schema else None,)
        elif "FROM pg_roles" in query:
            self.row = (self.elevated, True, False)
        elif "to_regclass(%s)" in query:
            table = args[0].split(".")[-1]
            self.row = (None if table == self.missing else table,)
        elif "has_table_privilege" in query:
            table, right = args
            grants = {"log_templates": {"SELECT", "INSERT"},
                      "admin_log_events": {"SELECT", "INSERT"},
                      "audit_receipts": {"SELECT", "INSERT"},
                      "device_state": {"SELECT", "INSERT", "UPDATE"}}
            self.row = ((right in grants.get(table, set()) and args != self.denied) or args == self.excess,)
        elif "to_regclass" in query:
            self.row = ("sequence",)
        elif "has_sequence_privilege" in query:
            self.row = (self.sequence_usage, False)
        else:
            raise AssertionError(query)
        return self

    def fetchone(self):
        return self.row


class PreflightTests(unittest.TestCase):
    def test_dedicated_role(self):
        self.assertEqual(inspect_rights(Catalog()), [])

    def test_wrong_schema_and_missing_grants(self):
        self.assertEqual(inspect_rights(Catalog(schema=False)), ["SCHEMA_MISSING"])
        self.assertEqual(inspect_rights(Catalog(missing="device_state")), ["SCHEMA_MISSING"])
        self.assertEqual(inspect_rights(Catalog(denied=("device_state", "UPDATE"))), ["SYNC_GRANTS_MISSING"])
        self.assertEqual(inspect_rights(Catalog(sequence_usage=False)), ["SYNC_GRANTS_MISSING"])

    def test_rejects_access_to_other_tables_or_elevated_roles(self):
        self.assertEqual(inspect_rights(Catalog(excess=("sessions", "SELECT"))), ["ROLE_OVERPRIVILEGED"])
        self.assertEqual(inspect_rights(Catalog(elevated=True)), ["ROLE_OVERPRIVILEGED"])
