#
# Copyright 2016 Hewlett-Packard Development Company, L.P.
#
# SPDX-License-Identifier: Apache-2.0
import ast
import types

import testtools

from bandit.core import blacklisting


class BlacklistingTests(testtools.TestCase):
    def test_report_issue(self):
        data = {"level": "HIGH", "message": "test {name}", "id": "B000"}

        issue = blacklisting.report_issue(data, "name")
        issue_dict = issue.as_dict(with_code=False)
        self.assertIsInstance(issue_dict, dict)
        self.assertEqual("B000", issue_dict["test_id"])
        self.assertEqual("HIGH", issue_dict["issue_severity"])
        self.assertEqual({}, issue_dict["issue_cwe"])
        self.assertEqual("HIGH", issue_dict["issue_confidence"])
        self.assertEqual("test name", issue_dict["issue_text"])

    def test_report_issue_defaults(self):
        data = {"message": "test {name}"}

        issue = blacklisting.report_issue(data, "name")
        issue_dict = issue.as_dict(with_code=False)
        self.assertIsInstance(issue_dict, dict)
        self.assertEqual("LEGACY", issue_dict["test_id"])
        self.assertEqual("MEDIUM", issue_dict["issue_severity"])
        self.assertEqual({}, issue_dict["issue_cwe"])
        self.assertEqual("HIGH", issue_dict["issue_confidence"])
        self.assertEqual("test name", issue_dict["issue_text"])

    def test_blacklist_importfrom_reports_matched_qualname(self):
        config = {
            "ImportFrom": [
                {
                    "id": "B403",
                    "level": "LOW",
                    "message": "associated with {name} module",
                    "qualnames": ["pickle"],
                }
            ],
        }
        node = ast.parse("from pickle import loads as lp").body[0]
        issue = blacklisting.blacklist(
            types.SimpleNamespace(node=node), config
        )
        self.assertEqual("associated with pickle module", issue.text)

    def test_blacklist_import_reports_matched_qualname(self):
        config = {
            "Import": [
                {
                    "id": "B406",
                    "level": "LOW",
                    "message": "Using {name} to parse untrusted XML data",
                    "qualnames": ["xml.sax"],
                }
            ],
        }
        node = ast.parse("import xml.sax.expatreader as bad").body[0]
        issue = blacklisting.blacklist(
            types.SimpleNamespace(node=node), config
        )
        self.assertEqual(
            "Using xml.sax to parse untrusted XML data", issue.text
        )

    def test_blacklist_importfrom_submodule_reports_matched_qualname(self):
        config = {
            "ImportFrom": [
                {
                    "id": "B406",
                    "level": "LOW",
                    "message": "Using {name} to parse untrusted XML data",
                    "qualnames": ["xml.sax"],
                }
            ],
        }
        node = ast.parse("from xml import sax").body[0]
        issue = blacklisting.blacklist(
            types.SimpleNamespace(node=node), config
        )
        self.assertEqual(
            "Using xml.sax to parse untrusted XML data", issue.text
        )
