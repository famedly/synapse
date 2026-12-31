#
# This file is licensed under the Affero General Public License (AGPL) version 3.
#
# Copyright (C) 2026 New Vector, Ltd
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as
# published by the Free Software Foundation, either version 3 of the
# License, or (at your option) any later version.
#
# See the GNU Affero General Public License for more details:
# <https://www.gnu.org/licenses/agpl-3.0.html>.
#

from typing import Any

from synapse.config._base import ConfigError, RootConfig
from synapse.config.federation import FederationConfig

from tests import unittest


def _make_config(**options: Any) -> FederationConfig:
    config = FederationConfig(RootConfig())
    config.read_config(options)
    return config


class FederationDomainSuffixWhitelistTestCase(unittest.TestCase):
    def test_no_whitelist_allows_everything(self) -> None:
        """With neither option set, federation is unrestricted."""
        config = _make_config()

        self.assertFalse(config.federation_whitelist_enabled)
        self.assertTrue(
            config.is_domain_allowed_according_to_federation_whitelist("example.com")
        )

    def test_domain_whitelist_only(self) -> None:
        """The plain domain whitelist keeps matching whole domains only."""
        config = _make_config(federation_domain_whitelist=["example.com"])

        self.assertTrue(config.federation_whitelist_enabled)
        self.assertTrue(
            config.is_domain_allowed_according_to_federation_whitelist("example.com")
        )
        self.assertFalse(
            config.is_domain_allowed_according_to_federation_whitelist(
                "sub.example.com"
            )
        )

    def test_suffix_whitelist_matches_subdomains(self) -> None:
        """A suffix entry matches subdomains at any depth, but not the domain itself."""
        config = _make_config(federation_domain_suffix_whitelist=["example.com"])

        self.assertTrue(config.federation_whitelist_enabled)

        self.assertTrue(
            config.is_domain_allowed_according_to_federation_whitelist(
                "sub.example.com"
            )
        )
        self.assertTrue(
            config.is_domain_allowed_according_to_federation_whitelist(
                "deep.sub.example.com"
            )
        )

        # The suffix itself is not a subdomain of itself.
        self.assertFalse(
            config.is_domain_allowed_according_to_federation_whitelist("example.com")
        )
        # Nor is a domain which merely ends with the same characters.
        self.assertFalse(
            config.is_domain_allowed_according_to_federation_whitelist("notexample.com")
        )
        self.assertFalse(
            config.is_domain_allowed_according_to_federation_whitelist("example.com.ev")
        )
        # An empty first label is not a subdomain either.
        self.assertFalse(
            config.is_domain_allowed_according_to_federation_whitelist(".example.com")
        )

    def test_suffix_whitelist_does_not_match_shorter_suffix(self) -> None:
        """A suffix of `ample.com` does not match the domain `example.com`."""
        config = _make_config(federation_domain_suffix_whitelist=["ample.com"])

        self.assertFalse(
            config.is_domain_allowed_according_to_federation_whitelist("example.com")
        )
        self.assertFalse(
            config.is_domain_allowed_according_to_federation_whitelist(
                "sub.example.com"
            )
        )
        self.assertTrue(
            config.is_domain_allowed_according_to_federation_whitelist("sub.ample.com")
        )

    def test_suffix_whitelist_is_additive(self) -> None:
        """Both options are consulted, and either one allowing is enough."""
        config = _make_config(
            federation_domain_whitelist=["example.com", "other.test"],
            federation_domain_suffix_whitelist=["example.com"],
        )

        self.assertTrue(
            config.is_domain_allowed_according_to_federation_whitelist("example.com")
        )
        self.assertTrue(
            config.is_domain_allowed_according_to_federation_whitelist(
                "sub.example.com"
            )
        )
        self.assertTrue(
            config.is_domain_allowed_according_to_federation_whitelist("other.test")
        )
        self.assertFalse(
            config.is_domain_allowed_according_to_federation_whitelist("sub.other.test")
        )
        self.assertFalse(
            config.is_domain_allowed_according_to_federation_whitelist("evil.test")
        )

    def test_empty_domain_whitelist_with_suffixes(self) -> None:
        """An empty domain whitelist still lets the suffix whitelist allow servers."""
        config = _make_config(
            federation_domain_whitelist=[],
            federation_domain_suffix_whitelist=["example.com"],
        )

        self.assertTrue(config.federation_whitelist_enabled)
        self.assertTrue(
            config.is_domain_allowed_according_to_federation_whitelist(
                "sub.example.com"
            )
        )
        self.assertFalse(
            config.is_domain_allowed_according_to_federation_whitelist("example.com")
        )

    def test_empty_suffix_whitelist_does_not_enable_whitelisting(self) -> None:
        """An empty suffix whitelist on its own does not restrict federation."""
        config = _make_config(federation_domain_suffix_whitelist=[])

        self.assertFalse(config.federation_whitelist_enabled)
        self.assertTrue(
            config.is_domain_allowed_according_to_federation_whitelist("example.com")
        )

    def test_entries_may_not_start_with_a_dot(self) -> None:
        with self.assertRaises(ConfigError):
            _make_config(federation_domain_suffix_whitelist=[".example.com"])

    def test_entries_may_not_contain_wildcards(self) -> None:
        with self.assertRaises(ConfigError):
            _make_config(federation_domain_suffix_whitelist=["*.example.com"])

    def test_entries_may_not_be_empty(self) -> None:
        with self.assertRaises(ConfigError):
            _make_config(federation_domain_suffix_whitelist=[""])

    def test_entries_must_be_strings(self) -> None:
        with self.assertRaises(ConfigError):
            _make_config(federation_domain_suffix_whitelist=[123])

    def test_must_be_a_list(self) -> None:
        with self.assertRaises(ConfigError):
            _make_config(federation_domain_suffix_whitelist="example.com")
