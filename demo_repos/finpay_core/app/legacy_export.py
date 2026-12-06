"""Legacy partner manifest parser."""

import yaml


def parse_legacy_partner_manifest(raw_yaml: str) -> dict:
    """Parse legacy partner XML/YAML configuration."""
    return yaml.load(raw_yaml, Loader=yaml.FullLoader)
